"""Combines the stage models, infrastructure and elapsed time into one prediction."""

from dataclasses import dataclass
from datetime import datetime

import numpy as np
from numpy.typing import NDArray

from intelligence.mitre import Tactic
from prediction.attack_graph import AttackGraph, Estimate
from prediction.baseline import (
    BASELINE_NAME,
    BASELINE_VERSION,
    StageBaseline,
    Timing,
)
from prediction.gnn import NAME as GNN_NAME
from prediction.gnn import TemporalGNN
from prediction.infrastructure import Infrastructure
from prediction.schemas import IncidentPrediction, Range, StageProbability
from prediction.sequences import (
    NO_STAGE_INDEX,
    OUTCOME_INDEX,
    OUTCOMES,
    StageSequence,
)
from shared.events import PredictionFactor

DRAWS = 2000
SEED = 42
# Data points at which confidence reaches 50%.
CONFIDENCE_HALF = 20
MAX_EVIDENCE = 50
MIN_GNN_CHANGE = 0.05

# How much infrastructure metadata changes a stage's likelihood. Hand-set. Missing
# metadata must never rule a stage out, because it may be incomplete.
POSSIBLE = 1.5
NO_ESCALATION = 0.6
NO_MOVEMENT = 0.3

Array = NDArray[np.float64]


@dataclass(frozen=True, slots=True)
class LoadedGNN:
    version: str
    model: TemporalGNN


def _feasibility(
    sequence: StageSequence, graph: AttackGraph, infrastructure: Infrastructure
) -> tuple[Array, list[PredictionFactor]]:
    multipliers = np.ones(len(OUTCOMES))
    affected = {step.asset_id for step in sequence.steps}
    known = {asset for asset in affected if infrastructure.asset(asset)}
    if not known:
        return multipliers, [
            PredictionFactor(
                name="infrastructure",
                effect="context",
                detail="None of the affected assets are in the infrastructure metadata.",
            )
        ]

    factors: list[PredictionFactor] = []
    for tactic, possible, missing in (
        (
            Tactic.PRIVILEGE_ESCALATION,
            graph.has_privilege_escalation(known),
            NO_ESCALATION,
        ),
        (Tactic.LATERAL_MOVEMENT, graph.has_lateral_movement(known), NO_MOVEMENT),
    ):
        multipliers[OUTCOME_INDEX[tactic.value]] = POSSIBLE if possible else missing
        found = "shows a possible way" if possible else "shows no known way"
        factors.append(
            PredictionFactor(
                name=f"infrastructure:{tactic.name.lower()}",
                effect="raises" if possible else "lowers",
                detail=(
                    f"The infrastructure metadata {found} to reach "
                    f"{tactic.value} from the affected assets."
                ),
            )
        )
    return multipliers, factors


def _within_horizon(
    probabilities: Array, timing: Timing, elapsed: float, horizon: float
) -> Array:
    """Account for the time already passed and the time limit.

    Accepts one row of probabilities or many. As time passes without a new stage, "no
    further stage" becomes more likely.
    """
    waiting = timing.still_waiting(elapsed)
    none = probabilities[..., NO_STAGE_INDEX, None]
    remaining = probabilities * waiting
    remaining[..., NO_STAGE_INDEX] = none[..., 0]
    remaining /= remaining.sum(axis=-1, keepdims=True)
    starts_in_time = 1 - timing.still_waiting(elapsed + horizon) / waiting
    result = remaining * starts_in_time
    result[..., NO_STAGE_INDEX] = 0.0
    return result


def predict_next_stage(
    sequence: StageSequence,
    incident_risk: float,
    baseline: StageBaseline,
    gnn: LoadedGNN | None,
    graph: AttackGraph,
    infrastructure: Infrastructure,
    now: datetime,
    horizon_hours: int,
) -> IncidentPrediction:
    """Predict the next stage. The sequence must have at least one step."""
    history = [step.index for step in sequence.steps]
    last = sequence.steps[-1]
    forecast = baseline.forecast(history)
    strength = float(forecast.alpha.sum())
    mean: Array = forecast.alpha / strength
    model, version = BASELINE_NAME, BASELINE_VERSION

    stages = " → ".join(step.tactic.value for step in sequence.steps[-5:])
    factors = [
        PredictionFactor(
            name="observed_sequence",
            effect="context",
            detail=f"Stages seen so far (latest 5): {stages}",
        ),
        PredictionFactor(
            name="incident_history",
            effect="context",
            detail=(
                f"Similar transitions in stored incidents: {forecast.support}. "
                f"The starting assumptions count as about {strength - forecast.support:.0f}."
            ),
        ),
    ]

    if gnn is not None:
        weight = gnn.model.blend_weight
        blended = weight * gnn.model.probabilities(sequence.steps) + (1 - weight) * mean
        model, version = f"{BASELINE_NAME}+{GNN_NAME}", f"{version}+{gnn.version}"
        change = blended - mean
        largest = int(np.abs(change).argmax())
        if abs(change[largest]) >= MIN_GNN_CHANGE:
            outcome = OUTCOMES[largest]
            name = "no further stage" if largest == NO_STAGE_INDEX else outcome
            factors.append(
                PredictionFactor(
                    name=GNN_NAME,
                    effect="raises" if change[largest] > 0 else "lowers",
                    detail=(
                        f"The temporal GNN's biggest change was to {name}: "
                        f"{100 * change[largest]:+.0f} percentage points."
                    ),
                )
            )
        mean = blended

    multipliers, feasibility_factors = _feasibility(sequence, graph, infrastructure)
    factors += feasibility_factors
    mean = mean * multipliers
    mean /= mean.sum()

    timing = baseline.timing(last.index)
    elapsed = max(0.0, (now - last.time).total_seconds() / 3600)
    factors.append(
        PredictionFactor(
            name="elapsed_time",
            effect="lowers" if elapsed >= 1 else "context",
            detail=(
                f"The latest stage started {elapsed:.1f} hours ago. The timing uses "
                f"{timing.support} past gaps. Every probability is for the next "
                f"{horizon_hours} hours."
            ),
        )
    )

    estimate = _within_horizon(mean, timing, elapsed, horizon_hours)
    # Dirichlet draws show uncertainty from limited data. They do not include errors in
    # the model, its timing, its hand-set weights or the incident data.
    draws = np.random.default_rng(SEED).dirichlet(
        np.maximum(mean * strength, 1e-3), size=DRAWS
    )
    samples = _within_horizon(draws, timing, elapsed, horizon_hours)
    low, high = np.quantile(samples, [0.05, 0.95], axis=0)

    next_stages = [
        StageProbability(
            stage=tactic,
            probability=Range.build(
                Estimate(
                    value=float(estimate[index]),
                    low=float(min(low[index], estimate[index])),
                    high=float(max(high[index], estimate[index])),
                )
            ),
        )
        for index, tactic in enumerate(Tactic)
        if index != last.index
    ]
    next_stages.sort(key=lambda item: item.probability.value, reverse=True)
    evidence = [alert for step in sequence.steps for alert in step.alert_ids]
    return IncidentPrediction(
        incident_id=sequence.incident_id,
        asset_id=last.asset_id,
        incident_risk=incident_risk,
        observed_stages=tuple(step.tactic for step in sequence.steps),
        last_stage_at=last.time,
        horizon_hours=horizon_hours,
        next_stages=tuple(next_stages),
        no_new_stage=round(max(0.0, 1 - float(estimate.sum())), 4),
        confidence=round(forecast.support / (forecast.support + CONFIDENCE_HALF), 4),
        model=model,
        model_version=version,
        explanations=tuple(factors),
        evidence_event_ids=tuple(evidence[-MAX_EVIDENCE:]),
    )

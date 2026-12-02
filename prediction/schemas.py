"""Prediction results, as returned by the API."""

from datetime import date, datetime
from typing import Self
from uuid import UUID

from intelligence.mitre import Tactic
from prediction.attack_graph import Estimate, State, Step, StepKind
from prediction.infrastructure import Criticality, Level
from prediction.paths import AttackPath
from shared.events import Contract, PredictionFactor, Severity


class Range(Contract):
    """An estimate and its plausible range. These are not guaranteed limits."""

    value: float
    low: float
    high: float

    @classmethod
    def build(cls, estimate: Estimate) -> Self:
        return cls(
            value=round(estimate.value, 4),
            low=round(estimate.low, 4),
            high=round(estimate.high, 4),
        )


class StateView(Contract):
    asset: str  # An asset ID or "internet".
    level: Level | None

    @classmethod
    def build(cls, state: State) -> Self:
        return cls(asset=state.asset, level=state.level)


class StepView(Contract):
    source: StateView
    target: StateView
    kind: StepKind
    likelihood: Range
    confidence: float
    reference: str
    reasons: tuple[str, ...]

    @classmethod
    def build(cls, step: Step) -> Self:
        return cls(
            source=StateView.build(step.source),
            target=StateView.build(step.target),
            kind=step.kind,
            likelihood=Range.build(step.estimate),
            confidence=step.quality,
            reference=step.reference,
            reasons=step.reasons,
        )


class PathView(Contract):
    start: StateView
    start_reason: str
    start_likelihood: Range
    target: StateView
    steps: tuple[StepView, ...]
    likelihood: Range
    impact: float
    risk_score: float
    # Support for the weakest part of the path. This is not accuracy.
    confidence: float

    @classmethod
    def build(cls, path: AttackPath) -> Self:
        return cls(
            start=StateView.build(path.start.state),
            start_reason=path.start.reason,
            start_likelihood=Range.build(path.start.estimate),
            target=StateView.build(path.target),
            steps=tuple(StepView.build(step) for step in path.steps),
            likelihood=Range.build(path.likelihood),
            impact=path.impact,
            risk_score=path.risk,
            confidence=path.confidence,
        )


class CommonStep(Contract):
    reference: str
    path_count: int


class PathList(Contract):
    generated_at: datetime
    paths: tuple[PathView, ...]
    # Weaknesses that appear in the most ranked paths. Fixing one may not remove all
    # risk, because other paths may exist.
    common_steps: tuple[CommonStep, ...]
    # False if the search reached its limit, so some paths may be missing.
    complete: bool


class AssetRisk(Contract):
    asset_id: str
    name: str
    criticality: Criticality
    severity: Severity
    risk_score: float
    user_access: Range
    admin_access: Range
    confidence: float
    explanations: tuple[PredictionFactor, ...]
    top_path: PathView | None


class StageProbability(Contract):
    stage: Tactic
    # Chance that this is the next new stage, and that it starts within the time limit.
    probability: Range


class IncidentPrediction(Contract):
    incident_id: UUID
    asset_id: str
    incident_risk: float
    observed_stages: tuple[Tactic, ...]
    last_stage_at: datetime
    horizon_hours: int
    # Most likely first.
    next_stages: tuple[StageProbability, ...]
    # Includes both no further stage and a stage that starts later.
    no_new_stage: float
    confidence: float
    model: str
    model_version: str
    explanations: tuple[PredictionFactor, ...]
    evidence_event_ids: tuple[UUID, ...]


class AttackGraphView(Contract):
    states: tuple[StateView, ...]
    steps: tuple[StepView, ...]
    truncated: bool


class PredictionStatus(Contract):
    generated_at: datetime
    metadata_version: str
    metadata_reviewed_on: date
    asset_count: int
    attack_step_count: int
    active_incidents: int
    learned_sequences: int
    baseline_version: str
    gnn_version: str | None
    warnings: tuple[str, ...]

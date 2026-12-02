"""Calculates one complete set of predictions. CPU work only, with no I/O."""

import logging
from collections.abc import Collection, Sequence
from dataclasses import dataclass
from datetime import datetime
from uuid import UUID

from detection.risk import severity_for
from prediction.attack_graph import AttackGraph, StepKind, build_attack_graph
from prediction.baseline import BASELINE_VERSION, StageBaseline
from prediction.evidence import find_starts
from prediction.infrastructure import INTERNET, Infrastructure
from prediction.next_stage import LoadedGNN, predict_next_stage
from prediction.paths import (
    AttackPath,
    Start,
    asset_reach,
    common_steps,
    top_paths,
)
from prediction.schemas import (
    AssetRisk,
    AttackGraphView,
    CommonStep,
    IncidentPrediction,
    PathList,
    PathView,
    PredictionStatus,
    Range,
    StateView,
    StepView,
)
from prediction.store import Incident
from shared.events import PredictionFactor

logger = logging.getLogger(__name__)


@dataclass(frozen=True, slots=True)
class Snapshot:
    status: PredictionStatus
    infrastructure: Infrastructure
    graph: AttackGraph
    starts: tuple[Start, ...]
    incidents: dict[UUID, IncidentPrediction]
    assets: tuple[AssetRisk, ...]

    def paths(self, count: int, targets: Collection[str] | None = None) -> PathList:
        found, complete = top_paths(
            self.graph, self.starts, self.infrastructure, count, targets
        )
        return PathList(
            generated_at=self.status.generated_at,
            paths=tuple(PathView.build(path) for path in found),
            common_steps=tuple(
                CommonStep(reference=reference, path_count=total)
                for reference, total in common_steps(found)
            ),
            complete=complete and not self.graph.truncated,
        )

    def graph_view(self) -> AttackGraphView:
        steps = [step for step in self.graph.steps if step.kind is not StepKind.IMPLIED]
        states = dict.fromkeys(
            state for step in self.graph.steps for state in (step.source, step.target)
        )
        return AttackGraphView(
            states=tuple(StateView.build(state) for state in states),
            steps=tuple(StepView.build(step) for step in steps),
            truncated=self.graph.truncated,
        )


def _asset_risks(
    graph: AttackGraph, starts: Sequence[Start], infrastructure: Infrastructure
) -> list[AssetRisk]:
    reach = asset_reach(graph, starts, infrastructure)
    results: list[AssetRisk] = []
    for asset in infrastructure.assets:
        found = reach[asset.id]
        paths, _ = top_paths(graph, starts, infrastructure, 1, {asset.id})
        path = paths[0] if paths else None
        own = max(
            (start for start in starts if start.state.asset == asset.id),
            key=lambda start: start.estimate.value,
            default=None,
        )
        factors = [
            PredictionFactor(
                name="criticality",
                effect="context",
                detail=f"This asset's criticality is {asset.criticality.value}.",
            )
        ]
        if own is not None:
            factors.append(
                PredictionFactor(
                    name="current_activity", effect="raises", detail=own.reason
                )
            )
        if path is not None:
            factors.append(_path_factor(path))
        elif own is None:
            factors.append(
                PredictionFactor(
                    name="no_known_path",
                    effect="context",
                    detail=(
                        "No path was found in the metadata. This does not mean the "
                        "asset is safe, because the metadata may be incomplete."
                    ),
                )
            )
        supports = [path.confidence] if path else []
        supports += [own.quality] if own else []
        results.append(
            AssetRisk(
                asset_id=asset.id,
                name=asset.name,
                criticality=asset.criticality,
                severity=severity_for(found.risk),
                risk_score=found.risk,
                user_access=Range.build(found.user),
                admin_access=Range.build(found.admin),
                # With no evidence either way, there is nothing to be confident in.
                confidence=min(supports, default=0.0),
                explanations=tuple(factors),
                top_path=PathView.build(path) if path else None,
            )
        )
    return sorted(results, key=lambda risk: risk.risk_score, reverse=True)


def _path_factor(path: AttackPath) -> PredictionFactor:
    route = " → ".join(
        [path.start.state.asset, *(step.target.asset for step in path.steps)]
    )
    references = "; ".join(step.reference for step in path.steps)
    return PredictionFactor(
        name="top_path",
        effect="raises",
        detail=f"Highest-risk path: {route}. Uses: {references}."[:4096],
    )


def _warnings(
    infrastructure: Infrastructure,
    graph: AttackGraph,
    incidents: Sequence[Incident],
    now: datetime,
) -> list[str]:
    warnings: list[str] = []
    today = now.date()
    if not infrastructure.assets:
        warnings.append(
            "The infrastructure metadata has no assets, so there are no attack paths "
            "or at-risk assets."
        )
    elif not any(rule.source == INTERNET for rule in infrastructure.reachability):
        warnings.append(
            "Nothing is listed as reachable from the internet, so paths can start "
            "only from active alerts."
        )
    if infrastructure.assets and infrastructure.is_stale(today):
        warnings.append(
            "The infrastructure metadata was last reviewed "
            f"{infrastructure.review_age_days(today)} days ago."
        )
    if graph.truncated:
        warnings.append("There are too many attack steps, so the least likely are left out.")
    missing = {
        alert.asset_id
        for incident in incidents
        if incident.active
        for alert in incident.alerts
        if infrastructure.asset(alert.asset_id) is None
    }
    if missing:
        warnings.append(
            f"{len(missing)} assets with active alerts are not in the metadata."
        )
    return warnings


def build_snapshot(
    infrastructure: Infrastructure,
    incidents: Sequence[Incident],
    observed: Collection[tuple[str, str, str]],
    gnn: LoadedGNN | None,
    internet_threat: float,
    horizon_hours: int,
    now: datetime,
) -> Snapshot:
    """The caller must include only incidents with authorized assets."""
    graph = build_attack_graph(infrastructure, observed, now.date())
    active = [incident for incident in incidents if incident.active]
    starts = find_starts(
        (alert for incident in active for alert in incident.alerts),
        infrastructure,
        internet_threat,
        now,
    )
    baseline = StageBaseline(incident.sequence for incident in incidents)
    warnings = _warnings(infrastructure, graph, incidents, now)

    predictions: dict[UUID, IncidentPrediction] = {}
    unmapped = 0
    used_gnn = gnn
    for incident in active:
        if not incident.sequence.steps:
            unmapped += 1
            continue

        def predict(model: LoadedGNN | None, item: Incident) -> IncidentPrediction:
            return predict_next_stage(
                item.sequence,
                item.risk,
                baseline,
                model,
                graph,
                infrastructure,
                now,
                horizon_hours,
            )

        try:
            predictions[incident.id] = predict(used_gnn, incident)
        except Exception:
            if used_gnn is None:
                raise
            # The GNN is optional, so continue with the baseline.
            logger.exception("gnn_prediction_failed")
            warnings.append("The temporal GNN failed, so only the baseline is used.")
            used_gnn = None
            # Recalculate earlier results, so every prediction uses the same model.
            for done in active:
                if done.id in predictions:
                    predictions[done.id] = predict(None, done)
            predictions[incident.id] = predict(None, incident)
    if unmapped:
        warnings.append(
            f"{unmapped} active incidents have no MITRE stage, so their next stage "
            "cannot be predicted."
        )

    status = PredictionStatus(
        generated_at=now,
        metadata_version=infrastructure.version,
        metadata_reviewed_on=infrastructure.reviewed_on,
        asset_count=len(infrastructure.assets),
        attack_step_count=sum(
            step.kind is not StepKind.IMPLIED for step in graph.steps
        ),
        active_incidents=len(active),
        learned_sequences=baseline.sequence_count,
        baseline_version=BASELINE_VERSION,
        gnn_version=used_gnn.version if used_gnn else None,
        warnings=tuple(warnings),
    )
    return Snapshot(
        status=status,
        infrastructure=infrastructure,
        graph=graph,
        starts=tuple(starts),
        incidents=predictions,
        assets=tuple(_asset_risks(graph, starts, infrastructure)),
    )

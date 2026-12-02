"""Suggests decoys based on attack paths and recent decoy activity.

Scores are hand-set priorities, not predictions of how well a decoy will work.
"""

from collections import defaultdict
from collections.abc import Mapping, Sequence
from dataclasses import dataclass

from deception.catalog import (
    ENDPOINT_SERVICES,
    SERVICE_FILES,
    DecoyKind,
    FileTemplate,
    ServiceName,
)
from deception.lifecycle import Placement
from detection.risk import combine
from prediction.attack_graph import AttackGraph, StepKind
from prediction.infrastructure import INTERNET, Infrastructure
from prediction.paths import Start, top_paths

MAX_PATHS = 20
MAX_REASONS = 5
# Part of a path's risk that counts when the metadata does not show that the attacker
# could reach the sensor.
UNREACHABLE_WEIGHT = 0.3
# Existing access on an asset is a weaker reason for a file than credential use.
EXISTING_ACCESS_WEIGHT = 0.5
MAX_ACTIVITY_WEIGHT = 0.3
ACTIVITY_PER_EVENT = 0.05


@dataclass(frozen=True, slots=True)
class Recommendation:
    kind: DecoyKind
    template: ServiceName | FileTemplate
    asset_id: str
    placement: Placement
    score: float
    reasons: tuple[str, ...]


_Key = tuple[DecoyKind, ServiceName | FileTemplate, str]


def recommend(
    infrastructure: Infrastructure,
    graph: AttackGraph,
    starts: Sequence[Start],
    sensor_asset: str,
    observed: set[tuple[str, str, str]],
    recent_activity: Mapping[ServiceName, int],
) -> list[Recommendation]:
    """Return suggestions, highest score first. Service decoys run only on the sensor."""
    reachable_from = {
        rule.source
        for rule in infrastructure.reachability
        if rule.target == sensor_asset
    }
    reachable_from |= {s for s, target, _ in observed if target == sensor_asset}
    weights: defaultdict[_Key, list[float]] = defaultdict(list)
    reasons: defaultdict[_Key, dict[str, None]] = defaultdict(dict)

    def add(
        kind: DecoyKind,
        template: ServiceName | FileTemplate,
        asset_id: str,
        weight: float,
        reason: str,
    ) -> None:
        key = (kind, template, asset_id)
        weights[key].append(weight)
        reasons[key][reason] = None

    paths, _ = top_paths(graph, starts, infrastructure, MAX_PATHS)
    for path in paths:
        risk = path.risk / 100
        route = f"a path to {path.target.asset} (risk {path.risk:g})"
        start = path.start.state.asset
        if start != INTERNET:
            add(
                DecoyKind.FILE,
                FileTemplate.SSH_ACCESS,
                start,
                risk * EXISTING_ACCESS_WEIGHT,
                f"Active alerts suggest possible access, which could start {route}",
            )
        for step in path.steps:
            service = ENDPOINT_SERVICES.get(step.endpoint or "")
            if service is None:
                continue
            source = step.source.asset
            can_reach = source == sensor_asset or source in reachable_from
            add(
                DecoyKind.SERVICE,
                service,
                sensor_asset,
                risk * (1.0 if can_reach else UNREACHABLE_WEIGHT),
                f"{service.value} is used in {route}"
                + ("" if can_reach else f"; {source} may not reach the sensor"),
            )
            template = SERVICE_FILES.get(service)
            if (
                step.kind is StepKind.CREDENTIAL_USE
                and source != INTERNET
                and template is not None
            ):
                add(
                    DecoyKind.FILE,
                    template,
                    source,
                    risk,
                    f"Credentials on {source} are used in {route}",
                )

    for service, count in recent_activity.items():
        if count > 0:
            add(
                DecoyKind.SERVICE,
                service,
                sensor_asset,
                min(MAX_ACTIVITY_WEIGHT, ACTIVITY_PER_EVENT * count),
                f"Recent {service.value} decoy events: {count}",
            )

    results = [
        Recommendation(
            kind=kind,
            template=template,
            asset_id=asset_id,
            placement="local" if asset_id == sensor_asset else "manual",
            score=round(100 * combine(sorted(values, reverse=True))[0], 2),
            reasons=tuple(reasons[(kind, template, asset_id)])[:MAX_REASONS],
        )
        for (kind, template, asset_id), values in weights.items()
    ]
    # On equal scores, suggest services before the files that depend on them.
    return sorted(
        results,
        key=lambda item: (
            -item.score,
            item.kind is DecoyKind.FILE,
            item.template.value,
            item.asset_id,
        ),
    )

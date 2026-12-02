"""Scores how strongly two alerts are related, and records why.

Weights and thresholds are hand-set. Links are leads to investigate, not proof.
"""

from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from uuid import UUID

from detection.risk import combine, severity_for
from intelligence import mitre
from intelligence.graph import ThreatGraph
from intelligence.model import Edge, NodeKind, node_id
from shared.events import Severity

LINK_THRESHOLD = 0.5
# Joining two existing incidents needs stronger evidence than adding one alert.
MERGE_THRESHOLD = 0.8
HALF_LIFE = timedelta(hours=2)

_SHARED_WEIGHTS = {
    NodeKind.PROCESS: 0.9,
    NodeKind.FILE: 0.7,
    NodeKind.IP: 0.6,
    NodeKind.USER: 0.3,
}


@dataclass(frozen=True, slots=True)
class Reason:
    name: str
    weight: float
    detail: str


@dataclass(frozen=True, slots=True)
class AlertFacts:
    alert_id: UUID
    node_id: UUID
    asset_id: str
    time: datetime
    detector: str
    title: str
    risk: float
    techniques: tuple[str, ...]
    # Entities in direct evidence only. Root accounts are left out, because they would
    # link almost everything on a device.
    entities: dict[UUID, NodeKind]
    correlation_id: UUID | None


@dataclass(frozen=True, slots=True)
class Link:
    to: UUID
    score: float
    reasons: tuple[Reason, ...]


@dataclass(frozen=True, slots=True)
class Summary:
    title: str
    severity: Severity
    risk: float
    factors: tuple[Reason, ...]  # Here, weight is in risk points.
    assets: tuple[str, ...]
    techniques: tuple[str, ...]
    first_seen: datetime
    last_seen: datetime


def possible_path(
    graph: ThreatGraph, earlier: AlertFacts, later: AlertFacts
) -> list[Edge] | None:
    """Find a possible path from the earlier alert's entities to the later one's."""
    sources = set(earlier.entities)
    targets = set(later.entities) - sources
    if earlier.asset_id != later.asset_id:
        # On one device, this would link everything. Between devices, it is useful.
        sources.add(node_id(f"{NodeKind.DEVICE.value}:{earlier.asset_id}"))
        targets.add(node_id(f"{NodeKind.DEVICE.value}:{later.asset_id}"))
    return graph.temporal_path(sources, targets, earlier.time, later.time)


def link(
    graph: ThreatGraph, first: AlertFacts, second: AlertFacts, window: timedelta
) -> Link | None:
    """Return a link from the second alert to the first, if they are related."""
    earlier, later = sorted((first, second), key=lambda alert: alert.time)
    gap = later.time - earlier.time
    if gap > window:
        return None

    reasons: list[Reason] = []
    if first.correlation_id and first.correlation_id == second.correlation_id:
        reasons.append(Reason("same_request", 0.9, "Both came from the same request"))

    shared_kinds = {
        kind
        for entity, kind in first.entities.items()
        if entity in second.entities
        and not (kind is NodeKind.IP and graph.is_hub(entity))
    }
    reasons += [
        Reason(f"shared_{kind.value}", weight, f"Both involve the same {kind.value}")
        for kind, weight in _SHARED_WEIGHTS.items()
        if kind in shared_kinds
    ]

    same_asset = first.asset_id == second.asset_id
    if NodeKind.PROCESS not in shared_kinds and same_asset:
        first_processes, second_processes = (
            {e for e, kind in alert.entities.items() if kind is NodeKind.PROCESS}
            for alert in (first, second)
        )
        if any(graph.ancestors(p) & second_processes for p in first_processes) or any(
            graph.ancestors(p) & first_processes for p in second_processes
        ):
            reasons.append(
                Reason("process_ancestry", 0.8, "One process started the other")
            )

    if same_asset:
        if first.detector == second.detector:
            reasons.append(
                Reason(
                    "repeated_detection", 0.5, "The same detection on the same device"
                )
            )
        reasons.append(Reason("same_device", 0.3, "Both are on the same device"))
    elif possible_path(graph, earlier, later):
        reasons.append(
            Reason(
                "network_path",
                0.4,
                "Connections form a possible path between the devices",
            )
        )

    # Stage order only supports other evidence. It cannot link alerts by itself.
    if reasons and mitre.progresses(earlier.techniques, later.techniques):
        reasons.append(
            Reason("attack_progression", 0.2, "Their MITRE tactics could be in order")
        )
    if not reasons:
        return None
    reasons.sort(key=lambda reason: reason.weight, reverse=True)
    combined, _ = combine([reason.weight for reason in reasons])
    # Links get weaker as the time between alerts grows.
    score = round(combined * 0.5 ** (gap / HALF_LIFE), 4)
    if score < LINK_THRESHOLD:
        return None
    return Link(first.alert_id, score, tuple(reasons))


def summarize(alerts: Sequence[AlertFacts]) -> Summary:
    strongest = max(alerts, key=lambda alert: alert.risk)
    detectors = {alert.detector for alert in alerts}
    techniques = sorted({t for alert in alerts for t in alert.techniques})
    tactics = mitre.tactics(techniques)
    assets = sorted({alert.asset_id for alert in alerts})

    factors = [Reason("strongest_alert", strongest.risk, strongest.title)]
    # Each extra item adds 5 points, up to 15 for each kind.
    for name, total, description in (
        ("different_detections", len(detectors), "different detections"),
        ("different_tactics", len(tactics), "possible MITRE tactics"),
        ("affected_assets", len(assets), "affected devices or applications"),
    ):
        remaining = 100.0 - sum(factor.weight for factor in factors)
        points = min(5.0 * max(0, total - 1), 15.0, remaining)
        if points > 0:
            factors.append(Reason(name, points, f"{total} {description}"))
    risk = round(sum(factor.weight for factor in factors), 2)

    title = strongest.title
    if others := len(alerts) - 1:
        suffix = f" and {others} related alert{'s' if others > 1 else ''}"
        title = title[: 256 - len(suffix)] + suffix
    times = [alert.time for alert in alerts]
    return Summary(
        title=title,
        severity=severity_for(risk),
        risk=risk,
        factors=tuple(factors),
        assets=tuple(assets),
        techniques=tuple(techniques),
        first_seen=min(times),
        last_seen=max(times),
    )

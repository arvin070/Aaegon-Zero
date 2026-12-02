"""Explainable risk propagation from alerts to nearby entities.

A high score means "check this first", not that the entity is compromised. The weights
are hand-set.
"""

import heapq
from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime, timedelta
from itertools import count
from uuid import UUID

from detection.risk import combine
from intelligence.graph import ThreatGraph
from intelligence.model import NodeKind, Relation

HALF_LIFE = timedelta(hours=24)
MAX_ALERTS = 500
MAX_HOPS = 3
MIN_VALUE = 0.05
REVERSE_FACTOR = 0.7
MAX_CONTRIBUTORS = 5

WEIGHTS = {
    Relation.INVOLVES: 0.9,
    Relation.RAISED_ON: 0.8,
    Relation.SPAWNED: 0.7,
    Relation.INTERACTED_WITH: 0.7,
    Relation.AUTHENTICATED_TO: 0.6,
    Relation.STARTED: 0.5,
    Relation.CHANGED: 0.5,
    Relation.CONNECTED_TO: 0.4,
    Relation.ACCOUNT_ON: 0.4,
    Relation.INSTANCE_OF: 0.3,
    Relation.FAILED_AUTH_TO: 0.3,
    Relation.RUNS: 0.2,
    Relation.PLACED_ON: 0.1,
    Relation.ADDRESS_OF: 0.2,
    Relation.HAS_CONTEXT: 0.2,
}


@dataclass(frozen=True, slots=True)
class Contributor:
    alert: UUID
    points: float
    hops: int


@dataclass(frozen=True, slots=True)
class NodeRisk:
    score: float
    contributors: tuple[Contributor, ...]


def _spread(
    graph: ThreatGraph, alert: UUID, risk: float
) -> dict[UUID, tuple[float, int]]:
    """Return the strongest risk from one alert to each node, and its distance."""
    best: dict[UUID, tuple[float, int]] = {}
    order = count()
    queue = [(-risk, 0, next(order), alert)]
    while queue:
        negative, hops, _, current = heapq.heappop(queue)
        if current in best:
            continue
        best[current] = (-negative, hops)
        # Hubs can receive risk but do not pass it on to everything around them.
        if hops >= MAX_HOPS or (hops > 0 and graph.is_hub(current)):
            continue
        steps = [(edge, edge.target, 1.0) for edge in graph.outgoing(current)]
        steps += [(edge, edge.source, REVERSE_FACTOR) for edge in graph.incoming(current)]
        for edge, neighbour, direction in steps:
            value = -negative * WEIGHTS[edge.relation] * direction
            if value < MIN_VALUE or neighbour in best:
                continue
            node = graph.node(neighbour)
            # Alerts are sources of risk and never pass on another alert's risk.
            if node is not None and node.kind is not NodeKind.ALERT:
                heapq.heappush(queue, (-value, hops + 1, next(order), neighbour))
    return best


def propagate(graph: ThreatGraph, now: datetime) -> dict[UUID, NodeRisk]:
    alerts: list[tuple[float, UUID, tuple[str, str | None]]] = []
    for node in graph.nodes():
        if node.kind is NodeKind.ALERT:
            age = max(timedelta(0), now - node.last_seen)
            risk = node.attributes["risk_score"] / 100 * 0.5 ** (age / HALF_LIFE)
            alerts.append((risk, node.id, (node.attributes["detector"], node.asset_id)))
    alerts.sort(key=lambda item: item[0], reverse=True)

    results: dict[UUID, NodeRisk] = {}
    # Repeats from one detector on one device count once, using the strongest.
    received: defaultdict[
        UUID, dict[tuple[str, str | None], tuple[float, UUID, int]]
    ] = defaultdict(dict)
    for risk, alert, group in alerts[:MAX_ALERTS]:
        results[alert] = NodeRisk(
            round(100 * risk, 2), (Contributor(alert, round(100 * risk, 2), 0),)
        )
        for target, (value, hops) in _spread(graph, alert, risk).items():
            if target == alert:
                continue
            current = received[target].get(group)
            if current is None or value > current[0]:
                received[target][group] = (value, alert, hops)

    for target, groups in received.items():
        sources = sorted(groups.values(), key=lambda item: item[0], reverse=True)
        total, shares = combine([value for value, _, _ in sources])
        results[target] = NodeRisk(
            round(100 * total, 2),
            tuple(
                Contributor(alert, round(100 * share, 2), hops)
                for (_, alert, hops), share in zip(sources, shares, strict=True)
            )[:MAX_CONTRIBUTORS],
        )
    return results

"""Reads incidents and observed connections. It never changes the graph or incidents."""

from collections import defaultdict
from dataclasses import dataclass
from datetime import datetime
from itertools import batched
from uuid import UUID

from sqlalchemy import and_, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import (
    GraphEdgeRecord,
    GraphNodeRecord,
    IncidentAlertRecord,
    IncidentRecord,
)
from intelligence.correlation import AlertFacts
from intelligence.graph import ThreatGraph
from intelligence.model import NodeKind, Relation
from intelligence.store import to_edge, to_facts, to_node
from prediction.sequences import StageSequence, build_sequence

MAX_INCIDENTS = 5000
MAX_EDGES = 50_000
ROWS_PER_QUERY = 1000


@dataclass(frozen=True, slots=True)
class Incident:
    id: UUID
    risk: float
    first_seen: datetime
    alerts: tuple[AlertFacts, ...]
    sequence: StageSequence

    @property
    def active(self) -> bool:
        return not self.sequence.ended


async def load_incidents(
    session: AsyncSession, active_since: datetime
) -> list[Incident]:
    """Load the most recent incidents, oldest first."""
    records = (
        await session.scalars(
            select(IncidentRecord)
            .where(IncidentRecord.merged_into.is_(None))
            .order_by(IncidentRecord.last_seen.desc())
            .limit(MAX_INCIDENTS)
        )
    ).all()
    alerts: defaultdict[UUID, list[AlertFacts]] = defaultdict(list)
    for chunk in batched([record.id for record in records], ROWS_PER_QUERY):
        found = await session.scalars(
            select(IncidentAlertRecord).where(
                IncidentAlertRecord.incident_id.in_(chunk)
            )
        )
        for alert in found:
            alerts[alert.incident_id].append(to_facts(alert))

    incidents = [
        Incident(
            id=record.id,
            risk=record.risk_score,
            first_seen=record.first_seen,
            alerts=tuple(alerts[record.id]),
            sequence=build_sequence(
                record.id, alerts[record.id], ended=record.last_seen < active_since
            ),
        )
        for record in records
    ]
    return sorted(incidents, key=lambda incident: (incident.first_seen, incident.id))


async def observed_connections(
    session: AsyncSession, since: datetime
) -> set[tuple[str, str, str]]:
    """Return (source asset, target asset, endpoint) for connections that were seen.

    A connection counts only if its source address clearly belonged to one device.
    """
    edges = [
        to_edge(record)
        for record in await session.scalars(
            select(GraphEdgeRecord)
            .join(GraphNodeRecord, GraphNodeRecord.id == GraphEdgeRecord.target_id)
            .where(
                GraphEdgeRecord.last_seen >= since,
                or_(
                    GraphEdgeRecord.relation == Relation.ADDRESS_OF.value,
                    and_(
                        GraphEdgeRecord.relation == Relation.CONNECTED_TO.value,
                        GraphNodeRecord.kind == NodeKind.DEVICE.value,
                    ),
                ),
            )
            .order_by(GraphEdgeRecord.last_seen.desc())
            .limit(MAX_EDGES)
        )
    ]
    node_ids = {node_id for edge in edges for node_id in (edge.source, edge.target)}
    nodes = []
    for chunk in batched(node_ids, ROWS_PER_QUERY):
        records = await session.scalars(
            select(GraphNodeRecord).where(GraphNodeRecord.id.in_(chunk))
        )
        nodes += [to_node(record) for record in records]

    graph = ThreatGraph()
    graph.load(nodes, edges)
    connections: set[tuple[str, str, str]] = set()
    for edge in graph.edges():
        if edge.relation is not Relation.CONNECTED_TO or "/" not in edge.qualifier:
            continue
        owner = graph.owner(edge.source, edge.last_seen)
        source = graph.node(owner) if owner else None
        target = graph.node(edge.target)
        if source and target and source.asset_id and target.asset_id:
            connections.add((source.asset_id, target.asset_id, edge.qualifier))
    return connections

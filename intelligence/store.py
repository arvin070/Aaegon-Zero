"""PostgreSQL storage for the graph and incidents."""

from collections.abc import Collection, Iterable, Sequence
from dataclasses import asdict
from datetime import UTC, datetime, timedelta
from itertools import batched
from uuid import UUID, uuid4

from pydantic import ValidationError
from sqlalchemy import Delete, delete, func, or_, select, tuple_, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import (
    GRAPH_REVISION,
    EventRecord,
    GraphEdgeRecord,
    GraphNodeRecord,
    IncidentAlertRecord,
    IncidentRecord,
)
from backend.pipeline.records import from_record
from backend.pipeline.retention import DELETE_BATCH
from intelligence.correlation import (
    LINK_THRESHOLD,
    MERGE_THRESHOLD,
    AlertFacts,
    Link,
    link,
    summarize,
)
from intelligence.graph import ThreatGraph
from intelligence.model import Delta, Edge, Node, NodeKind, Relation
from shared.events import NormalizedEvent

ROWS_PER_STATEMENT = 1000
MAX_CANDIDATES = 500
# Stops unrelated activity from growing into one enormous incident.
MAX_INCIDENT_ALERTS = 500


def to_node(record: GraphNodeRecord) -> Node:
    return Node(
        id=record.id,
        key=record.key,
        kind=NodeKind(record.kind),
        label=record.label,
        asset_id=record.asset_id,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        attributes=dict(record.attributes),
    )


def to_edge(record: GraphEdgeRecord) -> Edge:
    return Edge(
        id=record.id,
        source=record.source_id,
        target=record.target_id,
        relation=Relation(record.relation),
        qualifier=record.qualifier,
        bucket=record.bucket,
        first_seen=record.first_seen,
        last_seen=record.last_seen,
        count=record.count,
        event_ids=list(record.event_ids),
    )


def to_facts(record: IncidentAlertRecord) -> AlertFacts:
    return AlertFacts(
        alert_id=record.alert_id,
        node_id=record.node_id,
        asset_id=record.asset_id,
        time=record.event_time,
        detector=record.detector,
        title=record.title,
        risk=record.risk_score,
        techniques=tuple(record.technique_ids),
        entities={UUID(key): NodeKind(kind) for key, kind in record.entities.items()},
        correlation_id=record.correlation_id,
    )


async def load_graph(
    session: AsyncSession, cutoff: datetime, max_edges: int
) -> tuple[list[Node], list[Edge]]:
    edges = await session.scalars(
        select(GraphEdgeRecord)
        .where(GraphEdgeRecord.last_seen >= cutoff)
        .order_by(GraphEdgeRecord.last_seen.desc())
        .limit(max_edges)
    )
    loaded_edges = [to_edge(record) for record in edges]
    nodes = await session.scalars(
        select(GraphNodeRecord)
        .where(GraphNodeRecord.last_seen >= cutoff)
        .order_by(GraphNodeRecord.last_seen.desc())
        .limit(max_edges)
    )
    return [to_node(record) for record in nodes], loaded_edges


async def save_delta(session: AsyncSession, delta: Delta) -> None:
    if not delta.nodes and not delta.edges:
        return
    revision = await session.scalar(select(GRAPH_REVISION.next_value()))

    for nodes in batched(delta.nodes.values(), ROWS_PER_STATEMENT):
        statement = insert(GraphNodeRecord).values(
            [
                {
                    "id": node.id,
                    "key": node.key,
                    "kind": node.kind.value,
                    "label": node.label,
                    "asset_id": node.asset_id,
                    "first_seen": node.first_seen,
                    "last_seen": node.last_seen,
                    "attributes": node.attributes,
                    "revision": revision,
                }
                for node in nodes
            ]
        )
        new = statement.excluded
        await session.execute(
            statement.on_conflict_do_update(
                index_elements=[GraphNodeRecord.id],
                set_={
                    "first_seen": func.least(
                        GraphNodeRecord.first_seen, new.first_seen
                    ),
                    "last_seen": func.greatest(
                        GraphNodeRecord.last_seen, new.last_seen
                    ),
                    # Newer attribute values replace older ones.
                    "attributes": GraphNodeRecord.attributes.op("||")(new.attributes),
                    "revision": new.revision,
                },
            )
        )

    for edges in batched(delta.edges.values(), ROWS_PER_STATEMENT):
        statement = insert(GraphEdgeRecord).values(
            [
                {
                    "id": edge.id,
                    "source_id": edge.source,
                    "target_id": edge.target,
                    "relation": edge.relation.value,
                    "qualifier": edge.qualifier,
                    "bucket": edge.bucket,
                    "first_seen": edge.first_seen,
                    "last_seen": edge.last_seen,
                    "count": edge.count,
                    "event_ids": edge.event_ids,
                    "revision": revision,
                }
                for edge in edges
            ]
        )
        new = statement.excluded
        await session.execute(
            statement.on_conflict_do_update(
                index_elements=[GraphEdgeRecord.id],
                set_={
                    "first_seen": func.least(
                        GraphEdgeRecord.first_seen, new.first_seen
                    ),
                    "last_seen": func.greatest(
                        GraphEdgeRecord.last_seen, new.last_seen
                    ),
                    "count": GraphEdgeRecord.count + new.count,
                    "revision": new.revision,
                },
            )
        )


async def load_events(
    session: AsyncSession, keys: Collection[tuple[str, UUID]]
) -> dict[tuple[str, UUID], NormalizedEvent]:
    """Load alert evidence. Expired or unreadable events are left out."""
    found: dict[tuple[str, UUID], NormalizedEvent] = {}
    for chunk in batched(keys, ROWS_PER_STATEMENT):
        records = await session.scalars(
            select(EventRecord).where(
                tuple_(EventRecord.asset_id, EventRecord.event_id).in_(chunk)
            )
        )
        for record in records:
            try:
                found[(record.asset_id, record.event_id)] = from_record(record)
            except ValidationError:
                continue
    return found


async def incident_alerts(
    session: AsyncSession, incident_id: UUID
) -> Sequence[IncidentAlertRecord]:
    records = await session.scalars(
        select(IncidentAlertRecord)
        .where(IncidentAlertRecord.incident_id == incident_id)
        .order_by(IncidentAlertRecord.event_time, IncidentAlertRecord.alert_id)
    )
    return records.all()


async def correlate(
    session: AsyncSession, graph: ThreatGraph, alert: AlertFacts, window: timedelta
) -> None:
    """Add an alert to its best matching incident, or start a new one."""
    if await session.get(IncidentAlertRecord, alert.alert_id) is not None:
        return
    candidates = await session.scalars(
        select(IncidentAlertRecord)
        .where(
            IncidentAlertRecord.event_time.between(
                alert.time - window, alert.time + window
            )
        )
        .order_by(IncidentAlertRecord.event_time.desc())
        .limit(MAX_CANDIDATES)
    )
    best: dict[UUID, Link] = {}
    for record in candidates.all():
        found = link(graph, to_facts(record), alert, window)
        current = best.get(record.incident_id)
        if found and (current is None or found.score > current.score):
            best[record.incident_id] = found

    incident, chosen = await _choose_incident(session, best)
    if incident is None:
        summary = summarize([alert])
        incident = IncidentRecord(
            id=uuid4(),
            title=summary.title,
            severity=summary.severity.value,
            risk_score=summary.risk,
            factors=[],
            alert_count=0,
            asset_ids=[],
            technique_ids=[],
            first_seen=alert.time,
            last_seen=alert.time,
            updated_at=datetime.now(UTC),
        )
        session.add(incident)
        await session.flush()

    session.add(
        IncidentAlertRecord(
            alert_id=alert.alert_id,
            incident_id=incident.id,
            node_id=alert.node_id,
            asset_id=alert.asset_id,
            event_time=alert.time,
            detector=alert.detector,
            title=alert.title,
            risk_score=alert.risk,
            technique_ids=list(alert.techniques),
            entities={str(key): kind.value for key, kind in alert.entities.items()},
            correlation_id=alert.correlation_id,
            linked_to=chosen.to if chosen else None,
            link_score=chosen.score if chosen else None,
            reasons=[asdict(reason) for reason in chosen.reasons] if chosen else [],
        )
    )
    await session.flush()
    await _refresh(session, incident)


async def _choose_incident(
    session: AsyncSession, links: dict[UUID, Link]
) -> tuple[IncidentRecord | None, Link | None]:
    """Choose the best incident, merging in any others with strong links."""
    ranked = sorted(links.items(), key=lambda item: item[1].score, reverse=True)
    incidents: list[tuple[IncidentRecord, Link]] = []
    for incident_id, found in ranked:
        # The first needs only a normal link; merging more needs a strong one.
        if found.score < (MERGE_THRESHOLD if incidents else LINK_THRESHOLD):
            break
        incident = await session.get(IncidentRecord, incident_id)
        total = sum(existing.alert_count for existing, _ in incidents)
        if incident and total + incident.alert_count < MAX_INCIDENT_ALERTS:
            incidents.append((incident, found))
    if not incidents:
        return None, None

    best_link = incidents[0][1]
    # Keep the oldest incident's ID, so existing links to it still work.
    target = min((item for item, _ in incidents), key=lambda item: item.first_seen)
    merged = [item.id for item, _ in incidents if item.id != target.id]
    if merged:
        await session.execute(
            update(IncidentAlertRecord)
            .where(IncidentAlertRecord.incident_id.in_(merged))
            .values(incident_id=target.id),
            execution_options={"synchronize_session": "fetch"},
        )
        await session.execute(
            update(IncidentRecord)
            .where(
                or_(
                    IncidentRecord.id.in_(merged),
                    IncidentRecord.merged_into.in_(merged),
                )
            )
            .values(merged_into=target.id, updated_at=datetime.now(UTC)),
            execution_options={"synchronize_session": "fetch"},
        )
    return target, best_link


async def _refresh(session: AsyncSession, incident: IncidentRecord) -> None:
    records = await incident_alerts(session, incident.id)
    summary = summarize([to_facts(record) for record in records])
    incident.title = summary.title
    incident.severity = summary.severity.value
    incident.risk_score = summary.risk
    incident.factors = [asdict(factor) for factor in summary.factors]
    incident.alert_count = len(records)
    incident.asset_ids = list(summary.assets)
    incident.technique_ids = list(summary.techniques)
    incident.first_seen = summary.first_seen
    incident.last_seen = summary.last_seen
    incident.updated_at = datetime.now(UTC)
    await session.flush()


def expired(cutoff: datetime) -> Iterable[Delete]:
    """Return deletes for old data. Deleting an incident also deletes its alerts."""
    for model in (GraphEdgeRecord, GraphNodeRecord, IncidentRecord):
        old = select(model.id).where(model.last_seen < cutoff).limit(DELETE_BATCH)
        yield delete(model).where(model.id.in_(old))

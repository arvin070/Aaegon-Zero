"""Operator-only graph and incident queries. All of them are read-only and limited."""

from collections import Counter
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import AwareDatetime
from sqlalchemy import select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth import ViewerCredential
from backend.database import get_session
from backend.models import IncidentRecord
from intelligence.chains import reconstruct
from intelligence.graph import ThreatGraph
from intelligence.model import Edge, NodeKind
from intelligence.risk import NodeRisk
from intelligence.schemas import (
    AlertLink,
    EdgeView,
    GraphStats,
    IncidentCursor,
    IncidentDetail,
    IncidentPage,
    IncidentView,
    NodePage,
    NodeView,
    PathView,
    ReasonView,
    SubgraphView,
)
from intelligence.service import GraphService
from intelligence.store import incident_alerts, to_facts
from shared.events import AssetId, Severity

graph_router = APIRouter(prefix="/graph", tags=["graph"])
incident_router = APIRouter(prefix="/incidents", tags=["incidents"])

_SEVERITIES = list(Severity)  # Ordered from least to most severe.

Session = Annotated[AsyncSession, Depends(get_session)]
NodeLimit = Annotated[int, Query(ge=1, le=500)]


def _service(request: Request) -> GraphService:
    return request.app.state.graph_service


def _graph(request: Request) -> ThreatGraph:
    graph = _service(request).graph
    if graph is None:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Graph is loading",
            headers={"Retry-After": "5"},
        )
    return graph


Service = Annotated[GraphService, Depends(_service)]
Graph = Annotated[ThreatGraph, Depends(_graph)]


def _check_range(since: datetime | None, until: datetime | None) -> None:
    if since is not None and until is not None and since > until:
        raise HTTPException(422, "since must not be after until")


@graph_router.get("/stats")
async def stats(
    _: ViewerCredential, graph: Graph, service: Service
) -> GraphStats:
    return GraphStats(
        nodes=graph.node_count,
        edges=graph.edge_count,
        nodes_by_kind=dict(Counter(node.kind for node in graph.nodes())),
        window_start=service.window_start,
    )


@graph_router.get("/nodes")
async def list_nodes(
    _: ViewerCredential,
    graph: Graph,
    service: Service,
    kind: NodeKind | None = None,
    asset_id: AssetId | None = None,
    text: Annotated[str | None, Query(min_length=1, max_length=256)] = None,
    min_risk: Annotated[float, Query(ge=0, le=100)] = 0,
    limit: NodeLimit = 100,
) -> NodePage:
    """Search recent nodes, highest risk first."""
    risks = service.risks(graph)
    wanted = text.casefold() if text else None

    def score(risk: NodeRisk | None) -> float:
        return risk.score if risk else 0.0

    matches = [
        node
        for node in graph.nodes()
        if (kind is None or node.kind is kind)
        and (asset_id is None or node.asset_id == asset_id)
        and (wanted is None or wanted in node.label.casefold())
        and score(risks.get(node.id)) >= min_risk
    ]
    matches.sort(
        key=lambda node: (score(risks.get(node.id)), node.last_seen), reverse=True
    )
    return NodePage(
        nodes=[NodeView.build(n, risks.get(n.id)) for n in matches[:limit]],
        truncated=len(matches) > limit,
    )


@graph_router.get("/nodes/{node_id}")
async def get_node(
    node_id: UUID, _: ViewerCredential, graph: Graph, service: Service
) -> NodeView:
    node = graph.node(node_id)
    if node is None:
        raise HTTPException(404, "Node not found in the current graph window")
    return NodeView.build(node, service.risks(graph).get(node_id))


@graph_router.get("/nodes/{node_id}/neighborhood")
async def neighborhood(
    node_id: UUID,
    _: ViewerCredential,
    graph: Graph,
    service: Service,
    depth: Annotated[int, Query(ge=1, le=3)] = 1,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    limit: NodeLimit = 100,
) -> SubgraphView:
    _check_range(since, until)
    found = graph.neighborhood(node_id, depth, since, until, limit)
    if found is None:
        raise HTTPException(404, "Node not found in the current graph window")
    risks = service.risks(graph)
    return SubgraphView(
        nodes=[NodeView.build(node, risks.get(node.id)) for node in found.nodes],
        edges=[EdgeView.model_validate(edge) for edge in found.edges],
        truncated=found.truncated,
    )


@graph_router.get("/path")
async def find_path(
    source: UUID,
    target: UUID,
    _: ViewerCredential,
    graph: Graph,
    service: Service,
    since: AwareDatetime | None = None,
    until: AwareDatetime | None = None,
    max_hops: Annotated[int, Query(ge=1, le=6)] = 4,
) -> PathView:
    """Find a possible path between two nodes whose steps are in time order."""
    _check_range(since, until)
    if graph.node(source) is None or graph.node(target) is None:
        raise HTTPException(404, "Node not found in the current graph window")
    edges: list[Edge] | None = graph.temporal_path(
        [source],
        [target],
        since or service.window_start,
        until or datetime.now(UTC),
        max_hops,
    )
    if edges is None:
        return PathView(found=False, nodes=[], edges=[])
    risks = service.risks(graph)
    ids = [source, *(edge.target for edge in edges)]
    nodes = [node for node_id in ids if (node := graph.node(node_id))]
    return PathView(
        found=True,
        nodes=[NodeView.build(node, risks.get(node.id)) for node in nodes],
        edges=[EdgeView.model_validate(edge) for edge in edges],
    )


def _active_since(window: timedelta) -> datetime:
    return datetime.now(UTC) - window


@incident_router.get("")
async def list_incidents(
    _: ViewerCredential,
    session: Session,
    service: Service,
    min_severity: Severity = Severity.INFO,
    asset_id: AssetId | None = None,
    min_alerts: Annotated[int, Query(ge=1, le=1000)] = 1,
    before_time: AwareDatetime | None = None,
    before_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> IncidentPage:
    """Return incidents, most recent activity first."""
    if (before_time is None) != (before_id is None):
        raise HTTPException(422, "Use before_time and before_id together")
    allowed = _SEVERITIES[_SEVERITIES.index(min_severity) :]
    query = select(IncidentRecord).where(
        IncidentRecord.merged_into.is_(None),
        IncidentRecord.alert_count >= min_alerts,
        IncidentRecord.severity.in_([severity.value for severity in allowed]),
    )
    if asset_id is not None:
        query = query.where(IncidentRecord.asset_ids.contains([asset_id]))
    if before_time is not None and before_id is not None:
        query = query.where(
            tuple_(IncidentRecord.last_seen, IncidentRecord.id)
            < tuple_(before_time, before_id)
        )
    query = query.order_by(
        IncidentRecord.last_seen.desc(), IncidentRecord.id.desc()
    ).limit(limit + 1)
    records = (await session.scalars(query)).all()

    page = records[:limit]
    active_since = _active_since(service.correlation_window)
    return IncidentPage(
        incidents=[IncidentView.build(record, active_since) for record in page],
        next=IncidentCursor(before_time=page[-1].last_seen, before_id=page[-1].id)
        if len(records) > limit
        else None,
    )


@incident_router.get("/{incident_id}")
async def get_incident(
    incident_id: UUID,
    _: ViewerCredential,
    session: Session,
    service: Service,
    graph: Graph,
) -> IncidentDetail:
    """Return an incident and its likely attack chain.

    The ID of a merged incident returns the incident it was merged into.
    """
    record = await session.get(IncidentRecord, incident_id)
    if record is not None and record.merged_into is not None:
        record = await session.get(IncidentRecord, record.merged_into)
    if record is None:
        raise HTTPException(404, "Incident not found")

    alerts = await incident_alerts(session, record.id)
    chain = reconstruct(
        graph, [to_facts(alert) for alert in alerts], service.correlation_window
    )
    return IncidentDetail(
        incident=IncidentView.build(record, _active_since(service.correlation_window)),
        tactics=list(chain.tactics),
        chain=IncidentDetail.steps(chain),
        chain_truncated=chain.truncated,
        graph_complete=record.first_seen >= service.window_start,
        alert_links=[
            AlertLink(
                alert_id=alert.alert_id,
                linked_to=alert.linked_to,
                link_score=alert.link_score,
                reasons=[ReasonView.model_validate(item) for item in alert.reasons],
            )
            for alert in alerts
        ],
    )

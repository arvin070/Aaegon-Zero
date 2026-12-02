"""API responses for the graph and incidents."""

from datetime import datetime
from typing import Any, Self
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict

from backend.models import IncidentRecord
from intelligence import mitre
from intelligence.chains import Chain, Step
from intelligence.correlation import Reason
from intelligence.mitre import Tactic
from intelligence.model import Node, NodeKind, Relation
from intelligence.risk import NodeRisk
from shared.events import Severity


class _Response(BaseModel):
    model_config = ConfigDict(from_attributes=True)


class ContributorView(_Response):
    alert: UUID  # Node ID of the alert.
    points: float
    hops: int


class NodeView(_Response):
    id: UUID
    kind: NodeKind
    label: str
    asset_id: str | None
    first_seen: datetime
    last_seen: datetime
    attributes: dict[str, Any]
    risk_score: float
    risk_contributors: list[ContributorView]

    @classmethod
    def build(cls, node: Node, risk: NodeRisk | None) -> Self:
        return cls(
            id=node.id,
            kind=node.kind,
            label=node.label,
            asset_id=node.asset_id,
            first_seen=node.first_seen,
            last_seen=node.last_seen,
            attributes=node.attributes,
            risk_score=risk.score if risk else 0.0,
            risk_contributors=[
                ContributorView.model_validate(item)
                for item in (risk.contributors if risk else ())
            ],
        )


class EdgeView(_Response):
    id: UUID
    source: UUID
    target: UUID
    relation: Relation
    qualifier: str
    first_seen: datetime
    last_seen: datetime
    count: int
    event_ids: list[str]


class NodePage(BaseModel):
    nodes: list[NodeView]
    truncated: bool


class SubgraphView(BaseModel):
    nodes: list[NodeView]
    edges: list[EdgeView]
    truncated: bool


class PathView(BaseModel):
    """The earliest possible path in time order. It is not proof of an attack."""

    found: bool
    nodes: list[NodeView]
    edges: list[EdgeView]


class GraphStats(BaseModel):
    nodes: int
    edges: int
    nodes_by_kind: dict[NodeKind, int]
    window_start: datetime


class TechniqueView(BaseModel):
    id: str
    name: str | None
    framework: str | None
    tactics: list[Tactic]

    @classmethod
    def build(cls, technique_id: str) -> Self:
        found = mitre.lookup(technique_id)
        return cls(
            id=technique_id,
            name=found.name if found else None,
            framework=found.framework if found else None,
            tactics=list(found.tactics) if found else [],
        )


class ReasonView(_Response):
    name: str
    weight: float
    detail: str


class IncidentView(BaseModel):
    id: UUID
    title: str
    severity: Severity
    risk_score: float
    # Risk points. They add up to risk_score.
    factors: list[ReasonView]
    alert_count: int
    asset_ids: list[str]
    techniques: list[TechniqueView]
    first_seen: datetime
    last_seen: datetime
    # Whether the incident is recent enough to gain new alerts.
    active: bool

    @classmethod
    def build(cls, record: IncidentRecord, active_since: datetime) -> Self:
        return cls(
            id=record.id,
            title=record.title,
            severity=Severity(record.severity),
            risk_score=record.risk_score,
            factors=[ReasonView.model_validate(item) for item in record.factors],
            alert_count=record.alert_count,
            asset_ids=record.asset_ids,
            techniques=[TechniqueView.build(item) for item in record.technique_ids],
            first_seen=record.first_seen,
            last_seen=record.last_seen,
            active=record.last_seen >= active_since,
        )


class IncidentCursor(BaseModel):
    before_time: AwareDatetime
    before_id: UUID


class IncidentPage(BaseModel):
    incidents: list[IncidentView]
    next: IncidentCursor | None


class StepView(BaseModel):
    alert_id: UUID
    node_id: UUID
    time: datetime
    asset_id: str
    title: str
    risk_score: float
    repeats: int
    # The most likely stage. The techniques list every possible one.
    tactic: Tactic | None
    techniques: list[TechniqueView]
    # The related earlier step. None means no clear link was found.
    linked_to: UUID | None
    link_score: float | None
    reasons: list[ReasonView]
    possible_path: list[EdgeView]

    @classmethod
    def build(cls, step: Step) -> Self:
        alert = step.alert
        reasons: tuple[Reason, ...] = step.link.reasons if step.link else ()
        return cls(
            alert_id=alert.alert_id,
            node_id=alert.node_id,
            time=alert.time,
            asset_id=alert.asset_id,
            title=alert.title,
            risk_score=alert.risk,
            repeats=step.repeats,
            tactic=step.tactic,
            techniques=[TechniqueView.build(item) for item in alert.techniques],
            linked_to=step.link.to if step.link else None,
            link_score=step.link.score if step.link else None,
            reasons=[ReasonView.model_validate(item) for item in reasons],
            possible_path=[EdgeView.model_validate(edge) for edge in step.path],
        )


class AlertLink(BaseModel):
    """Why an alert joined the incident when it arrived."""

    alert_id: UUID
    linked_to: UUID | None
    link_score: float | None
    reasons: list[ReasonView]


class IncidentDetail(BaseModel):
    incident: IncidentView
    tactics: list[Tactic]
    chain: list[StepView]
    chain_truncated: bool
    # False if some activity is older than the in-memory graph, so paths or links that
    # depend on it may be missing.
    graph_complete: bool
    alert_links: list[AlertLink]

    @staticmethod
    def steps(chain: Chain) -> list[StepView]:
        return [StepView.build(step) for step in chain.steps]

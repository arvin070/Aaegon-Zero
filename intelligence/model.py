"""Graph elements. IDs are deterministic, so repeated events update the same element."""

from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from enum import StrEnum
from typing import Any
from uuid import UUID, uuid5

BUCKET_SECONDS = 3600
MAX_EDGE_EVENTS = 5

_NAMESPACE = UUID("0d3c1f0a-92c4-4f0e-8a57-5d1b6c1f4e90")


class NodeKind(StrEnum):
    DEVICE = "device"
    USER = "user"
    PROCESS = "process"
    FILE = "file"
    IP = "ip"
    APPLICATION = "application"
    ALERT = "alert"
    DECOY = "decoy"


class Relation(StrEnum):
    RUNS = "runs"  # device -> process
    STARTED = "started"  # user -> process
    SPAWNED = "spawned"  # parent process -> child process
    INSTANCE_OF = "instance_of"  # process -> application
    CONNECTED_TO = "connected_to"  # process or device -> IP, or IP -> device
    ADDRESS_OF = "address_of"  # IP -> device
    ACCOUNT_ON = "account_on"  # user -> device
    AUTHENTICATED_TO = "authenticated_to"  # IP -> user, or user -> device
    FAILED_AUTH_TO = "failed_auth_to"  # IP -> user, or user -> device
    CHANGED = "changed"  # process or device -> file
    INTERACTED_WITH = "interacted_with"  # IP -> decoy
    PLACED_ON = "placed_on"  # decoy -> device
    RAISED_ON = "raised_on"  # alert -> device or application
    INVOLVES = "involves"  # alert -> entity in direct evidence
    HAS_CONTEXT = "has_context"  # alert -> entity in sampled, weaker evidence


def node_id(key: str) -> UUID:
    return uuid5(_NAMESPACE, f"node:{key}")


def bucket_start(time: datetime) -> datetime:
    seconds = int(time.timestamp()) // BUCKET_SECONDS * BUCKET_SECONDS
    return datetime.fromtimestamp(seconds, UTC)


@dataclass(slots=True)
class Node:
    id: UUID
    key: str
    kind: NodeKind
    label: str
    asset_id: str | None  # None if the entity is shared between devices.
    first_seen: datetime
    last_seen: datetime
    attributes: dict[str, Any] = field(default_factory=dict)

    def merge(self, other: "Node") -> None:
        self.first_seen = min(self.first_seen, other.first_seen)
        self.last_seen = max(self.last_seen, other.last_seen)
        self.attributes = {**self.attributes, **other.attributes}


@dataclass(slots=True)
class Edge:
    id: UUID
    source: UUID
    target: UUID
    relation: Relation
    qualifier: str  # For example, "tcp/22" or "ssh:password".
    bucket: datetime
    first_seen: datetime
    last_seen: datetime
    count: int = 1
    event_ids: list[str] = field(default_factory=list)

    def merge(self, other: "Edge") -> None:
        self.first_seen = min(self.first_seen, other.first_seen)
        self.last_seen = max(self.last_seen, other.last_seen)
        self.count += other.count
        # Keep the earliest samples, as the database does.
        self.event_ids = (self.event_ids or other.event_ids)[:MAX_EDGE_EVENTS]


class Delta:
    """Graph changes from one batch, combined so each element appears only once."""

    def __init__(self) -> None:
        self.nodes: dict[UUID, Node] = {}
        self.edges: dict[UUID, Edge] = {}

    def add_node(
        self,
        kind: NodeKind,
        key: str,
        label: str,
        asset_id: str | None,
        time: datetime,
        attributes: Mapping[str, Any] | None = None,
    ) -> Node:
        full_key = f"{kind.value}:{key}"
        return self.put_node(
            Node(
                id=node_id(full_key),
                key=full_key,
                kind=kind,
                label=label[:512],
                asset_id=asset_id,
                first_seen=time,
                last_seen=time,
                attributes=dict(attributes or {}),
            )
        )

    def put_node(self, node: Node) -> Node:
        current = self.nodes.get(node.id)
        if current is None:
            self.nodes[node.id] = node
            return node
        current.merge(node)
        return current

    def touch(self, node: Node, time: datetime) -> Node:
        """Add a known node seen at this time, without changing the original."""
        return self.put_node(
            Node(
                id=node.id,
                key=node.key,
                kind=node.kind,
                label=node.label,
                asset_id=node.asset_id,
                first_seen=time,
                last_seen=time,
            )
        )

    def add_edge(
        self,
        source: Node,
        relation: Relation,
        target: Node,
        time: datetime,
        event_id: UUID,
        qualifier: str = "",
    ) -> None:
        if source.id == target.id:
            return
        qualifier = qualifier[:64]
        bucket = bucket_start(time)
        edge_id = uuid5(
            _NAMESPACE,
            f"edge:{source.id}:{relation.value}:{target.id}:{bucket.isoformat()}:"
            f"{qualifier}",
        )
        edge = self.edges.get(edge_id)
        if edge is None:
            self.edges[edge_id] = Edge(
                id=edge_id,
                source=source.id,
                target=target.id,
                relation=relation,
                qualifier=qualifier,
                bucket=bucket,
                first_seen=time,
                last_seen=time,
                event_ids=[str(event_id)],
            )
            return
        edge.first_seen = min(edge.first_seen, time)
        edge.last_seen = max(edge.last_seen, time)
        edge.count += 1
        if len(edge.event_ids) < MAX_EDGE_EVENTS:
            edge.event_ids.append(str(event_id))

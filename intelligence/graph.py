"""In-memory temporal graph, built with NetworkX.

PostgreSQL holds the main copy. This holds recent history for fast traversal.
"""

import heapq
from collections import deque
from collections.abc import Collection, Iterable, Iterator
from dataclasses import dataclass, replace
from datetime import datetime, timedelta
from itertools import count
from uuid import UUID

import networkx as nx

from intelligence.model import Delta, Edge, Node, NodeKind, Relation

# Nodes with more connections, such as DNS servers, say little about what is related.
HUB_DEGREE = 20
ADDRESS_TOLERANCE = timedelta(hours=1)
MAX_VISITED = 5000
MAX_ANCESTRY = 3

# Relationships that an attack could move along, in the direction shown. Others, such
# as "runs", would connect everything on a device.
CAUSAL = frozenset(
    {
        Relation.SPAWNED,
        Relation.STARTED,
        Relation.CONNECTED_TO,
        Relation.ADDRESS_OF,
        Relation.AUTHENTICATED_TO,
        Relation.CHANGED,
    }
)


@dataclass(frozen=True, slots=True)
class Subgraph:
    nodes: list[Node]
    edges: list[Edge]
    truncated: bool


class ThreatGraph:
    def __init__(self) -> None:
        # Edge keys are edge IDs, so each time bucket has its own edge.
        self._graph: nx.MultiDiGraph = nx.MultiDiGraph()

    @property
    def node_count(self) -> int:
        return self._graph.number_of_nodes()

    @property
    def edge_count(self) -> int:
        return self._graph.number_of_edges()

    def apply(self, delta: Delta) -> None:
        for node in delta.nodes.values():
            current = self.node(node.id)
            if current is None:
                self._graph.add_node(
                    node.id, data=replace(node, attributes=dict(node.attributes))
                )
            else:
                current.merge(node)
        for edge in delta.edges.values():
            self._apply_edge(edge)

    def load(self, nodes: Iterable[Node], edges: Iterable[Edge]) -> None:
        for node in nodes:
            self._graph.add_node(node.id, data=node)
        for edge in edges:
            self._apply_edge(edge)

    def _apply_edge(self, edge: Edge) -> None:
        # Skip edges whose nodes are outside the window.
        if edge.source not in self._graph or edge.target not in self._graph:
            return
        current = self._graph.get_edge_data(edge.source, edge.target, edge.id)
        if current is None:
            data = replace(edge, event_ids=list(edge.event_ids))
            self._graph.add_edge(edge.source, edge.target, key=edge.id, data=data)
        else:
            current["data"].merge(edge)

    def prune(self, cutoff: datetime, max_edges: int) -> None:
        edges = sorted(self.edges(), key=lambda edge: edge.last_seen)
        excess = len(edges) - max_edges
        for index, edge in enumerate(edges):
            if index >= excess and edge.last_seen >= cutoff:
                break
            self._graph.remove_edge(edge.source, edge.target, key=edge.id)
        unused = [
            node.id
            for node in self.nodes()
            if self._graph.degree(node.id) == 0
            and (excess > 0 or node.last_seen < cutoff)
        ]
        self._graph.remove_nodes_from(unused)

    def node(self, node_id: UUID) -> Node | None:
        if node_id not in self._graph:
            return None
        return self._graph.nodes[node_id]["data"]

    def nodes(self) -> Iterator[Node]:
        for _, data in self._graph.nodes(data="data"):
            yield data

    def edges(self) -> Iterator[Edge]:
        for _, _, data in self._graph.edges(data="data"):
            yield data

    def outgoing(self, node_id: UUID) -> Iterator[Edge]:
        for _, _, data in self._graph.out_edges(node_id, data="data"):
            yield data

    def incoming(self, node_id: UUID) -> Iterator[Edge]:
        for _, _, data in self._graph.in_edges(node_id, data="data"):
            yield data

    def is_hub(self, node_id: UUID) -> bool:
        if node_id not in self._graph:
            return False
        # Count different neighbours, not repeated edges from different hours.
        neighbours = set(self._graph.successors(node_id))
        neighbours.update(self._graph.predecessors(node_id))
        return len(neighbours) > HUB_DEGREE

    def owner(self, address: UUID, time: datetime) -> UUID | None:
        """Return the device using an address at a time, or None if unclear."""
        if address not in self._graph:
            return None
        owners = {
            edge.target
            for edge in self.outgoing(address)
            if edge.relation is Relation.ADDRESS_OF
            and edge.first_seen - ADDRESS_TOLERANCE
            <= time
            <= edge.last_seen + ADDRESS_TOLERANCE
        }
        return owners.pop() if len(owners) == 1 else None

    def ancestors(self, process: UUID) -> set[UUID]:
        """Return the closest few generations of parent processes."""
        found: set[UUID] = set()
        current = {process}
        for _ in range(MAX_ANCESTRY):
            current = {
                edge.source
                for node_id in current
                if node_id in self._graph
                for edge in self.incoming(node_id)
                if edge.relation is Relation.SPAWNED
            } - found
            found |= current
        return found

    def temporal_path(
        self,
        sources: Collection[UUID],
        targets: Collection[UUID],
        start: datetime,
        end: datetime,
        max_hops: int = 4,
    ) -> list[Edge] | None:
        """Find the earliest path whose steps could have happened in time order.

        Each edge covers up to an hour of activity, so a path is possible, not proven.
        """
        wanted = set(targets)
        order = count()  # Breaks ties, so paths themselves are never compared.
        queue: list[tuple[datetime, int, int, UUID, tuple[Edge, ...]]] = []
        earliest: dict[tuple[UUID, int], datetime] = {}
        for source in sources:
            if source in self._graph:
                earliest[(source, 0)] = start
                heapq.heappush(queue, (start, 0, next(order), source, ()))

        visited = 0
        while queue and visited < MAX_VISITED:
            arrival, hops, _, current, path = heapq.heappop(queue)
            visited += 1
            if path and current in wanted:
                return list(path)
            if hops >= max_hops or (path and self._blocks_path(current)):
                continue
            for edge in self.outgoing(current):
                if (
                    edge.relation not in CAUSAL
                    or edge.last_seen < arrival
                    or edge.first_seen > end
                ):
                    continue
                reached = max(arrival, edge.first_seen)
                if (
                    edge.relation is Relation.ADDRESS_OF
                    and self.owner(current, reached) != edge.target
                ):
                    continue
                state = (edge.target, hops + 1)
                if state in earliest and earliest[state] <= reached:
                    continue
                earliest[state] = reached
                heapq.heappush(
                    queue,
                    (reached, hops + 1, next(order), edge.target, (*path, edge)),
                )
        return None

    def _blocks_path(self, node_id: UUID) -> bool:
        node = self.node(node_id)
        # A busy user account can still be a real step, unlike a busy server.
        return (
            node is not None
            and node.kind in (NodeKind.IP, NodeKind.DEVICE, NodeKind.APPLICATION)
            and self.is_hub(node_id)
        )

    def neighborhood(
        self,
        center: UUID,
        depth: int,
        since: datetime | None,
        until: datetime | None,
        limit: int,
    ) -> Subgraph | None:
        """Return nearby nodes and the relationships active in the time range."""
        root = self.node(center)
        if root is None:
            return None
        nodes: dict[UUID, Node] = {center: root}
        edges: dict[UUID, Edge] = {}
        max_edges = limit * 4
        truncated = False
        queue: deque[tuple[UUID, int]] = deque([(center, 0)])
        while queue:
            current, distance = queue.popleft()
            # Show a hub, but do not expand past it unless it is the starting point.
            if distance >= depth or (distance > 0 and self.is_hub(current)):
                continue
            for edge in (*self.outgoing(current), *self.incoming(current)):
                if (since is not None and edge.last_seen < since) or (
                    until is not None and edge.first_seen > until
                ):
                    continue
                other = edge.target if edge.source == current else edge.source
                if other not in nodes:
                    neighbour = self.node(other)
                    if neighbour is None:
                        continue
                    if len(nodes) >= limit:
                        truncated = True
                        continue
                    nodes[other] = neighbour
                    queue.append((other, distance + 1))
                if len(edges) >= max_edges and edge.id not in edges:
                    truncated = True
                    continue
                edges[edge.id] = edge
        return Subgraph(list(nodes.values()), list(edges.values()), truncated)

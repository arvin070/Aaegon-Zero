"""Entity resolution: decides which events refer to the same real-world thing."""

from collections import deque
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from ipaddress import (
    IPv4Address,
    IPv4Network,
    IPv6Address,
    IPv6Network,
    ip_address,
)

from intelligence.model import Delta, Node, NodeKind

# Allows for the agent's polling delay and the order in which it reads processes.
TIME_TOLERANCE = timedelta(seconds=5)
# If a stop event is missed, stop matching the process after this long.
MAX_PROCESS_AGE = timedelta(hours=24)
MAX_INSTANCES = 10

APPLICATION_PREFIX = "app-"
UNKNOWN_ACCOUNTS = frozenset({"unknown", "<unknown>"})

Address = IPv4Address | IPv6Address
Network = IPv4Network | IPv6Network


@dataclass(slots=True)
class _Instance:
    node: Node
    started: datetime
    stopped: datetime | None = None


class ProcessIndex:
    """Matches a PID at a point in time to one process, because PIDs are reused."""

    def __init__(self) -> None:
        self._instances: dict[tuple[str, int], deque[_Instance]] = {}
        self._boots: dict[str, tuple[str, datetime]] = {}

    def load(self, nodes: Iterable[Node]) -> None:
        """Rebuild the index from saved device and process nodes."""
        for node in sorted(nodes, key=lambda item: item.first_seen):
            attributes = node.attributes
            if node.asset_id is None:
                continue
            if node.kind is NodeKind.DEVICE and "boot_id" in attributes:
                self._boots[node.asset_id] = (
                    attributes["boot_id"],
                    datetime.fromisoformat(attributes["boot_seen_at"]),
                )
            elif node.kind is NodeKind.PROCESS:
                started = datetime.fromisoformat(attributes["started_at"])
                self.start(node.asset_id, attributes["pid"], node, started)
                if "stopped_at" in attributes:
                    stopped = datetime.fromisoformat(attributes["stopped_at"])
                    self.stop(node.asset_id, attributes["pid"], stopped)

    def start(self, asset_id: str, pid: int, node: Node, time: datetime) -> None:
        instances = self._instances.setdefault(
            (asset_id, pid), deque(maxlen=MAX_INSTANCES)
        )
        if all(instance.node.id != node.id for instance in instances):
            instances.append(_Instance(node, time))

    def stop(self, asset_id: str, pid: int, time: datetime) -> Node | None:
        instance = self._find(asset_id, pid, time)
        if instance is None:
            return None
        if instance.stopped is None:
            instance.stopped = time
        return instance.node

    def resolve(self, asset_id: str, pid: int | None, time: datetime) -> Node | None:
        if pid is None:
            return None
        instance = self._find(asset_id, pid, time)
        return instance.node if instance else None

    def record_boot(self, asset_id: str, boot_id: str, time: datetime) -> datetime:
        """Return when this boot was first seen. PIDs start again after a reboot."""
        current = self._boots.get(asset_id)
        if current is None or (current[0] != boot_id and time > current[1]):
            current = self._boots[asset_id] = (boot_id, time)
        return current[1]

    def prune(self, cutoff: datetime) -> None:
        for key, instances in list(self._instances.items()):
            recent = [item for item in instances if item.started >= cutoff]
            if recent:
                self._instances[key] = deque(recent, maxlen=MAX_INSTANCES)
            else:
                del self._instances[key]

    def _find(self, asset_id: str, pid: int, time: datetime) -> _Instance | None:
        boot = self._boots.get(asset_id)
        candidates = [
            instance
            for instance in self._instances.get((asset_id, pid), ())
            if instance.started <= time + TIME_TOLERANCE
            and time - instance.started <= MAX_PROCESS_AGE
            and (instance.stopped is None or time <= instance.stopped + TIME_TOLERANCE)
            # A process from before the last reboot cannot be running after it.
            and (
                boot is None
                or time < boot[1]
                or instance.started >= boot[1] - TIME_TOLERANCE
            )
        ]
        return max(candidates, key=lambda item: item.started, default=None)


class AddressResolver:
    def __init__(self, shared_networks: Sequence[Network]) -> None:
        self._shared = tuple(shared_networks)

    def is_shared(self, address: Address) -> bool:
        """Whether every device would use this address for the same machine."""
        return address.is_global or any(
            address in network
            for network in self._shared
            if network.version == address.version
        )

    def add(
        self, delta: Delta, asset_id: str, value: Address | str, time: datetime
    ) -> Node | None:
        address = ip_address(str(value))
        if (
            address.is_loopback
            or address.is_link_local
            or address.is_multicast
            or address.is_unspecified
        ):
            return None
        text = str(address)
        if self.is_shared(address):
            return delta.add_node(NodeKind.IP, text, text, None, time)
        return delta.add_node(NodeKind.IP, f"{asset_id}:{text}", text, asset_id, time)


def add_asset(delta: Delta, asset_id: str, time: datetime) -> Node:
    kind = (
        NodeKind.APPLICATION
        if asset_id.startswith(APPLICATION_PREFIX)
        else NodeKind.DEVICE
    )
    return delta.add_node(kind, asset_id, asset_id, asset_id, time)


def add_user(delta: Delta, asset_id: str, name: str, time: datetime) -> Node | None:
    """Add a local account. The same name on another device is a separate account."""
    if name in UNKNOWN_ACCOUNTS:
        return None
    return delta.add_node(NodeKind.USER, f"{asset_id}:{name}", name, asset_id, time)


def add_program(delta: Delta, asset_id: str, executable: str, time: datetime) -> Node:
    """Add a program, identified by its full path or, if unavailable, its name.

    A name alone is never matched to a path, because a harmful program can copy a
    trusted program's name.
    """
    identity = executable if executable.startswith("/") else f"name:{executable}"
    return delta.add_node(
        NodeKind.APPLICATION, f"{asset_id}:{identity}", executable, asset_id, time
    )

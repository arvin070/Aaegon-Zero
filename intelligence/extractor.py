from collections.abc import Sequence
from datetime import datetime, timedelta

from intelligence.model import Delta, Node, NodeKind, Relation
from intelligence.resolver import (
    AddressResolver,
    ProcessIndex,
    add_asset,
    add_program,
    add_user,
)
from shared.events import (
    AuthenticationPayload,
    DeceptionPayload,
    Event,
    FilePayload,
    HeartbeatPayload,
    NetworkPayload,
    NormalizedEvent,
    ProcessPayload,
)

# Matches detection: much older timestamps are unreliable.
MAX_EVENT_AGE = timedelta(days=7)


def effective_time(normalized: NormalizedEvent) -> datetime | None:
    """Return the event's time, or None if it is too old to trust."""
    # A device clock running ahead must not put events in the future.
    time = min(normalized.event_time, normalized.received_at)
    return time if time >= normalized.received_at - MAX_EVENT_AGE else None


def _name(executable: str) -> str:
    return executable.rsplit("/", 1)[-1]


class Extractor:
    def __init__(self, processes: ProcessIndex, addresses: AddressResolver) -> None:
        self._processes = processes
        self._addresses = addresses

    def register(self, normalized: NormalizedEvent) -> None:
        """Index new processes first, since events in a batch can refer to them."""
        event = normalized.event
        payload = event.payload
        time = effective_time(normalized)
        if time is None:
            return
        if isinstance(payload, HeartbeatPayload):
            self._processes.record_boot(event.asset_id, str(payload.boot_id), time)
        elif isinstance(payload, ProcessPayload) and payload.action == "started":
            node = self._add_process(Delta(), event, payload, time)
            self._processes.start(event.asset_id, payload.pid, node, time)

    def extract(self, normalized: NormalizedEvent, delta: Delta) -> list[Node]:
        """Add an event to the delta.

        Returns the specific entities involved. The device is left out, because it
        would link every event on it.
        """
        event = normalized.event
        time = effective_time(normalized)
        if time is None:
            return []
        device = add_asset(delta, event.asset_id, time)
        match event.payload:
            case ProcessPayload() as payload:
                entities = self._process(delta, device, event, payload, time)
            case NetworkPayload() as payload:
                entities = self._network(delta, device, event, payload, time)
            case AuthenticationPayload() as payload:
                entities = self._authentication(delta, device, event, payload, time)
            case FilePayload() as payload:
                entities = self._file(delta, device, event, payload, time)
            case DeceptionPayload() as payload:
                entities = self._deception(delta, event, payload, time)
            case HeartbeatPayload() as payload:
                self._heartbeat(device, event, payload, time)
                entities = []
            case _:
                entities = []
        return [entity for entity in entities if entity is not None]

    @staticmethod
    def _add_process(
        delta: Delta, event: Event, payload: ProcessPayload, time: datetime
    ) -> Node:
        return delta.add_node(
            NodeKind.PROCESS,
            f"{event.asset_id}:{event.event_id}",
            f"{_name(payload.executable)} ({payload.pid})",
            event.asset_id,
            time,
            {
                "pid": payload.pid,
                "executable": payload.executable,
                "started_at": time.isoformat(),
            },
        )

    def _resolve(
        self, delta: Delta, asset_id: str, pid: int | None, time: datetime
    ) -> Node | None:
        node = self._processes.resolve(asset_id, pid, time)
        return delta.touch(node, time) if node else None

    def _process(
        self,
        delta: Delta,
        device: Node,
        event: Event,
        payload: ProcessPayload,
        time: datetime,
    ) -> Sequence[Node | None]:
        if payload.action == "stopped":
            known = self._processes.stop(event.asset_id, payload.pid, time)
            if known is None:
                return []
            stopped = delta.touch(known, time)
            stopped.attributes["stopped_at"] = time.isoformat()
            return [stopped]

        process = self._add_process(delta, event, payload, time)
        program = add_program(delta, event.asset_id, payload.executable, time)
        delta.add_edge(device, Relation.RUNS, process, time, event.event_id)
        delta.add_edge(process, Relation.INSTANCE_OF, program, time, event.event_id)

        parent = self._resolve(delta, event.asset_id, payload.parent_pid, time)
        if parent is not None:
            delta.add_edge(parent, Relation.SPAWNED, process, time, event.event_id)
        user = (
            add_user(delta, event.asset_id, payload.username, time)
            if payload.username
            else None
        )
        if user is not None:
            delta.add_edge(user, Relation.STARTED, process, time, event.event_id)
            delta.add_edge(user, Relation.ACCOUNT_ON, device, time, event.event_id)
        return [process, user]

    def _network(
        self,
        delta: Delta,
        device: Node,
        event: Event,
        payload: NetworkPayload,
        time: datetime,
    ) -> Sequence[Node | None]:
        inbound = payload.direction == "inbound"
        local_ip = payload.destination_ip if inbound else payload.source_ip
        remote_ip = payload.source_ip if inbound else payload.destination_ip

        local = self._addresses.add(delta, event.asset_id, local_ip, time)
        # Only addresses shared between devices can link one device to another.
        if local is not None and local.asset_id is None:
            delta.add_edge(local, Relation.ADDRESS_OF, device, time, event.event_id)

        remote = self._addresses.add(delta, event.asset_id, remote_ip, time)
        process = self._resolve(delta, event.asset_id, payload.pid, time)
        if remote is None:
            return [process]
        qualifier = payload.protocol
        if payload.destination_port is not None:
            qualifier += f"/{payload.destination_port}"
        source, target = (remote, device) if inbound else (process or device, remote)
        delta.add_edge(
            source, Relation.CONNECTED_TO, target, time, event.event_id, qualifier
        )
        return [process, remote]

    def _authentication(
        self,
        delta: Delta,
        device: Node,
        event: Event,
        payload: AuthenticationPayload,
        time: datetime,
    ) -> Sequence[Node | None]:
        relation = (
            Relation.AUTHENTICATED_TO
            if payload.outcome == "success"
            else Relation.FAILED_AUTH_TO
        )
        user = add_user(delta, event.asset_id, payload.username, time)
        remote = (
            self._addresses.add(delta, event.asset_id, payload.source_ip, time)
            if payload.source_ip is not None
            else None
        )
        if user is not None:
            delta.add_edge(user, Relation.ACCOUNT_ON, device, time, event.event_id)
        # If the account is unknown, link the address to the device instead.
        source, target = (remote, user or device) if remote else (user, device)
        if source is not None:
            delta.add_edge(
                source, relation, target, time, event.event_id, payload.method
            )
        return [user, remote]

    def _file(
        self,
        delta: Delta,
        device: Node,
        event: Event,
        payload: FilePayload,
        time: datetime,
    ) -> Sequence[Node | None]:
        attributes = {"last_action": payload.action}
        if payload.sha256:
            attributes["sha256"] = payload.sha256
        file = delta.add_node(
            NodeKind.FILE,
            f"{event.asset_id}:{payload.path}",
            payload.path,
            event.asset_id,
            time,
            attributes,
        )
        process = self._resolve(delta, event.asset_id, payload.pid, time)
        delta.add_edge(
            process or device,
            Relation.CHANGED,
            file,
            time,
            event.event_id,
            payload.action,
        )
        return [file, process]

    def _deception(
        self, delta: Delta, event: Event, payload: DeceptionPayload, time: datetime
    ) -> Sequence[Node | None]:
        decoy = delta.add_node(
            NodeKind.DECOY,
            payload.decoy_id,
            f"{payload.template} {payload.decoy_kind} decoy",
            payload.placed_on,
            time,
            {"decoy_kind": payload.decoy_kind, "template": payload.template},
        )
        # A stolen decoy account links its use back to where it was placed.
        placed_on = add_asset(delta, payload.placed_on, time)
        delta.add_edge(decoy, Relation.PLACED_ON, placed_on, time, event.event_id)
        if payload.source_ip is None:
            return [decoy]
        remote = self._addresses.add(delta, event.asset_id, payload.source_ip, time)
        if remote is not None:
            delta.add_edge(
                remote,
                Relation.INTERACTED_WITH,
                decoy,
                time,
                event.event_id,
                payload.interaction.value,
            )
        return [decoy, remote]

    def _heartbeat(
        self, device: Node, event: Event, payload: HeartbeatPayload, time: datetime
    ) -> None:
        boot_id = str(payload.boot_id)
        seen_at = self._processes.record_boot(event.asset_id, boot_id, time)
        if time < seen_at:
            return  # A late heartbeat from an earlier boot.
        device.attributes.update(
            hostname=payload.hostname,
            operating_system=payload.operating_system,
            boot_id=boot_id,
            boot_seen_at=seen_at.isoformat(),
        )

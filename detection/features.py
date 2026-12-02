"""One-minute behavioural features for one asset.

Change FEATURE_VERSION whenever a feature is added, removed or changes meaning.
Stored windows and models from other versions are then ignored.
"""

import math
from collections import Counter, defaultdict
from collections.abc import Mapping, Sequence
from uuid import UUID

import numpy as np
from numpy.typing import NDArray

from shared.events import (
    AuthenticationPayload,
    Event,
    NetworkPayload,
    ProcessPayload,
)

FEATURE_VERSION = "1"
WINDOW_SECONDS = 60

Vector = NDArray[np.float64]

PROCESS_FEATURES = (
    "process_started",
    "process_stopped",
    "process_unique_names",
    "process_unique_users",
    "process_root_started",
    "process_shells_started",
)
NETWORK_FEATURES = (
    "network_connections",
    "network_inbound",
    "network_outbound",
    "network_udp_ratio",
    "network_remote_hosts",
    "network_inbound_ports",
    "network_outbound_ports",
    "network_max_per_host",
    "network_max_ports_per_host",
    "network_outbound_port_entropy",
    "network_privileged_port_ratio",
)
AUTH_FEATURES = (
    "auth_failures",
    "auth_successes",
    "auth_failed_users",
    "auth_failed_sources",
    "auth_max_failures_per_source",
    "auth_remote_successes",
)
FEATURES = PROCESS_FEATURES + NETWORK_FEATURES + AUTH_FEATURES

_SHELLS = frozenset({"sh", "bash", "dash", "zsh", "fish", "ksh"})
_MAX_DISTINCT = 10_000
_MAX_EVIDENCE = 32


def to_vector(features: Mapping[str, float], names: Sequence[str] = FEATURES) -> Vector:
    return np.array([features[name] for name in names], dtype=np.float64)


def label(feature: str) -> str:
    return feature.replace("_", " ")


def executable_name(executable: str) -> str:
    return executable.rsplit("/", 1)[-1]


def _entropy(counts: Counter[int]) -> float:
    total = counts.total()
    if total == 0:
        return 0.0
    # max() avoids returning -0.0 when there is only one port.
    return max(
        0.0, -sum(n / total * math.log2(n / total) for n in counts.values())
    )


class NetworkWindow:
    """Connection patterns, calculated the same way for live data and datasets.

    Uses only what the agent can observe. Addresses affect only the counts, so a
    classifier cannot memorize the attackers in a training dataset.
    """

    __slots__ = (
        "_total", "_inbound", "_udp", "_privileged", "_hosts", "_host_ports",
        "_inbound_ports", "_outbound_ports",
    )  # fmt: skip

    def __init__(self) -> None:
        self._total = self._inbound = self._udp = self._privileged = 0
        self._hosts: Counter[str] = Counter()
        self._host_ports: defaultdict[str, set[int]] = defaultdict(set)
        self._inbound_ports: set[int] = set()
        self._outbound_ports: Counter[int] = Counter()

    def add(self, *, inbound: bool, udp: bool, remote_ip: str, port: int) -> None:
        """Add a connection. port is the service port: the connection's destination."""
        self._total += 1
        self._inbound += inbound
        self._udp += udp
        self._privileged += port < 1024
        # Bounds memory during floods with many spoofed source addresses.
        if remote_ip in self._hosts or len(self._hosts) < _MAX_DISTINCT:
            self._hosts[remote_ip] += 1
            self._host_ports[remote_ip].add(port)
        if inbound:
            self._inbound_ports.add(port)
        else:
            self._outbound_ports[port] += 1

    def features(self) -> dict[str, float]:
        total = max(1, self._total)
        return {
            "network_connections": float(self._total),
            "network_inbound": float(self._inbound),
            "network_outbound": float(self._total - self._inbound),
            "network_udp_ratio": self._udp / total,
            "network_remote_hosts": float(len(self._hosts)),
            "network_inbound_ports": float(len(self._inbound_ports)),
            "network_outbound_ports": float(len(self._outbound_ports)),
            "network_max_per_host": float(max(self._hosts.values(), default=0)),
            "network_max_ports_per_host": float(
                max((len(ports) for ports in self._host_ports.values()), default=0)
            ),
            "network_outbound_port_entropy": _entropy(self._outbound_ports),
            "network_privileged_port_ratio": self._privileged / total,
        }


class FeatureWindow:
    """Collects process, network and authentication activity for one minute."""

    def __init__(self) -> None:
        self._network = NetworkWindow()
        self._started = self._stopped = self._root = self._shells = 0
        self._names: set[str] = set()
        self._users: set[str] = set()
        self._failures = self._successes = self._remote_successes = 0
        self._failed_users: set[str] = set()
        self._failed_sources: Counter[str] = Counter()
        self._evidence: defaultdict[str, list[UUID]] = defaultdict(list)

    def add(self, event: Event) -> None:
        payload = event.payload
        match payload:
            case ProcessPayload():
                self._add_process(payload)
            case NetworkPayload():
                if payload.protocol == "icmp" or payload.destination_port is None:
                    return
                inbound = payload.direction == "inbound"
                remote = payload.source_ip if inbound else payload.destination_ip
                self._network.add(
                    inbound=inbound,
                    udp=payload.protocol == "udp",
                    remote_ip=str(remote),
                    port=payload.destination_port,
                )
            case AuthenticationPayload():
                self._add_authentication(payload)
            case _:
                return
        # Feature names start with these prefixes, which links features to evidence.
        prefix = "auth" if payload.kind == "authentication" else payload.kind
        evidence = self._evidence[prefix]
        if len(evidence) < _MAX_EVIDENCE:
            evidence.append(event.event_id)

    def _add_process(self, payload: ProcessPayload) -> None:
        if payload.action == "stopped":
            self._stopped += 1
            return
        name = executable_name(payload.executable)
        self._started += 1
        self._root += payload.username == "root"
        self._shells += name in _SHELLS
        if len(self._names) < _MAX_DISTINCT:
            self._names.add(name)
        if payload.username and len(self._users) < _MAX_DISTINCT:
            self._users.add(payload.username)

    def _add_authentication(self, payload: AuthenticationPayload) -> None:
        if payload.outcome == "success":
            self._successes += 1
            self._remote_successes += payload.source_ip is not None
            return
        self._failures += 1
        if len(self._failed_users) < _MAX_DISTINCT:
            self._failed_users.add(payload.username)
        source = str(payload.source_ip or "local")
        if source in self._failed_sources or len(self._failed_sources) < _MAX_DISTINCT:
            self._failed_sources[source] += 1

    def features(self) -> dict[str, float]:
        return {
            "process_started": float(self._started),
            "process_stopped": float(self._stopped),
            "process_unique_names": float(len(self._names)),
            "process_unique_users": float(len(self._users)),
            "process_root_started": float(self._root),
            "process_shells_started": float(self._shells),
            **self._network.features(),
            "auth_failures": float(self._failures),
            "auth_successes": float(self._successes),
            "auth_failed_users": float(len(self._failed_users)),
            "auth_failed_sources": float(len(self._failed_sources)),
            "auth_max_failures_per_source": float(
                max(self._failed_sources.values(), default=0)
            ),
            "auth_remote_successes": float(self._remote_successes),
        }

    def evidence(self, features: Sequence[str]) -> tuple[UUID, ...]:
        """Return sample events of the types behind these features."""
        prefixes = dict.fromkeys(feature.split("_", 1)[0] for feature in features)
        return tuple(
            event_id
            for prefix in prefixes
            for event_id in self._evidence.get(prefix, ())
        )

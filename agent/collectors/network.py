import os
import socket
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Literal

import psutil

from agent.collectors.base import Collection, Observation
from shared.events import NetworkPayload

_ACTIVE_TCP = frozenset(
    {psutil.CONN_ESTABLISHED, psutil.CONN_SYN_SENT, psutil.CONN_SYN_RECV}
)
_Key = tuple[int, tuple[str, int], tuple[str, int]]


def _address(value: str) -> IPv4Address | IPv6Address:
    address = ip_address(value)
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return address.ipv4_mapped
    return address


class NetworkCollector:
    """Reports new non-loopback connections. Reads metadata only, never packets.

    Covers TCP and connected UDP sockets. Connections that open and close between
    two polls are missed, and the PID is unknown for other users' processes.
    """

    name = "network"

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self._known: set[_Key] = set()

    def collect(self) -> Collection:
        connections = psutil.net_connections(kind="inet")
        listening = {
            connection.laddr.port
            for connection in connections
            if connection.status == psutil.CONN_LISTEN
        }
        current: set[_Key] = set()
        observations: list[Observation] = []

        for connection in connections:
            if not connection.laddr or not connection.raddr:
                continue
            is_tcp = connection.type == socket.SOCK_STREAM
            if is_tcp and connection.status not in _ACTIVE_TCP:
                continue
            local, remote = connection.laddr, connection.raddr
            key = (int(connection.type), tuple(local), tuple(remote))
            if key in current:
                continue
            current.add(key)
            # Skip the agent's own uploads so that telemetry does not create telemetry.
            if key in self._known or connection.pid == os.getpid():
                continue
            local_ip, remote_ip = _address(local.ip), _address(remote.ip)
            if remote_ip.is_loopback:
                continue

            inbound = is_tcp and local.port in listening
            direction: Literal["inbound", "outbound"] = (
                "inbound" if inbound else "outbound"
            )
            source, destination = (
                ((remote_ip, remote.port), (local_ip, local.port))
                if inbound
                else ((local_ip, local.port), (remote_ip, remote.port))
            )
            observations.append(
                Observation(
                    NetworkPayload(
                        direction=direction,
                        protocol="tcp" if is_tcp else "udp",
                        source_ip=source[0],
                        source_port=source[1],
                        destination_ip=destination[0],
                        destination_port=destination[1],
                        pid=connection.pid,
                    )
                )
            )

        self._known = current
        return Collection(observations)

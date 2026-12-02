import platform
import time
from pathlib import Path
from uuid import UUID

from agent import __version__
from agent.buffer import EventBuffer
from agent.collectors.base import Collection, Observation, clean
from shared.events import HeartbeatPayload


def _operating_system() -> str:
    try:
        return platform.freedesktop_os_release()["PRETTY_NAME"]
    except (OSError, KeyError):
        return platform.system()


class HeartbeatCollector:
    name = "heartbeat"

    def __init__(self, interval: float, buffer: EventBuffer) -> None:
        self.interval = interval
        self._buffer = buffer
        self._operating_system = clean(_operating_system())
        self._boot_id = UUID(
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        )

    def collect(self) -> Collection:
        buffered, dropped = self._buffer.stats()
        host = platform.uname()
        return Collection(
            [
                Observation(
                    HeartbeatPayload(
                        agent_version=__version__,
                        hostname=clean(host.node),
                        operating_system=self._operating_system,
                        kernel=clean(host.release),
                        architecture=clean(host.machine),
                        boot_id=self._boot_id,
                        uptime_seconds=int(time.clock_gettime(time.CLOCK_BOOTTIME)),
                        buffered_events=buffered,
                        dropped_events=dropped,
                    )
                )
            ]
        )

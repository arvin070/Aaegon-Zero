import os
from pathlib import Path
from uuid import UUID

import psutil

from agent.collectors.base import Collection, Observation, clean
from agent.procfs import ProcessStat, read_stat
from shared.events import ProcessPayload

_Key = tuple[int, int]  # PID and start time, so a reused PID counts as a new process.


class ProcessCollector:
    """Finds started and stopped processes by comparing snapshots.

    Processes that start and exit between two polls are missed. Command lines are
    never read because they often contain credentials.
    """

    name = "processes"

    def __init__(self, interval: float) -> None:
        self.interval = interval
        self._known: dict[_Key, ProcessPayload | None] | None = None
        self._boot_id = UUID(
            Path("/proc/sys/kernel/random/boot_id").read_text(encoding="ascii").strip()
        )

    def collect(self) -> Collection:
        previous = self._known
        current: dict[_Key, ProcessPayload | None] = {}
        observations: list[Observation] = []

        for pid in psutil.pids():
            stat = read_stat(pid)
            if stat is None or stat.zombie:
                continue
            key = (pid, stat.start_ticks)
            if previous is not None and key in previous:
                current[key] = previous[key]
                continue
            payload = None if stat.kernel_thread else self._describe(pid, stat)
            current[key] = payload
            # The first snapshot is only a baseline.
            if previous is not None and payload is not None:
                observations.append(Observation(payload))

        for key, payload in (previous or {}).items():
            if key not in current and payload is not None:
                stopped = payload.model_copy(update={"action": "stopped"})
                observations.append(Observation(stopped))

        self._known = current
        return Collection(observations)

    def _describe(self, pid: int, stat: ProcessStat) -> ProcessPayload:
        try:
            username = clean(psutil.Process(pid).username())
        except psutil.Error:
            username = None
        try:
            executable = os.readlink(f"/proc/{pid}/exe")
        except OSError:
            # Other users' paths need CAP_SYS_PTRACE, which would also allow reading
            # their memory. Use the process name instead.
            executable = stat.comm
        return ProcessPayload(
            action="started",
            pid=pid,
            parent_pid=stat.parent_pid,
            executable=clean(executable, 4096),
            username=username,
            start_ticks=stat.start_ticks,
            boot_id=self._boot_id,
        )

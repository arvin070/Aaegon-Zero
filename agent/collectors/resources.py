import os

import psutil

from agent.collectors.base import Collection, Observation, clean
from agent.procfs import read_stat
from shared.events import ProcessUsage, ResourcePayload

TOP_PROCESSES = 5


class ResourceCollector:
    name = "resources"

    def __init__(self, interval: float) -> None:
        self.interval = interval
        # The first CPU reading only sets the baseline.
        psutil.cpu_percent(interval=None)

    def collect(self) -> Collection:
        memory = psutil.virtual_memory()
        payload = ResourcePayload(
            cpu_percent=min(100.0, max(0.0, psutil.cpu_percent(interval=None))),
            memory_percent=memory.percent,
            memory_used_bytes=memory.used,
            memory_total_bytes=memory.total,
            load_1m=os.getloadavg()[0],
            process_count=len(psutil.pids()),
            top_processes=self._top_processes(),
        )
        return Collection([Observation(payload)])

    @staticmethod
    def _top_processes() -> tuple[ProcessUsage, ...]:
        # process_iter caches Process objects, which per-process CPU deltas need.
        samples: list[tuple[float, int, psutil.Process]] = []
        for process in psutil.process_iter():
            try:
                with process.oneshot():
                    samples.append(
                        (
                            process.cpu_percent(interval=None),
                            process.memory_info().rss,
                            process,
                        )
                    )
            except psutil.Error:
                continue
        samples.sort(key=lambda sample: sample[:2], reverse=True)

        usage: list[ProcessUsage] = []
        for cpu, memory, process in samples[:TOP_PROCESSES]:
            stat = read_stat(process.pid)
            # is_running() is False if the PID now belongs to another process.
            if stat is None or not process.is_running():
                continue
            usage.append(
                ProcessUsage(
                    pid=process.pid,
                    name=clean(stat.comm),
                    cpu_percent=max(0.0, cpu),
                    memory_bytes=memory,
                )
            )
        return tuple(usage)

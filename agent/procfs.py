"""Minimal /proc reader that never touches command lines or environments."""

from dataclasses import dataclass
from pathlib import Path

_PF_KTHREAD = 0x00200000


@dataclass(frozen=True, slots=True)
class ProcessStat:
    comm: str
    parent_pid: int
    start_ticks: int
    kernel_thread: bool
    zombie: bool


def read_stat(pid: int) -> ProcessStat | None:
    """Return None if the process has exited or cannot be read."""
    try:
        data = Path(f"/proc/{pid}/stat").read_bytes()
    except OSError:
        return None
    # comm can contain spaces and parentheses, so split on the outermost pair.
    comm_end = data.rindex(b")")
    comm = data[data.index(b"(") + 1 : comm_end]
    fields = data[comm_end + 2 :].split()
    return ProcessStat(
        comm=comm.decode("utf-8", "backslashreplace"),
        parent_pid=int(fields[1]),
        # Clock ticks since boot: unlike wall-clock time, unaffected by clock changes.
        start_ticks=int(fields[19]),
        kernel_thread=bool(int(fields[6]) & _PF_KTHREAD),
        zombie=fields[0] in (b"Z", b"X"),
    )

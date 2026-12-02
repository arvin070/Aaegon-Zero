"""File integrity monitoring. Only hashes and metadata leave the host."""

import hashlib
import json
import logging
import os
import stat
from collections.abc import Sequence
from dataclasses import asdict, dataclass, field
from pathlib import Path
from typing import Literal

from agent.buffer import EventBuffer
from agent.collectors.base import Collection, Observation, clean
from shared.events import FilePayload, Severity

logger = logging.getLogger(__name__)

MAX_FILES = 5000
MAX_HASH_BYTES = 32 * 1024 * 1024
_BASELINE = "file_baseline"


@dataclass(frozen=True, slots=True)
class _Record:
    mode: int
    uid: int
    gid: int
    size: int
    inode: int
    mtime_ns: int
    ctime_ns: int
    sha256: str | None = None

    def same_inode_state(self, other: "_Record") -> bool:
        return (
            self.mode, self.uid, self.gid, self.size,
            self.inode, self.mtime_ns, self.ctime_ns,
        ) == (
            other.mode, other.uid, other.gid, other.size,
            other.inode, other.mtime_ns, other.ctime_ns,
        )

    def changed_from(self, old: "_Record") -> bool:
        if (self.mode, self.uid, self.gid) != (old.mode, old.uid, old.gid):
            return True
        if self.sha256 is not None and old.sha256 is not None:
            return self.sha256 != old.sha256
        # Without both hashes, fall back to metadata.
        return (self.size, self.mtime_ns) != (old.size, old.mtime_ns)


@dataclass(slots=True)
class _Scan:
    files: dict[str, _Record] = field(default_factory=dict)
    unreadable: set[str] = field(default_factory=set)
    truncated: bool = False


def _hash_file(path: str) -> str | None:
    """Hash a regular file without following symlinks or blocking on special files."""
    try:
        descriptor = os.open(
            path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC
        )
        with open(descriptor, "rb") as file:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return None
            digest = hashlib.sha256()
            remaining = MAX_HASH_BYTES
            while chunk := file.read(min(1024 * 1024, remaining + 1)):
                remaining -= len(chunk)
                if remaining < 0:
                    return None  # The file grew past the limit while being read.
                digest.update(chunk)
            return digest.hexdigest()
    except OSError:
        return None


class FileCollector:
    """Compares watched paths with a saved baseline, including across restarts."""

    name = "files"

    def __init__(
        self, interval: float, paths: Sequence[Path], buffer: EventBuffer
    ) -> None:
        self.interval = interval
        self._paths = sorted({str(path) for path in paths})
        self._buffer = buffer
        self._reported: tuple[frozenset[str], bool] = (frozenset(), False)

    def collect(self) -> Collection:
        previous = self._load()
        scan = self._scan(previous or {})
        self._report_gaps(scan)

        if previous is None:
            logger.info("file_baseline_created", extra={"file_count": len(scan.files)})
            return Collection(state=self._dump(scan.files))

        observations: list[Observation] = []
        for path, record in scan.files.items():
            old = previous.get(path)
            if old is None:
                observations.append(self._observe("created", path, record))
            elif record.changed_from(old):
                observations.append(self._observe("modified", path, record))

        for path, old in previous.items():
            if path in scan.files:
                continue
            if scan.truncated or self._is_hidden(path, scan.unreadable):
                # Not seeing a file here does not mean it was deleted.
                scan.files[path] = old
            else:
                observations.append(self._observe("deleted", path, None))

        if scan.files == previous:
            return Collection()
        return Collection(observations, state=self._dump(scan.files))

    def _load(self) -> dict[str, _Record] | None:
        raw = self._buffer.get_state(_BASELINE)
        if raw is None:
            return None
        baseline = json.loads(raw)
        if baseline["paths"] != self._paths:
            return None  # The watched paths changed, so start a new baseline.
        return {path: _Record(**record) for path, record in baseline["files"].items()}

    def _dump(self, files: dict[str, _Record]) -> dict[str, str]:
        records = {path: asdict(record) for path, record in files.items()}
        return {_BASELINE: json.dumps({"paths": self._paths, "files": records})}

    def _scan(self, previous: dict[str, _Record]) -> _Scan:
        scan = _Scan()
        pending = list(reversed(self._paths))
        while pending:
            path = pending.pop()
            try:
                info = os.lstat(path)
            except (FileNotFoundError, NotADirectoryError):
                continue
            except OSError:
                scan.unreadable.add(path)
                continue

            if stat.S_ISDIR(info.st_mode):
                try:
                    names = sorted(os.listdir(path), reverse=True)
                except FileNotFoundError:
                    continue
                except OSError:
                    # The directory's own metadata still shows entries added or removed.
                    scan.unreadable.add(path)
                else:
                    pending.extend(os.path.join(path, name) for name in names)
                    continue

            if path in scan.files:
                continue  # Reached through overlapping watched paths.
            if len(scan.files) >= MAX_FILES:
                scan.truncated = True
                break
            scan.files[path] = self._record(path, info, previous.get(path))
        return scan

    @staticmethod
    def _record(path: str, info: os.stat_result, old: _Record | None) -> _Record:
        values = {
            "mode": info.st_mode,
            "uid": info.st_uid,
            "gid": info.st_gid,
            "size": info.st_size,
            "inode": info.st_ino,
            "mtime_ns": info.st_mtime_ns,
            "ctime_ns": info.st_ctime_ns,
        }
        record = _Record(**values)
        # User programs cannot set ctime directly, so a match means no need to rehash.
        if old is not None and record.same_inode_state(old):
            return old
        if stat.S_ISREG(info.st_mode) and info.st_size <= MAX_HASH_BYTES:
            return _Record(**values, sha256=_hash_file(path))
        return record

    @staticmethod
    def _is_hidden(path: str, unreadable: set[str]) -> bool:
        return any(
            path == parent or path.startswith(f"{parent.rstrip('/')}/")
            for parent in unreadable
        )

    def _report_gaps(self, scan: _Scan) -> None:
        gaps = (frozenset(scan.unreadable), scan.truncated)
        if gaps != self._reported:
            self._reported = gaps
            logger.warning(
                "file_coverage_changed",
                extra={
                    "unreadable_paths": sorted(clean(p, 4096) for p in scan.unreadable),
                    "file_limit_reached": scan.truncated,
                },
            )

    @staticmethod
    def _observe(
        action: Literal["created", "modified", "deleted"],
        path: str,
        record: _Record | None,
    ) -> Observation:
        return Observation(
            FilePayload(
                action=action,
                path=clean(path, 4096),
                sha256=record.sha256 if record else None,
                mode=record.mode if record else None,
                uid=record.uid if record else None,
                gid=record.gid if record else None,
                size_bytes=record.size if record else None,
            ),
            Severity.MEDIUM,
        )

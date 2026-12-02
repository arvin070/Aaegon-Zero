"""Local decoy files, and monitoring of their use with inotify.

inotify shows that a file was used, but not by whom. Backups, indexing and virus scans
can also trigger it.
"""

import ctypes
import hashlib
import logging
import os
import stat
import struct
from collections.abc import Callable, Iterator
from contextlib import contextmanager
from enum import IntFlag
from pathlib import Path
from typing import Literal

from shared.events import DecoyInteraction

logger = logging.getLogger(__name__)

MAX_FILE_BYTES = 4096
_EVENT = struct.Struct("iIII")
_READ_SIZE = 64 * 1024

RemovalResult = Literal["removed", "missing", "changed"]


class _Mask(IntFlag):
    MODIFY = 0x002
    MOVE_SELF = 0x800
    DELETE_SELF = 0x400
    OPEN = 0x020
    OVERFLOW = 0x4000
    IGNORED = 0x8000


_WATCHED = _Mask.OPEN | _Mask.MODIFY | _Mask.DELETE_SELF | _Mask.MOVE_SELF


class DecoyFileError(Exception):
    """A decoy file could not be created or removed safely."""


class DecoyFileStore:
    """Creates and removes files in one dedicated directory.

    It never overwrites a file, follows a symlink, or deletes a file whose content is
    not exactly what it wrote.
    """

    def __init__(self, root: Path) -> None:
        self._root = root

    def path(self, filename: str) -> Path:
        if filename != os.path.basename(filename) or filename in ("", ".", ".."):
            raise DecoyFileError("Invalid decoy filename")
        return self._root / filename

    @contextmanager
    def _directory(self) -> Iterator[int]:
        # Using the open directory means it cannot be swapped part way through.
        try:
            descriptor = os.open(
                self._root, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
            )
        except OSError as error:
            raise DecoyFileError("The decoy file directory is unavailable") from error
        try:
            yield descriptor
        finally:
            os.close(descriptor)

    def create(self, filename: str, content: str) -> None:
        """Create the file. If it was already created before a crash, keep it."""
        self.path(filename)
        data = content.encode()
        if len(data) > MAX_FILE_BYTES:
            raise DecoyFileError("The decoy file is too large")
        with self._directory() as directory:
            try:
                descriptor = os.open(
                    filename,
                    os.O_WRONLY
                    | os.O_CREAT
                    | os.O_EXCL
                    | os.O_NOFOLLOW
                    | os.O_CLOEXEC,
                    0o644,
                    dir_fd=directory,
                )
            except FileExistsError:
                expected = hashlib.sha256(data).hexdigest()
                if self._hash(directory, filename) == expected:
                    return
                raise DecoyFileError("A different file has the same name") from None
            except OSError as error:
                raise DecoyFileError("The decoy file could not be created") from error
            try:
                with open(descriptor, "wb") as file:
                    file.write(data)
            except OSError as error:
                # This call created the file, so a partial one is safe to remove.
                os.unlink(filename, dir_fd=directory)
                raise DecoyFileError("The decoy file could not be written") from error

    def remove(self, filename: str, expected_hash: str) -> RemovalResult:
        """Remove the file only if it has not changed. Changed files may be evidence."""
        self.path(filename)
        with self._directory() as directory:
            try:
                actual = self._hash(directory, filename)
            except FileNotFoundError:
                return "missing"
            if actual != expected_hash:
                return "changed"
            try:
                os.unlink(filename, dir_fd=directory)
            except FileNotFoundError:
                return "missing"
            except OSError as error:
                raise DecoyFileError("The decoy file could not be removed") from error
            return "removed"

    @staticmethod
    def _hash(directory: int, filename: str) -> str | None:
        """Return the hash, or None if this is not a small, regular file."""
        try:
            descriptor = os.open(
                filename,
                os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
                dir_fd=directory,
            )
        except FileNotFoundError:
            raise
        except OSError:
            return None  # For example, it was replaced with a symlink.
        with open(descriptor, "rb") as file:
            if not stat.S_ISREG(os.fstat(descriptor).st_mode):
                return None
            data = file.read(MAX_FILE_BYTES + 1)
        return None if len(data) > MAX_FILE_BYTES else hashlib.sha256(data).hexdigest()


class FileMonitor:
    """Watches decoy files. Stop watching one before this service opens it."""

    def __init__(self, report: Callable[[str, DecoyInteraction], None]) -> None:
        self._report = report
        self._libc = ctypes.CDLL(None, use_errno=True)
        self._libc.inotify_add_watch.argtypes = (
            ctypes.c_int,
            ctypes.c_char_p,
            ctypes.c_uint32,
        )
        self.descriptor: int = self._libc.inotify_init1(os.O_NONBLOCK | os.O_CLOEXEC)
        if self.descriptor < 0:
            raise OSError(ctypes.get_errno(), "inotify could not start")
        self._watches: dict[int, str] = {}

    def watching(self, decoy_id: str) -> bool:
        return decoy_id in self._watches.values()

    def watch(self, decoy_id: str, path: Path) -> bool:
        """Start watching. Returns False if the file is missing or cannot be watched."""
        if self.watching(decoy_id):
            return True
        # 0x02000000 is IN_DONT_FOLLOW, which never follows a symlink.
        watch = self._libc.inotify_add_watch(
            self.descriptor, os.fsencode(path), _WATCHED | 0x02000000
        )
        if watch < 0:
            return False
        self._watches[watch] = decoy_id
        return True

    def unwatch(self, decoy_id: str) -> None:
        # Report earlier events first, so stopping the watch does not lose them.
        self.read()
        for watch, watched in list(self._watches.items()):
            if watched == decoy_id:
                del self._watches[watch]
                self._libc.inotify_rm_watch(self.descriptor, watch)

    def read(self) -> None:
        """Report any waiting events. The event loop calls this when some arrive."""
        while True:
            try:
                data = os.read(self.descriptor, _READ_SIZE)
            except BlockingIOError:
                return
            offset = 0
            while offset < len(data):
                watch, mask, _, name_length = _EVENT.unpack_from(data, offset)
                offset += _EVENT.size + name_length
                self._handle(watch, _Mask(mask & 0xFFFF))

    def _handle(self, watch: int, mask: _Mask) -> None:
        if mask & _Mask.OVERFLOW:
            logger.warning("decoy_file_events_lost")
            return
        decoy_id = self._watches.get(watch)
        if decoy_id is None:
            return
        for flag, interaction in (
            (_Mask.OPEN, DecoyInteraction.FILE_OPENED),
            (_Mask.MODIFY, DecoyInteraction.FILE_CHANGED),
            (_Mask.DELETE_SELF | _Mask.MOVE_SELF, DecoyInteraction.FILE_REMOVED),
        ):
            if mask & flag:
                self._report(decoy_id, interaction)
        if mask & _Mask.MOVE_SELF:
            # The watch follows the moved file, so stop watching it.
            del self._watches[watch]
            self._libc.inotify_rm_watch(self.descriptor, watch)
        elif mask & _Mask.IGNORED:
            del self._watches[watch]

    def close(self) -> None:
        os.close(self.descriptor)

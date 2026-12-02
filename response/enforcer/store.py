"""Saved state, and a signed local audit log.

State is saved before each change, so a crash at any point can be undone.
"""

import fcntl
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

from protocol import canonical, derive_key, sign, verify

FIRST_HASH = "0" * 64
_PURPOSE = "enforcer-audit"


class StoreError(Exception):
    """State or the audit log cannot be used safely."""


class Store:
    def __init__(self, directory: Path) -> None:
        self._state = directory / "state.json"
        self._lock = os.open(
            directory / "lock", os.O_RDWR | os.O_CREAT | os.O_CLOEXEC, 0o600
        )
        try:
            fcntl.flock(self._lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        except BlockingIOError:
            raise StoreError(
                "the enforcer is already running; stop its service first"
            ) from None
        self.commands: dict[str, dict[str, Any]] = {}
        # Finished command IDs, kept so that they can never run again.
        self.seen: dict[str, float] = {}
        try:
            data = json.loads(self._state.read_text())
            self.commands = data["commands"]
            self.seen = data["seen"]
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError):
            raise StoreError("the saved state cannot be read") from None

    def save(self) -> None:
        now = time.time()
        self.seen = {key: end for key, end in self.seen.items() if end > now}
        draft = self._state.with_name(".state.tmp")
        with draft.open("w") as file:
            json.dump({"commands": self.commands, "seen": self.seen}, file)
            file.flush()
            os.fsync(file.fileno())
        os.replace(draft, self._state)
        directory = os.open(self._state.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory)  # Makes the rename survive a power failure.
        finally:
            os.close(directory)


class Audit:
    def __init__(self, directory: Path, key: bytes) -> None:
        self._path = directory / "audit.jsonl"
        self._key = derive_key(key, "audit")
        self._hash = FIRST_HASH
        self._seq = 0
        self.valid = False

    def check(self) -> bool:
        """Verify the whole log. An incomplete last line from a crash also fails."""
        current, count = FIRST_HASH, 0
        try:
            with self._path.open(encoding="utf-8") as file:
                for line in file:
                    item = json.loads(line)
                    text = item["record"]
                    if (
                        not line.endswith("\n")
                        or not verify(
                            self._key, _PURPOSE, f"{current}\n{text}", item["hash"]
                        )
                        or json.loads(text)["seq"] != count + 1
                    ):
                        self.valid = False
                        return False
                    current, count = item["hash"], count + 1
        except FileNotFoundError:
            pass
        except (OSError, ValueError, KeyError, TypeError):
            self.valid = False
            return False
        self._hash, self._seq = current, count
        self.valid = True
        return True

    def add(self, event: str, command_id: str = "", detail: str = "") -> None:
        """Add a record. After any failure, no new action can be applied."""
        record = canonical(
            {
                "seq": self._seq + 1,
                "time": datetime.now(UTC).isoformat(),
                "event": event,
                "command_id": command_id,
                "detail": detail,
            }
        )
        # Also sent to the system journal, as a separate copy.
        print(record, flush=True)
        if not self.valid:
            return
        new_hash = sign(self._key, _PURPOSE, f"{self._hash}\n{record}")
        try:
            descriptor = os.open(
                self._path,
                os.O_WRONLY | os.O_CREAT | os.O_APPEND | os.O_NOFOLLOW | os.O_CLOEXEC,
                0o600,
            )
            with open(descriptor, "w", encoding="utf-8") as file:
                file.write(canonical({"record": record, "hash": new_hash}) + "\n")
                file.flush()
                os.fsync(file.fileno())
        except OSError:
            self.valid = False
            return
        self._hash, self._seq = new_hash, self._seq + 1

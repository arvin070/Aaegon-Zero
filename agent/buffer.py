"""Durable, size-bounded event queue with collector state, backed by SQLite."""

import sqlite3
import threading
from collections.abc import Mapping, Sequence
from pathlib import Path

_DROPPED = "dropped_events"
_TRIM_ROWS = 100

_SET_STATE = (
    "INSERT INTO state (key, value) VALUES (?, ?) "
    "ON CONFLICT (key) DO UPDATE SET value = excluded.value"
)


class EventBuffer:
    """Thread-safe. When full, the oldest events are dropped and counted."""

    def __init__(self, path: Path, max_bytes: int) -> None:
        self._max_bytes = max_bytes
        self._lock = threading.Lock()
        self._db = sqlite3.connect(path, check_same_thread=False)
        self._db.execute("PRAGMA journal_mode = WAL")
        self._db.execute("PRAGMA synchronous = NORMAL")
        with self._db:
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS events ("
                "id INTEGER PRIMARY KEY AUTOINCREMENT, "
                "size INTEGER NOT NULL, body TEXT NOT NULL)"
            )
            self._db.execute(
                "CREATE TABLE IF NOT EXISTS state ("
                "key TEXT PRIMARY KEY, value TEXT NOT NULL)"
            )
        self._bytes: int = self._db.execute(
            "SELECT COALESCE(SUM(size), 0) FROM events"
        ).fetchone()[0]

    def get_state(self, key: str) -> str | None:
        with self._lock:
            return self._get_state(key)

    def append(self, bodies: Sequence[str], state: Mapping[str, str]) -> None:
        """Save events and the collector state that produced them atomically."""
        if not bodies and not state:
            return
        rows = [(len(body.encode()), body) for body in bodies]
        with self._lock:
            with self._db:
                self._db.executemany(
                    "INSERT INTO events (size, body) VALUES (?, ?)", rows
                )
                self._db.executemany(_SET_STATE, state.items())
                total = self._trim(self._bytes + sum(size for size, _ in rows))
            self._bytes = total

    def peek(self, max_events: int, max_bytes: int) -> list[tuple[int, str]]:
        """Return the oldest events within both limits, but always at least one."""
        batch: list[tuple[int, str]] = []
        total = 0
        with self._lock:
            rows = self._db.execute(
                "SELECT id, size, body FROM events ORDER BY id LIMIT ?", (max_events,)
            )
            for event_id, size, body in rows.fetchall():
                total += size + 1
                if batch and total > max_bytes:
                    break
                batch.append((event_id, body))
        return batch

    def acknowledge(self, event_ids: Sequence[int]) -> None:
        with self._lock:
            with self._db:
                freed, _ = self._delete(event_ids)
            self._bytes -= freed

    def discard(self, event_id: int) -> None:
        """Drop one event that the backend permanently rejects."""
        with self._lock:
            with self._db:
                freed, count = self._delete([event_id])
                self._count_dropped(count)
            self._bytes -= freed

    def stats(self) -> tuple[int, int]:
        """Return the buffered and total dropped event counts."""
        with self._lock:
            buffered = self._db.execute("SELECT COUNT(*) FROM events").fetchone()[0]
            return buffered, int(self._get_state(_DROPPED) or 0)

    def close(self) -> None:
        with self._lock:
            self._db.close()

    def _get_state(self, key: str) -> str | None:
        row = self._db.execute(
            "SELECT value FROM state WHERE key = ?", (key,)
        ).fetchone()
        return row[0] if row else None

    def _delete(self, event_ids: Sequence[int]) -> tuple[int, int]:
        # Count only rows still present: trimming may have removed some already.
        freed = count = 0
        for event_id in event_ids:
            rows = self._db.execute(
                "DELETE FROM events WHERE id = ? RETURNING size", (event_id,)
            ).fetchall()
            freed += sum(size for (size,) in rows)
            count += len(rows)
        return freed, count

    def _count_dropped(self, count: int) -> None:
        dropped = int(self._get_state(_DROPPED) or 0) + count
        self._db.execute(_SET_STATE, (_DROPPED, str(dropped)))

    def _trim(self, total: int) -> int:
        dropped = 0
        while total > self._max_bytes:
            rows = self._db.execute(
                "SELECT id, size FROM events ORDER BY id LIMIT ?", (_TRIM_ROWS,)
            ).fetchall()
            if not rows:
                break
            oldest: list[int] = []
            excess = total - self._max_bytes
            for event_id, size in rows:
                if excess <= 0:
                    break
                oldest.append(event_id)
                excess -= size
            freed, count = self._delete(oldest)
            total -= freed
            dropped += count
        if dropped:
            self._count_dropped(dropped)
        return total

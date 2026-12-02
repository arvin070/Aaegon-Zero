"""Moves queued events to PostgreSQL, then publishes and acknowledges them.

Entries are acknowledged only after the database commit, so a crash causes
reprocessing, not data loss. The database makes reprocessing safe.
"""

import asyncio
import logging
import time
from collections.abc import Sequence
from dataclasses import dataclass, field

from redis.asyncio import Redis
from redis.exceptions import ResponseError
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.exc import DBAPIError

from backend.config import BackendSettings
from backend.database import Database
from backend.models import DeadLetter, EventRecord
from backend.pipeline.normalize import normalize
from backend.pipeline.records import to_row
from backend.pipeline.streams import (
    BLOCK_MS,
    COUNTERS,
    QUEUE,
    QUEUE_GROUP,
    Counter,
    add_to_live,
    ensure_group,
    increment,
    pause,
)
from shared.events import NormalizedEvent

logger = logging.getLogger(__name__)

CLAIM_INTERVAL_SECONDS = 30
CLAIM_IDLE_MS = 60_000
# Catches entries that crash the worker before it can record a failure.
MAX_DELIVERIES = 10
MAX_BACKOFF_SECONDS = 60
RESTART_DELAY_SECONDS = 5

# PostgreSQL error classes caused by the data: invalid values, constraint violations
# and exceeded limits. Anything else, such as an outage or full disk, is retried.
_DATA_ERROR_CLASSES = frozenset({"22", "23", "54"})


@dataclass(frozen=True, slots=True)
class _Entry:
    id: str
    fields: dict[str, str]


@dataclass(frozen=True, slots=True)
class _Item:
    entry: _Entry
    event: NormalizedEvent

    @property
    def key(self) -> tuple[str, str]:
        return self.event.event.asset_id, str(self.event.event.event_id)


@dataclass(frozen=True, slots=True)
class _Dead:
    entry: _Entry
    reason: str


@dataclass(frozen=True, slots=True)
class _Stored:
    # Entries that own a row, including those reprocessed after a crash.
    accepted: frozenset[str] = field(default_factory=frozenset)
    dead: int = 0

    def merge(self, other: "_Stored") -> "_Stored":
        return _Stored(self.accepted | other.accepted, self.dead + other.dead)


def _is_data_error(error: Exception) -> bool:
    if not isinstance(error, DBAPIError):
        return False
    sqlstate = getattr(error.orig, "sqlstate", None) or ""
    # asyncpg raises ValueError subclasses, without a sqlstate, for unencodable values.
    return sqlstate[:2] in _DATA_ERROR_CLASSES or isinstance(
        getattr(error.orig, "__cause__", None), ValueError
    )


def _dead_row(dead: _Dead) -> dict[str, object]:
    return {
        "ingest_id": dead.entry.id,
        "reason": dead.reason[:128],
        "event": dead.entry.fields.get("event", "").replace("\x00", ""),
        "received_at": dead.entry.fields.get("received_at", "").replace("\x00", ""),
    }


class Consumer:
    def __init__(
        self, name: str, settings: BackendSettings, database: Database, redis: Redis
    ) -> None:
        self._name = name
        self._batch_size = settings.pipeline_batch_size
        self._database = database
        self._redis = redis

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                # Also recreates the group if Redis lost its data.
                await ensure_group(self._redis)
                await self._consume(stop)
            except Exception:
                logger.exception("consumer_failed", extra={"consumer": self._name})
                await pause(stop, RESTART_DELAY_SECONDS)

    async def _consume(self, stop: asyncio.Event) -> None:
        next_claim = 0.0
        while not stop.is_set():
            entries: list[_Entry] = []
            exhausted: set[str] = set()
            if time.monotonic() >= next_claim:
                entries, exhausted = await self._claim_abandoned()
                if not entries:
                    next_claim = time.monotonic() + CLAIM_INTERVAL_SECONDS
            if not entries:
                entries = await self._read_new()
            if entries:
                await self._process(entries, exhausted, stop)

    async def _read_new(self) -> list[_Entry]:
        response = await self._redis.xreadgroup(
            QUEUE_GROUP,
            self._name,
            {QUEUE: ">"},
            count=self._batch_size,
            block=BLOCK_MS,
        )
        return [
            _Entry(entry_id, fields)
            for _, messages in response or []
            for entry_id, fields in messages
        ]

    async def _claim_abandoned(self) -> tuple[list[_Entry], set[str]]:
        """Take over entries left unfinished by a crashed or restarted consumer."""
        response = await self._redis.xautoclaim(
            QUEUE,
            QUEUE_GROUP,
            self._name,
            min_idle_time=CLAIM_IDLE_MS,
            start_id="0-0",
            count=self._batch_size,
        )
        entries = [_Entry(entry_id, fields or {}) for entry_id, fields in response[1]]
        if not entries:
            return [], set()
        pending = await self._redis.xpending_range(
            QUEUE,
            QUEUE_GROUP,
            min=entries[0].id,
            max=entries[-1].id,
            count=self._batch_size,
            consumername=self._name,
        )
        exhausted = {
            row["message_id"]
            for row in pending
            if row["times_delivered"] > MAX_DELIVERIES
        }
        return entries, exhausted

    async def _process(
        self, entries: Sequence[_Entry], exhausted: set[str], stop: asyncio.Event
    ) -> None:
        # Keep the first copy of each event: one upsert cannot touch a row twice.
        unique: dict[tuple[str, str], _Item] = {}
        dead: list[_Dead] = []
        for entry in entries:
            if entry.id in exhausted:
                dead.append(_Dead(entry, "max_deliveries_exceeded"))
                continue
            try:
                event = normalize(entry.fields["event"], entry.fields["received_at"])
            except (KeyError, ValueError, OverflowError) as error:
                dead.append(_Dead(entry, type(error).__name__))
                continue
            item = _Item(entry, event)
            unique.setdefault(item.key, item)

        # A consistent row order makes deadlocks between consumers unlikely.
        items = sorted(unique.values(), key=lambda item: item.key)
        stored = await self._persist(items, dead, stop)
        if stored is not None:
            await self._finish(entries, items, stored)

    async def _persist(
        self, items: Sequence[_Item], dead: Sequence[_Dead], stop: asyncio.Event
    ) -> _Stored | None:
        """Retry outages until they clear, and isolate events the database rejects.

        Not reading more entries while retrying lets the queue fill, which makes the
        API apply backpressure. Returns None on shutdown; entries then stay pending.
        """
        attempt = 0
        while not stop.is_set():
            try:
                return await self._store(items, dead)
            except Exception as error:
                if items and _is_data_error(error):
                    return await self._isolate(items, dead, error, stop)
                attempt += 1
                logger.warning(
                    "persistence_retry",
                    extra={"attempt": attempt, "error_type": type(error).__name__},
                )
                await increment(self._redis, Counter.RETRIES)
                await pause(stop, min(MAX_BACKOFF_SECONDS, 2 ** min(attempt, 6)))
        return None

    async def _isolate(
        self,
        items: Sequence[_Item],
        dead: Sequence[_Dead],
        error: Exception,
        stop: asyncio.Event,
    ) -> _Stored | None:
        """Split the batch until each bad event is alone, then dead-letter it."""
        if len(items) == 1:
            rejected = _Dead(items[0].entry, type(error).__name__)
            return await self._persist([], [*dead, rejected], stop)
        middle = len(items) // 2
        first = await self._persist(items[:middle], dead, stop)
        if first is None:
            return None
        second = await self._persist(items[middle:], [], stop)
        return None if second is None else first.merge(second)

    async def _store(
        self, items: Sequence[_Item], dead: Sequence[_Dead]
    ) -> _Stored:
        accepted: frozenset[str] = frozenset()
        async with self._database.sessions.begin() as session:
            if items:
                statement = insert(EventRecord).values(
                    [to_row(item.event, item.entry.id) for item in items]
                )
                # Returns new rows, plus rows this same entry stored before a crash.
                # Real duplicates belong to another entry, so they are not returned.
                upsert = statement.on_conflict_do_update(
                    index_elements=[EventRecord.asset_id, EventRecord.event_id],
                    set_={"ingest_id": statement.excluded.ingest_id},
                    where=EventRecord.ingest_id == statement.excluded.ingest_id,
                ).returning(EventRecord.ingest_id)
                accepted = frozenset((await session.scalars(upsert)).all())
            if dead:
                await session.execute(
                    insert(DeadLetter)
                    .values([_dead_row(d) for d in dead])
                    .on_conflict_do_nothing()
                )
        return _Stored(accepted, len(dead))

    async def _finish(
        self, entries: Sequence[_Entry], items: Sequence[_Item], stored: _Stored
    ) -> None:
        """Publish, acknowledge and count in one transaction."""
        ids = [entry.id for entry in entries]
        counts = {
            Counter.PERSISTED: len(stored.accepted),
            Counter.DEAD_LETTERED: stored.dead,
            Counter.DUPLICATES: len(entries) - len(stored.accepted) - stored.dead,
        }
        try:
            async with self._redis.pipeline(transaction=True) as pipe:
                for item in items:
                    if item.entry.id in stored.accepted:
                        add_to_live(pipe, item.event)
                for counter, amount in counts.items():
                    if amount:
                        pipe.hincrby(COUNTERS, counter, amount)
                pipe.xack(QUEUE, QUEUE_GROUP, *ids)
                pipe.xdel(QUEUE, *ids)
                await pipe.execute()
        except ResponseError as error:
            # When Redis is out of memory it refuses the writes above but still allows
            # deletes. The events are already saved, so clear them to free memory.
            logger.error("live_publish_failed", extra={"error_type": type(error).__name__})
            async with self._redis.pipeline(transaction=True) as pipe:
                pipe.xack(QUEUE, QUEUE_GROUP, *ids)
                pipe.xdel(QUEUE, *ids)
                await pipe.execute()

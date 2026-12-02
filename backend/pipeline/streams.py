"""Redis keys, the ingestion producer and shared counters."""

import asyncio
from collections.abc import Sequence
from contextlib import suppress
from datetime import datetime
from enum import StrEnum

from redis.asyncio import Redis
from redis.asyncio.client import Pipeline
from redis.exceptions import RedisError, ResponseError

from shared.events import Event, NormalizedEvent

# Durable work queue. Entries are deleted once processed, so its length is the backlog.
QUEUE = "aegis:events:queue"
QUEUE_GROUP = "persistence"
# Bounded stream of NormalizedEvent JSON, published at least once. Consumers must
# deduplicate, and can miss events if they fall more than LIVE_MAX_LENGTH behind.
LIVE = "aegis:events:live"
LIVE_MAX_LENGTH = 5000

COUNTERS = "aegis:pipeline:counters"
WORKER_HEARTBEAT = "aegis:pipeline:worker"
DETECTION_HEARTBEAT = "aegis:detection:service"
BLOCK_MS = 5000


class Counter(StrEnum):
    ACCEPTED = "accepted"
    REJECTED_BACKPRESSURE = "rejected_backpressure"
    PERSISTED = "persisted"
    DUPLICATES = "duplicates"
    DEAD_LETTERED = "dead_lettered"
    RETRIES = "retries"


class QueueFullError(Exception):
    """The queue has no room for the batch."""


async def pause(stop: asyncio.Event, seconds: float) -> None:
    """Sleep, but return early when stop is set."""
    with suppress(TimeoutError):
        await asyncio.wait_for(stop.wait(), seconds)


async def increment(redis: Redis, counter: Counter, amount: int = 1) -> None:
    """Best effort: failing to count must not affect event processing."""
    with suppress(RedisError, OSError):
        await redis.hincrby(COUNTERS, counter, amount)


async def ensure_group(redis: Redis) -> None:
    try:
        await redis.xgroup_create(QUEUE, QUEUE_GROUP, id="0", mkstream=True)
    except ResponseError as error:
        if "BUSYGROUP" not in str(error):
            raise


def add_to_queue(pipe: Pipeline, event: str, received_at: str) -> None:
    pipe.xadd(QUEUE, {"event": event, "received_at": received_at})


def add_to_live(pipe: Pipeline, event: NormalizedEvent) -> None:
    pipe.xadd(
        LIVE,
        {"event": event.model_dump_json()},
        maxlen=LIVE_MAX_LENGTH,
        approximate=True,
    )


async def enqueue(
    redis: Redis, events: Sequence[Event], received_at: datetime, max_queue: int
) -> None:
    """Queue the whole batch or none of it.

    Concurrent requests can pass the length check together and slightly exceed the
    limit. Redis's own memory limit is the hard stop.
    """
    if await redis.xlen(QUEUE) + len(events) > max_queue:
        await increment(redis, Counter.REJECTED_BACKPRESSURE, len(events))
        raise QueueFullError
    async with redis.pipeline(transaction=True) as pipe:
        for event in events:
            add_to_queue(pipe, event.model_dump_json(), received_at.isoformat())
        pipe.hincrby(COUNTERS, Counter.ACCEPTED, len(events))
        await pipe.execute()

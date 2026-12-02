"""Saving and publishing events created by the platform, such as alerts."""

import logging
from collections.abc import Sequence

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import EventRecord
from backend.pipeline.records import to_row
from backend.pipeline.streams import add_to_live
from shared.events import NormalizedEvent

logger = logging.getLogger(__name__)


async def save_events(
    session: AsyncSession, events: Sequence[NormalizedEvent]
) -> list[NormalizedEvent]:
    """Save events and return only those that were not already stored.

    Use deterministic event IDs, so that repeated work does not create duplicates.
    """
    unique = {event.event.event_id: event for event in events}
    if not unique:
        return []
    rows = [
        to_row(event, f"{event.event.source.value}:{event_id.hex}")
        for event_id, event in unique.items()
    ]
    inserted = await session.scalars(
        insert(EventRecord)
        .values(rows)
        .on_conflict_do_nothing()
        .returning(EventRecord.event_id)
    )
    return [unique[event_id] for event_id in inserted.all()]


async def publish_events(redis: Redis, events: Sequence[NormalizedEvent]) -> None:
    """Best effort: the events are already saved."""
    if not events:
        return
    try:
        async with redis.pipeline(transaction=True) as pipe:
            for event in events:
                add_to_live(pipe, event)
            await pipe.execute()
    except (RedisError, OSError) as error:
        logger.warning(
            "event_publish_failed", extra={"error_type": type(error).__name__}
        )
    for event in events:
        logger.info(
            "event_created",
            extra={
                "kind": event.event.payload.kind,
                "event_id": str(event.event.event_id),
                "asset_id": event.event.asset_id,
                "severity": event.event.severity.value,
            },
        )

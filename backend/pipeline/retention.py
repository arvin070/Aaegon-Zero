import asyncio
import logging
from datetime import UTC, datetime, timedelta

from sqlalchemy import Delete, delete, select, tuple_

from backend.config import BackendSettings
from backend.database import Database
from backend.models import (
    Credential,
    DeadLetter,
    EventRecord,
    FeatureWindowRecord,
)
from backend.pipeline.streams import pause

logger = logging.getLogger(__name__)

INTERVAL_SECONDS = 3600
DELETE_BATCH = 5000


def _expired_events(cutoff: datetime) -> Delete:
    key = (EventRecord.asset_id, EventRecord.event_id)
    # Uses server receive time, which a device's clock cannot affect.
    expired = select(*key).where(EventRecord.received_at < cutoff).limit(DELETE_BATCH)
    return delete(EventRecord).where(tuple_(*key).in_(expired))


def _expired_windows(cutoff: datetime) -> Delete:
    key = (FeatureWindowRecord.asset_id, FeatureWindowRecord.window_start)
    expired = (
        select(*key).where(FeatureWindowRecord.created_at < cutoff).limit(DELETE_BATCH)
    )
    return delete(FeatureWindowRecord).where(tuple_(*key).in_(expired))


def _expired_sessions(cutoff: datetime) -> Delete:
    expired = (
        select(Credential.id)
        .where(Credential.user_id.is_not(None), Credential.expires_at < cutoff)
        .limit(DELETE_BATCH)
    )
    return delete(Credential).where(Credential.id.in_(expired))


def _expired_dead_letters(cutoff: datetime) -> Delete:
    expired = (
        select(DeadLetter.ingest_id)
        .where(DeadLetter.failed_at < cutoff)
        .limit(DELETE_BATCH)
    )
    return delete(DeadLetter).where(DeadLetter.ingest_id.in_(expired))


async def delete_in_batches(
    database: Database, statement: Delete, stop: asyncio.Event
) -> int:
    """Delete in small transactions so ingestion is not blocked for long."""
    total = 0
    while not stop.is_set():
        async with database.sessions.begin() as session:
            result = await session.execute(
                statement, execution_options={"synchronize_session": False}
            )
        total += result.rowcount
        if result.rowcount < DELETE_BATCH:
            break
    return total


async def run_retention(
    settings: BackendSettings, database: Database, stop: asyncio.Event
) -> None:
    while not stop.is_set():
        now = datetime.now(UTC)
        event_cutoff = now - timedelta(days=settings.event_retention_days)
        dead_cutoff = now - timedelta(days=settings.dead_letter_retention_days)
        try:
            events = await delete_in_batches(database, _expired_events(event_cutoff), stop)
            windows = await delete_in_batches(
                database, _expired_windows(event_cutoff), stop
            )
            await delete_in_batches(
                database, _expired_sessions(now - timedelta(days=30)), stop
            )
            dead = await delete_in_batches(
                database, _expired_dead_letters(dead_cutoff), stop
            )
            logger.info(
                "retention_completed",
                extra={
                    "events_deleted": events,
                    "windows_deleted": windows,
                    "dead_letters_deleted": dead,
                },
            )
        except Exception:
            logger.exception("retention_failed")
        await pause(stop, INTERVAL_SECONDS)

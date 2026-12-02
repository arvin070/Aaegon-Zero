"""Detection service. Run with: python -m detection.service

Run only one copy: rule counts and open windows are kept in memory.

Each batch saves its alerts and feature windows, and marks its events as analyzed, in
one transaction. After any failure, in-memory state is rebuilt from the database.
"""

import asyncio
import logging
import signal
import time
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from pydantic import ValidationError
from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select, tuple_, update
from sqlalchemy.dialects.postgresql import insert
from sqlalchemy.ext.asyncio import AsyncSession

from backend.broker import create_redis
from backend.database import Database
from backend.models import UNANALYZED, EventRecord, FeatureWindowRecord
from backend.pipeline.publish import publish_events, save_events
from backend.pipeline.records import from_record
from backend.pipeline.streams import DETECTION_HEARTBEAT, pause
from detection.baseline import MAX_WINDOWS
from detection.config import DetectionSettings
from detection.engine import WINDOW, ClosedWindow, DetectionEngine
from detection.features import FEATURE_VERSION, to_vector
from detection.models.loader import ModelSet
from detection.models.registry import ModelRegistry
from detection.rules import MAX_WINDOW_SECONDS, RuleEngine, RuleSet, load_rules
from shared.events import NormalizedEvent
from shared.logs import configure_logging

logger = logging.getLogger(__name__)

BATCH_SIZE = 500
POLL_SECONDS = 1
MODEL_REFRESH_SECONDS = 60
RESTART_DELAY_SECONDS = 5
HEARTBEAT_SECONDS = 10
HEARTBEAT_EXPIRY_SECONDS = 60
# Long enough to rebuild the longest rule window.
WARM_UP = timedelta(seconds=MAX_WINDOW_SECONDS)
MAX_WARM_UP_EVENTS = 50_000


class DetectionService:
    def __init__(
        self, rules: RuleSet, models: ModelSet, database: Database, redis: Redis
    ) -> None:
        self._rules = rules
        self._models = models
        self._database = database
        self._redis = redis

    async def run(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                engine = await self._build_engine()
                await self._analyze(engine, stop)
            except Exception:
                logger.exception("detection_failed")
                await pause(stop, RESTART_DELAY_SECONDS)

    async def _analyze(self, engine: DetectionEngine, stop: asyncio.Event) -> None:
        next_refresh = next_heartbeat = 0.0
        while not stop.is_set():
            if time.monotonic() >= next_refresh:
                self._models.refresh()
                next_refresh = time.monotonic() + MODEL_REFRESH_SECONDS
            analyzed, alerts = await self._process_batch(engine)
            # Sent only after a batch succeeds, so it stops if analysis is stuck.
            if time.monotonic() >= next_heartbeat:
                await self._heartbeat()
                next_heartbeat = time.monotonic() + HEARTBEAT_SECONDS
            await publish_events(self._redis, alerts)
            if analyzed < BATCH_SIZE:
                await pause(stop, POLL_SECONDS)

    async def _heartbeat(self) -> None:
        try:
            await self._redis.set(DETECTION_HEARTBEAT, "1", ex=HEARTBEAT_EXPIRY_SECONDS)
        except (RedisError, OSError) as error:
            logger.warning(
                "heartbeat_failed", extra={"error_type": type(error).__name__}
            )

    async def _build_engine(self) -> DetectionEngine:
        """Replay recent analyzed events to rebuild state, without repeating alerts."""
        engine = DetectionEngine(RuleEngine(self._rules), self._models)
        cutoff = datetime.now(UTC) - WARM_UP
        async with self._database.sessions() as session:
            newest = await session.scalars(
                select(EventRecord)
                .where(
                    EventRecord.received_at >= cutoff,
                    EventRecord.source == "agent",
                    EventRecord.analyzed_at.is_not(None),
                )
                .order_by(EventRecord.received_at.desc(), EventRecord.event_time.desc())
                .limit(MAX_WARM_UP_EVENTS)
            )
            records = newest.all()[::-1]
            await self._observe(session, engine, records)
        if records:
            # The first window may be incomplete, because the replay starts partway in.
            first = min(min(r.event_time, r.received_at) for r in records)
            engine.discard_windows_before(first + WINDOW)
        logger.info("detection_ready", extra={"replayed_events": len(records)})
        return engine

    async def _process_batch(
        self, engine: DetectionEngine
    ) -> tuple[int, list[NormalizedEvent]]:
        async with self._database.sessions.begin() as session:
            records = (
                await session.scalars(
                    select(EventRecord)
                    .where(UNANALYZED)
                    .order_by(EventRecord.received_at, EventRecord.event_time)
                    .limit(BATCH_SIZE)
                )
            ).all()
            alerts = await self._observe(session, engine, records)
            for closed in engine.closed_windows():
                alert = await self._save_window(session, engine, closed)
                if alert is not None:
                    alerts.append(alert)

            new_alerts = await save_events(session, alerts)
            if records:
                keys = [(record.asset_id, record.event_id) for record in records]
                await session.execute(
                    update(EventRecord)
                    .where(tuple_(EventRecord.asset_id, EventRecord.event_id).in_(keys))
                    .values(analyzed_at=datetime.now(UTC)),
                    execution_options={"synchronize_session": False},
                )
        return len(records), new_alerts

    @staticmethod
    async def _observe(
        session: AsyncSession,
        engine: DetectionEngine,
        records: Sequence[EventRecord],
    ) -> list[NormalizedEvent]:
        alerts: list[NormalizedEvent] = []
        for record in records:
            if not engine.knows(record.asset_id):
                history = await session.scalars(
                    select(FeatureWindowRecord.features)
                    .where(
                        FeatureWindowRecord.asset_id == record.asset_id,
                        FeatureWindowRecord.feature_version == FEATURE_VERSION,
                    )
                    .order_by(FeatureWindowRecord.window_start.desc())
                    .limit(MAX_WINDOWS)
                )
                vectors = [to_vector(features) for features in history.all()]
                engine.add_asset(record.asset_id, reversed(vectors))
            try:
                alerts += engine.observe(from_record(record))
            except (ValidationError, ValueError, OverflowError) as error:
                # Skip an unusable event so that it cannot block later ones.
                logger.warning(
                    "event_skipped",
                    extra={
                        "event_id": str(record.event_id),
                        "error_type": type(error).__name__,
                    },
                )
        return alerts

    @staticmethod
    async def _save_window(
        session: AsyncSession, engine: DetectionEngine, closed: ClosedWindow
    ) -> NormalizedEvent | None:
        assessment = engine.assess_window(closed)
        saved = await session.scalar(
            insert(FeatureWindowRecord)
            .values(
                asset_id=closed.asset_id,
                window_start=closed.start,
                feature_version=FEATURE_VERSION,
                features=closed.features,
                risk_score=assessment.risk if assessment else 0.0,
            )
            .on_conflict_do_nothing()
            .returning(FeatureWindowRecord.asset_id)
        )
        if saved is None:
            return None  # Already scored; late events do not reopen a window.
        return engine.record_window(closed, assessment)


async def main() -> None:
    settings = DetectionSettings()
    configure_logging("detection", settings.log_level)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)

    # Invalid rules stop the service, so detection never runs with rules missing.
    rules = load_rules()
    models = ModelSet(ModelRegistry(settings.model_dir))
    database = Database(settings)
    redis = create_redis(settings)
    logger.info(
        "detection_started",
        extra={"rules_version": rules.version, "rule_count": len(rules.rules)},
    )
    try:
        await DetectionService(rules, models, database, redis).run(stop)
    finally:
        try:
            await redis.aclose()
        finally:
            await database.close()
        logger.info("detection_stopped")


if __name__ == "__main__":
    asyncio.run(main())

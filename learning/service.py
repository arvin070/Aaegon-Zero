"""Background work: health checks, drift, retraining and reports. Run only one copy."""

import asyncio
import logging
import sys
import time
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import delete, select, update

from backend.database import Database
from backend.models import DriftReportRecord, TrainingRunRecord
from backend.pipeline.streams import pause
from detection.models.registry import ModelRegistry
from learning.config import LearningSettings
from learning.drift import DriftStatus, check_drift
from learning.recovery import HealthMonitor
from learning.reports import create_due_reports

logger = logging.getLogger(__name__)

HEALTH_SECONDS = 30
REPORT_SECONDS = 300
DRIFT_SECONDS = 3600
SCHEDULE_SECONDS = 300
ERROR_SECONDS = 60
TRAINING_TIMEOUT_SECONDS = 3600
# Leave time between attempts, so drift cannot cause constant retraining.
DRIFT_RETRAIN_GAP = timedelta(hours=24)
DRIFT_RETENTION = timedelta(days=90)


class TrainingBusyError(Exception):
    """Another retraining run has not finished."""


class LearningService:
    def __init__(
        self, settings: LearningSettings, database: Database, redis: Redis
    ) -> None:
        self._settings = settings
        self._database = database
        self._registry = ModelRegistry(settings.model_dir)
        self._training_lock = asyncio.Lock()
        self._training: asyncio.Task[None] | None = None
        self.health = HealthMonitor(database, redis, settings.optional_services)

    async def run(self, stop: asyncio.Event) -> None:
        await self._close_interrupted(stop)
        try:
            async with asyncio.TaskGroup() as tasks:
                for work, seconds in (
                    (self.health.check, HEALTH_SECONDS),
                    (self._create_reports, REPORT_SECONDS),
                    (self._check_drift, DRIFT_SECONDS),
                    (self._schedule, SCHEDULE_SECONDS),
                ):
                    tasks.create_task(self._repeat(work, seconds, stop))
        finally:
            if self._training is not None:
                self._training.cancel()
                await asyncio.gather(self._training, return_exceptions=True)

    @staticmethod
    async def _repeat(
        work: Callable[[], Awaitable[None]], seconds: float, stop: asyncio.Event
    ) -> None:
        while not stop.is_set():
            delay = seconds
            started = time.monotonic()
            try:
                await work()
            except Exception:
                logger.exception("learning_task_failed", extra={"task": work.__name__})
                delay = min(seconds, ERROR_SECONDS)
            await pause(stop, max(1.0, delay - (time.monotonic() - started)))

    async def _close_interrupted(self, stop: asyncio.Event) -> None:
        """Mark runs that were interrupted by a restart as failed."""
        while not stop.is_set():
            try:
                async with self._database.sessions.begin() as session:
                    await session.execute(
                        update(TrainingRunRecord)
                        .where(TrainingRunRecord.status == "running")
                        .values(
                            status="failed",
                            error="The service restarted during training",
                            finished_at=datetime.now(UTC),
                        )
                    )
                return
            except Exception:
                logger.exception("learning_startup_failed")
                await pause(stop, ERROR_SECONDS)

    async def _create_reports(self) -> None:
        now = datetime.now(UTC)
        inactive = now - timedelta(hours=self._settings.correlation_hours)
        async with self._database.sessions.begin() as session:
            created = await create_due_reports(session, inactive, now)
        if created:
            logger.info("reports_created", extra={"count": created})

    async def _check_drift(self) -> None:
        now = datetime.now(UTC)
        async with self._database.sessions.begin() as session:
            status, result = await check_drift(
                session,
                self._settings.is_authorized,
                self._registry,
                now,
                asyncio.to_thread,
            )
            session.add(
                DriftReportRecord(created_at=now, status=status.value, result=result)
            )
            await session.execute(
                delete(DriftReportRecord).where(
                    DriftReportRecord.created_at < now - DRIFT_RETENTION
                )
            )

    async def _schedule(self) -> None:
        hours = self._settings.learning_retrain_hours
        if hours == 0:
            return
        now = datetime.now(UTC)
        async with self._database.sessions() as session:
            last = await session.scalar(
                select(TrainingRunRecord.created_at)
                .order_by(TrainingRunRecord.created_at.desc())
                .limit(1)
            )
            drift = await session.scalar(
                select(DriftReportRecord.status)
                .order_by(DriftReportRecord.created_at.desc())
                .limit(1)
            )
        age = now - last if last else None
        try:
            if age is None or age >= timedelta(hours=hours):
                await self.start_training("schedule", "Scheduled retraining")
            elif drift == DriftStatus.SIGNIFICANT.value and age >= DRIFT_RETRAIN_GAP:
                await self.start_training("drift", "Significant drift was detected")
        except TrainingBusyError:
            pass

    async def start_training(self, requested_by: str, reason: str) -> TrainingRunRecord:
        """Start retraining. New models are always saved as inactive."""
        async with self._training_lock:
            if self._training is not None and not self._training.done():
                raise TrainingBusyError
            run = TrainingRunRecord(
                status="running",
                requested_by=requested_by,
                reason=reason,
                created_at=datetime.now(UTC),
                provenance={},
                results=[],
                error="",
            )
            async with self._database.sessions.begin() as session:
                session.add(run)
            self._training = asyncio.create_task(self._train(run.id))
        return run

    async def _train(self, run_id: UUID) -> None:
        error = "The training process stopped unexpectedly"
        process = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "learning.training", str(run_id)
        )
        try:
            async with asyncio.timeout(TRAINING_TIMEOUT_SECONDS):
                await process.wait()
        except TimeoutError:
            error = "Training took too long"
        finally:
            if process.returncode is None:
                process.kill()
                await process.wait()
        # The process saves its own result, so this only changes an unfinished run.
        async with self._database.sessions.begin() as session:
            await session.execute(
                update(TrainingRunRecord)
                .where(
                    TrainingRunRecord.id == run_id,
                    TrainingRunRecord.status == "running",
                )
                .values(status="failed", error=error, finished_at=datetime.now(UTC))
            )

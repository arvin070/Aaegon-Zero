"""Keeps decoys in line with operator approvals, and records decoy activity.

Run only one copy. If it or the database stops, the sensor's lease runs out and its
services stop. Local files stay in place until the controller is running again.
"""

import asyncio
import logging
import time
from collections import Counter
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta

from redis.asyncio import Redis
from sqlalchemy import delete, func, or_, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import Database
from backend.models import DecoyRecord, EventRecord
from backend.pipeline.publish import publish_events, save_events
from backend.pipeline.retention import DELETE_BATCH, delete_in_batches
from backend.pipeline.streams import pause
from deception.catalog import DecoyKind, ServiceName
from deception.config import DeceptionSettings
from deception.files import DecoyFileError, DecoyFileStore, FileMonitor
from deception.interactions import (
    Interaction,
    parse_sensor_lines,
    to_alert,
    to_event,
)
from deception.lifecycle import (
    CLOSED,
    SYSTEM,
    LifecycleError,
    Status,
    open_decoys,
    propose,
    retire,
    set_status,
)
from deception.placement import Recommendation, recommend
from deception.sensor import (
    SensorLog,
    SensorStatus,
    read_status,
    write_config,
)
from prediction.attack_graph import build_attack_graph
from prediction.evidence import find_starts
from prediction.infrastructure import Infrastructure
from prediction.store import load_incidents, observed_connections
from shared.events import DecoyInteraction, ExecutionMode, NormalizedEvent

logger = logging.getLogger(__name__)

RECONCILE_SECONDS = 5
MONITOR_SECONDS = 2
ERROR_SECONDS = 10
PLACEMENT_SECONDS = 600
RETENTION_SECONDS = 3600

DEPLOY_TIMEOUT = timedelta(minutes=2)
PROPOSAL_LIFETIME = timedelta(hours=24)
# Do not suggest a decoy again soon after it was rejected or removed.
REPROPOSE_AFTER = timedelta(days=1)
ACTIVITY_WINDOW = timedelta(days=7)
RECENTLY_CLOSED = timedelta(days=2)

MIN_PROPOSAL_SCORE = 20.0
MAX_AUTOMATIC_PROPOSALS = 5
MAX_EVENTS_PER_MINUTE = 300
MAX_PENDING_FILE_EVENTS = 1000


class DeceptionController:
    def __init__(
        self,
        settings: DeceptionSettings,
        infrastructure: Infrastructure,
        database: Database,
        redis: Redis,
    ) -> None:
        self._settings = settings
        self._infrastructure = infrastructure
        self._database = database
        self._redis = redis
        self._files = DecoyFileStore(settings.decoy_files_dir)
        self._monitor = FileMonitor(self._record_file_event)
        self._log = SensorLog(settings.decoy_log_dir)
        self._file_events: dict[tuple[str, DecoyInteraction, int], datetime] = {}
        self._minute = 0
        self._events_this_minute = 0
        # Shared with the API.
        self.sensor: SensorStatus | None = None
        self.config_hash = ""
        self.last_reconciled: datetime | None = None
        self.recommendations: tuple[Recommendation, ...] = ()
        self.events_dropped = 0

    async def run(self, stop: asyncio.Event) -> None:
        loop = asyncio.get_running_loop()
        loop.add_reader(self._monitor.descriptor, self._monitor.read)
        try:
            async with asyncio.TaskGroup() as tasks:
                tasks.create_task(self._reconcile_loop(stop))
                tasks.create_task(self._monitor_loop(stop))
                tasks.create_task(self._placement_loop(stop))
        finally:
            loop.remove_reader(self._monitor.descriptor)
            self._monitor.close()

    @property
    def _enforcing(self) -> bool:
        return self._settings.deception_mode is ExecutionMode.ENFORCE

    # Deployment and cleanup

    async def _reconcile_loop(self, stop: asyncio.Event) -> None:
        next_retention = 0.0
        while not stop.is_set():
            try:
                await self._reconcile()
                if time.monotonic() >= next_retention:
                    await self._delete_expired(stop)
                    next_retention = time.monotonic() + RETENTION_SECONDS
            except Exception:
                # Without a new lease, the sensor will stop its services.
                logger.exception("decoy_reconcile_failed")
            await pause(stop, RECONCILE_SECONDS)

    async def _reconcile(self) -> None:
        self.sensor = read_status(self._settings.decoy_log_dir)
        async with self._database.sessions.begin() as session:
            decoys = await open_decoys(session)
            for decoy in decoys:
                self._retire_if_needed(session, decoy)
            for decoy in decoys:
                if decoy.kind == DecoyKind.FILE.value and decoy.placement == "local":
                    self._reconcile_file(session, decoy)
            self._reconcile_services(session, decoys)
        self.last_reconciled = datetime.now(UTC)

    def _retire_if_needed(self, session: AsyncSession, decoy: DecoyRecord) -> None:
        now = datetime.now(UTC)
        if decoy.status == Status.PROPOSED.value:
            if decoy.created_at < now - PROPOSAL_LIFETIME:
                retire(session, decoy, SYSTEM, "The proposal was not approved in time")
            return
        if not self._settings.is_authorized(decoy.asset_id):
            reason = "The asset is no longer authorized"
        elif decoy.expires_at is not None and decoy.expires_at <= now:
            reason = "The decoy expired"
        elif not self._enforcing and decoy.status != Status.SIMULATED.value:
            reason = "Dry-run mode is on"
        elif (
            decoy.placement == "local"
            and decoy.asset_id != self._settings.deception_asset_id
        ):
            reason = "The sensor's device changed"
        else:
            return
        retire(session, decoy, SYSTEM, reason)

    def _reconcile_file(self, session: AsyncSession, decoy: DecoyRecord) -> None:
        if decoy.filename is None or decoy.content is None or not decoy.content_hash:
            return
        path = self._files.path(decoy.filename)
        match Status(decoy.status):
            case Status.APPROVED:
                try:
                    self._files.create(decoy.filename, decoy.content)
                except DecoyFileError as error:
                    set_status(session, decoy, Status.FAILED, SYSTEM, str(error))
                    return
                if self._monitor.watch(decoy.id, path):
                    set_status(
                        session, decoy, Status.ACTIVE, SYSTEM, "File placed and watched"
                    )
                else:
                    set_status(
                        session,
                        decoy,
                        Status.RETIRING,
                        SYSTEM,
                        "The file could not be watched",
                    )
            case Status.ACTIVE:
                # Watch it again after a restart. If it is gone, finish cleaning up.
                if not self._monitor.watch(decoy.id, path):
                    set_status(
                        session,
                        decoy,
                        Status.RETIRING,
                        SYSTEM,
                        "The file is missing or can no longer be watched",
                    )
            case Status.RETIRING:
                # Stop watching first, so cleanup does not create an alert.
                self._monitor.unwatch(decoy.id)
                try:
                    result = self._files.remove(decoy.filename, decoy.content_hash)
                except DecoyFileError as error:
                    # Keep trying: the directory may only be unavailable for now.
                    logger.warning("decoy_cleanup_delayed", extra={"reason": str(error)})
                    return
                if result == "changed":
                    set_status(
                        session,
                        decoy,
                        Status.FAILED,
                        SYSTEM,
                        f"{decoy.filename} has changed, so it was kept as possible "
                        "evidence. Review it, then remove it by hand.",
                    )
                else:
                    set_status(
                        session, decoy, Status.RETIRED, SYSTEM, f"File {result}"
                    )

    def _reconcile_services(
        self, session: AsyncSession, decoys: Sequence[DecoyRecord]
    ) -> None:
        now = datetime.now(UTC)
        services = [d for d in decoys if d.kind == DecoyKind.SERVICE.value]
        for decoy in services:
            if (
                decoy.status == Status.APPROVED.value
                and decoy.updated_at < now - DEPLOY_TIMEOUT
            ):
                set_status(
                    session,
                    decoy,
                    Status.RETIRING,
                    SYSTEM,
                    "The sensor did not start the service in time",
                )
        wanted = {
            ServiceName(decoy.template)
            for decoy in services
            if self._enforcing
            and decoy.status in (Status.APPROVED.value, Status.ACTIVE.value)
        }
        self.config_hash = write_config(self._settings.decoy_config_dir, wanted)

        sensor = self.sensor
        if sensor is None or sensor.config_hash != self.config_hash:
            return  # Wait until the sensor confirms it is using this config.
        for decoy in services:
            running = ServiceName(decoy.template) in sensor.services
            if decoy.status == Status.APPROVED.value and running:
                set_status(
                    session, decoy, Status.ACTIVE, SYSTEM, "The service is running"
                )
            elif decoy.status == Status.RETIRING.value and not running:
                set_status(
                    session, decoy, Status.RETIRED, SYSTEM, "The service has stopped"
                )

    async def _delete_expired(self, stop: asyncio.Event) -> None:
        """Delete old closed decoys. This also deletes their history."""
        cutoff = datetime.now(UTC) - timedelta(
            days=self._settings.deception_retention_days
        )
        old = (
            select(DecoyRecord.id)
            .where(DecoyRecord.closed_at < cutoff)
            .limit(DELETE_BATCH)
        )
        await delete_in_batches(
            self._database, delete(DecoyRecord).where(DecoyRecord.id.in_(old)), stop
        )

    # Monitoring

    def _record_file_event(self, decoy_id: str, interaction: DecoyInteraction) -> None:
        # inotify can report many events a second, so keep one of each type per minute.
        now = datetime.now(UTC)
        key = (decoy_id, interaction, int(now.timestamp()) // 60)
        if len(self._file_events) < MAX_PENDING_FILE_EVENTS:
            self._file_events.setdefault(key, now)

    async def _monitor_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            delay = MONITOR_SECONDS
            try:
                await self._save_interactions()
            except Exception as error:
                # Log only the type: the details could include what someone submitted.
                logger.error(
                    "decoy_monitor_failed", extra={"error_type": type(error).__name__}
                )
                delay = ERROR_SECONDS
            await pause(stop, delay)

    async def _save_interactions(self) -> None:
        sensor_asset = self._settings.deception_asset_id
        if sensor_asset is None or not self._settings.is_authorized(sensor_asset):
            return
        lines, position = await asyncio.to_thread(self._log.read)
        pending = dict(self._file_events)
        if not lines and not pending:
            self._log.commit(position)
            return

        now = datetime.now(UTC)
        async with self._database.sessions.begin() as session:
            decoys = (
                await session.scalars(
                    select(DecoyRecord).where(
                        or_(
                            DecoyRecord.closed_at.is_(None),
                            DecoyRecord.closed_at >= now - RECENTLY_CLOSED,
                            # Keep detecting stolen accounts until records expire.
                            DecoyRecord.username.is_not(None),
                        )
                    )
                )
            ).all()
            interactions = parse_sensor_lines(lines, decoys, sensor_asset, now)
            by_id = {decoy.id: decoy for decoy in decoys}
            interactions += [
                Interaction(by_id[decoy_id], interaction, seen, sensor_asset)
                for (decoy_id, interaction, _), seen in pending.items()
                if decoy_id in by_id
            ]
            events = self._limit(interactions)
            saved = await save_events(session, events)
            alerts = await save_events(session, [to_alert(event) for event in saved])
        self._log.commit(position)
        for key in pending:
            self._file_events.pop(key, None)
        self._events_this_minute += len(saved)
        await publish_events(self._redis, [*saved, *alerts])

    def _limit(self, interactions: Sequence[Interaction]) -> list[NormalizedEvent]:
        """Limit stored events per minute, keeping the most important ones."""
        minute = int(time.time()) // 60
        if minute != self._minute:
            self._minute, self._events_this_minute = minute, 0
        unique = {
            event.event.event_id: (interaction, event)
            for interaction in interactions
            for event in [to_event(interaction)]
        }
        # A decoy account being used is the strongest signal, so never drop it first.
        ranked = sorted(
            unique.values(),
            key=lambda item: (
                item[0].type is not DecoyInteraction.CREDENTIAL_USED,
                item[0].type is DecoyInteraction.CONTACT,
            ),
        )
        remaining = max(0, MAX_EVENTS_PER_MINUTE - self._events_this_minute)
        dropped = len(ranked) - remaining
        if dropped > 0:
            self.events_dropped += dropped
            logger.warning("decoy_events_dropped", extra={"count": dropped})
        return [event for _, event in ranked[:remaining]]

    # Placement

    async def _placement_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await self._update_placement()
            except Exception:
                logger.exception("decoy_placement_failed")
            await pause(stop, PLACEMENT_SECONDS)

    async def _update_placement(self) -> None:
        """Refresh suggestions and propose the best ones. This never deploys a decoy."""
        sensor_asset = self._settings.deception_asset_id
        if sensor_asset is None or not self._settings.is_authorized(sensor_asset):
            self.recommendations = ()
            return
        now = datetime.now(UTC)
        async with self._database.sessions() as session:
            await session.execute(text("SET TRANSACTION READ ONLY"))
            incidents = await load_incidents(
                session, now - timedelta(hours=self._settings.correlation_hours)
            )
            observed = await observed_connections(
                session, now - timedelta(days=self._settings.prediction_connection_days)
            )
            activity = await self._recent_activity(session, now)
        alerts = [
            alert
            for incident in incidents
            if incident.active
            for alert in incident.alerts
            if self._settings.is_authorized(alert.asset_id)
        ]

        def calculate() -> list[Recommendation]:
            graph = build_attack_graph(self._infrastructure, observed, now.date())
            starts = find_starts(
                alerts,
                self._infrastructure,
                self._settings.prediction_internet_threat,
                now,
            )
            return recommend(
                self._infrastructure, graph, starts, sensor_asset, observed, activity
            )

        self.recommendations = tuple(await asyncio.to_thread(calculate))
        await self._propose_best(now)

    @staticmethod
    async def _recent_activity(
        session: AsyncSession, now: datetime
    ) -> Counter[ServiceName]:
        service = EventRecord.payload["service"].astext
        rows = await session.execute(
            select(service, func.count())
            .where(
                EventRecord.kind == "deception",
                EventRecord.event_time >= now - ACTIVITY_WINDOW,
                service.in_([item.value for item in ServiceName]),
            )
            .group_by(service)
        )
        return Counter({ServiceName(name): total for name, total in rows.all()})

    async def _propose_best(self, now: datetime) -> None:
        async with self._database.sessions.begin() as session:
            existing = (
                await session.scalars(
                    select(DecoyRecord).where(
                        or_(
                            DecoyRecord.status.not_in([s.value for s in CLOSED]),
                            DecoyRecord.closed_at >= now - REPROPOSE_AFTER,
                        )
                    )
                )
            ).all()
            known = {(d.kind, d.template, d.asset_id) for d in existing}
            waiting = sum(d.status == Status.PROPOSED.value for d in existing)
            for item in self.recommendations:
                if (
                    waiting >= MAX_AUTOMATIC_PROPOSALS
                    or item.score < MIN_PROPOSAL_SCORE
                ):
                    break
                key = (item.kind.value, item.template.value, item.asset_id)
                if key in known or not self._settings.is_authorized(item.asset_id):
                    continue
                try:
                    await propose(
                        session,
                        self._settings,
                        item.kind,
                        item.template,
                        item.asset_id,
                        self._settings.decoy_ttl_hours,
                        SYSTEM,
                        item.reasons,
                        item.score,
                    )
                except LifecycleError as error:
                    logger.info("decoy_proposal_skipped", extra={"reason": str(error)})
                    break
                waiting += 1

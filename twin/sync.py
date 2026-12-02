"""Keeps the twin up to date with stored telemetry. It never contacts an asset."""

import asyncio
import logging
import time
from collections import Counter
from datetime import UTC, datetime, timedelta

from sqlalchemy import func, select, text
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import Database
from backend.models import EventRecord, GraphNodeRecord
from backend.pipeline.retention import delete_in_batches
from backend.pipeline.streams import pause
from intelligence.model import NodeKind
from prediction.evidence import find_starts
from prediction.infrastructure import INTERNET, Infrastructure
from prediction.store import load_incidents, observed_connections
from twin.config import TwinSettings
from twin.model import AssetTelemetry, Connection, StartPoint, TwinModel
from twin.store import expired

logger = logging.getLogger(__name__)

HEARTBEAT_AGE = timedelta(minutes=5)
MAX_SYNC_AGE_SECONDS = 300
RETENTION_SECONDS = 3600


async def _telemetry(
    session: AsyncSession,
    infrastructure: Infrastructure,
    alerts: Counter[str],
    now: datetime,
) -> tuple[AssetTelemetry, ...]:
    asset_ids = [asset.id for asset in infrastructure.assets]
    heartbeats = set(
        await session.scalars(
            select(EventRecord.asset_id)
            .where(
                EventRecord.kind == "heartbeat",
                EventRecord.event_time >= now - HEARTBEAT_AGE,
                # A delayed heartbeat does not show that the agent is running now.
                EventRecord.received_at >= now - HEARTBEAT_AGE,
                EventRecord.asset_id.in_(asset_ids),
            )
            .distinct()
        )
    )
    rows = await session.execute(
        select(GraphNodeRecord.asset_id, func.max(GraphNodeRecord.last_seen))
        .where(
            GraphNodeRecord.kind == NodeKind.DEVICE.value,
            GraphNodeRecord.asset_id.in_(asset_ids),
        )
        .group_by(GraphNodeRecord.asset_id)
    )
    last_seen = {asset_id: seen for asset_id, seen in rows.all()}
    return tuple(
        AssetTelemetry(
            asset_id=asset_id,
            monitored=asset_id in heartbeats,
            last_seen=last_seen.get(asset_id),
            active_alerts=alerts[asset_id],
        )
        for asset_id in asset_ids
    )


async def build_model(
    session: AsyncSession,
    infrastructure: Infrastructure,
    settings: TwinSettings,
    now: datetime,
) -> TwinModel:
    # PostgreSQL then refuses any change during the sync, even if there is a bug.
    await session.execute(text("SET TRANSACTION READ ONLY"))
    incidents = await load_incidents(
        session, now - timedelta(hours=settings.correlation_hours)
    )
    alerts = [
        alert
        for incident in incidents
        if incident.active
        for alert in incident.alerts
        if settings.is_authorized(alert.asset_id)
    ]
    observed = await observed_connections(
        session, now - timedelta(days=settings.prediction_connection_days)
    )
    telemetry = await _telemetry(
        session, infrastructure, Counter(alert.asset_id for alert in alerts), now
    )
    starts = find_starts(
        alerts, infrastructure, settings.prediction_internet_threat, now
    )
    starts.sort(key=lambda s: (s.state.asset, s.state.level or ""))

    listed = {asset.id for asset in infrastructure.assets}
    # Only services in the metadata are part of the twin.
    endpoints = {
        (asset.id, service.endpoint)
        for asset in infrastructure.assets
        for service in asset.services
    }
    return TwinModel(
        synced_at=now,
        infrastructure=infrastructure,
        observed=tuple(
            Connection(source=source, target=target, endpoint=endpoint)
            for source, target, endpoint in sorted(observed)
            if source in listed and source != target and (target, endpoint) in endpoints
        ),
        telemetry=telemetry,
        starts=tuple(StartPoint.build(start) for start in starts),
        warnings=tuple(_warnings(infrastructure, telemetry, now)),
    )


def _warnings(
    infrastructure: Infrastructure,
    telemetry: tuple[AssetTelemetry, ...],
    now: datetime,
) -> list[str]:
    if not infrastructure.assets:
        return ["The infrastructure metadata has no assets, so the twin is empty."]
    warnings: list[str] = []
    if infrastructure.is_stale(now.date()):
        warnings.append(
            "The infrastructure metadata was last reviewed "
            f"{infrastructure.review_age_days(now.date())} days ago."
        )
    if not any(rule.source == INTERNET for rule in infrastructure.reachability):
        warnings.append("Nothing is listed as reachable from the internet.")
    if unmonitored := sum(not item.monitored for item in telemetry):
        warnings.append(
            f"{unmonitored} of {len(telemetry)} assets have no recent heartbeat, so "
            "their detection rate is assumed to be low."
        )
    return warnings


class TwinSync:
    def __init__(
        self,
        settings: TwinSettings,
        infrastructure: Infrastructure,
        database: Database,
    ) -> None:
        self._settings = settings
        self._infrastructure = infrastructure
        self._database = database
        # None until the first sync. If a sync fails, the previous model is kept, but
        # it cannot be used for new snapshots once it is too old.
        self.model: TwinModel | None = None

    def is_stale(self, model: TwinModel) -> bool:
        limit = max(MAX_SYNC_AGE_SECONDS, 3 * self._settings.twin_sync_seconds)
        return model.age_seconds(datetime.now(UTC)) > limit

    async def run(self, stop: asyncio.Event) -> None:
        next_retention = 0.0
        while not stop.is_set():
            try:
                async with self._database.sessions() as session:
                    self.model = await build_model(
                        session,
                        self._infrastructure,
                        self._settings,
                        datetime.now(UTC),
                    )
            except Exception:
                logger.exception("twin_sync_failed")
            if time.monotonic() >= next_retention:
                await self._delete_expired(stop)
                next_retention = time.monotonic() + RETENTION_SECONDS
            await pause(stop, self._settings.twin_sync_seconds)

    async def _delete_expired(self, stop: asyncio.Event) -> None:
        days = timedelta(days=self._settings.twin_retention_days)
        try:
            await delete_in_batches(
                self._database, expired(datetime.now(UTC) - days), stop
            )
        except Exception:
            logger.exception("twin_retention_failed")

"""Device inventory, resource history, and basic system details."""

from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth import ViewerCredential
from backend.database import get_session
from backend.models import EventRecord
from shared.config import is_simulated_asset
from shared.events import AssetId, ExecutionMode

router = APIRouter(tags=["assets"])

ONLINE = timedelta(minutes=2)
HISTORY = timedelta(days=7)
MAX_POINTS = 300

Session = Annotated[AsyncSession, Depends(get_session)]


class SystemInfo(BaseModel):
    # If true, every event is synthetic.
    demo_mode: bool
    containment_mode: ExecutionMode
    version: str = "1.0.0"


class AssetView(BaseModel):
    asset_id: str
    simulated: bool
    online: bool
    last_seen: datetime | None
    heartbeat: dict[str, Any] | None
    resources: dict[str, Any] | None
    alerts_24h: int


class ResourcePoint(BaseModel):
    time: datetime
    cpu_percent: float
    memory_percent: float


@router.get("/system/info")
async def system_info(request: Request) -> SystemInfo:
    """Public, so the sign-in page can show when this is a demo."""
    settings = request.app.state.settings
    return SystemInfo(
        demo_mode=settings.demo_mode, containment_mode=settings.containment_mode
    )


@router.get("/assets")
async def list_assets(
    request: Request, _: ViewerCredential, session: Session
) -> list[AssetView]:
    """Return every authorized device and its latest reported details."""
    settings = request.app.state.settings
    asset_ids = sorted(
        asset
        for asset in settings.authorized_assets
        if settings.is_authorized(asset) and not asset.startswith("app-")
    )
    now = datetime.now(UTC)
    latest: dict[tuple[str, str], EventRecord] = {}
    for kind in ("heartbeat", "resource"):
        records = await session.scalars(
            select(EventRecord)
            .distinct(EventRecord.asset_id)
            .where(
                EventRecord.kind == kind,
                EventRecord.asset_id.in_(asset_ids),
                EventRecord.event_time >= now - HISTORY,
            )
            .order_by(EventRecord.asset_id, EventRecord.event_time.desc())
        )
        latest.update({(record.asset_id, kind): record for record in records})
    counts = await session.execute(
        select(EventRecord.asset_id, func.count())
        .where(
            EventRecord.kind == "detection",
            EventRecord.asset_id.in_(asset_ids),
            EventRecord.event_time >= now - timedelta(hours=24),
        )
        .group_by(EventRecord.asset_id)
    )
    alerts = {asset_id: total for asset_id, total in counts.all()}

    assets: list[AssetView] = []
    for asset_id in asset_ids:
        heartbeat = latest.get((asset_id, "heartbeat"))
        resource = latest.get((asset_id, "resource"))
        assets.append(
            AssetView(
                asset_id=asset_id,
                simulated=is_simulated_asset(asset_id),
                # A delayed heartbeat does not show that the device is online now.
                online=heartbeat is not None
                and min(heartbeat.event_time, heartbeat.received_at) >= now - ONLINE,
                last_seen=heartbeat.event_time if heartbeat else None,
                heartbeat=heartbeat.payload if heartbeat else None,
                resources=resource.payload if resource else None,
                alerts_24h=alerts.get(asset_id, 0),
            )
        )
    return assets


@router.get("/assets/{asset_id}/resources")
async def resource_history(
    asset_id: AssetId,
    request: Request,
    _: ViewerCredential,
    session: Session,
    hours: Annotated[int, Query(ge=1, le=24)] = 6,
) -> list[ResourcePoint]:
    """Return CPU and memory use, oldest first."""
    if not request.app.state.settings.is_authorized(asset_id):
        raise HTTPException(404, "Asset not found")
    records = (
        await session.execute(
            select(EventRecord.event_time, EventRecord.payload)
            .where(
                EventRecord.asset_id == asset_id,
                EventRecord.kind == "resource",
                EventRecord.event_time >= datetime.now(UTC) - timedelta(hours=hours),
            )
            .order_by(EventRecord.event_time)
        )
    ).all()
    step = max(1, len(records) // MAX_POINTS)
    return [
        ResourcePoint(
            time=time,
            cpu_percent=payload["cpu_percent"],
            memory_percent=payload["memory_percent"],
        )
        for time, payload in records[::step]
    ]

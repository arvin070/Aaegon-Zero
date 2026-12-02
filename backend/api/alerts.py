import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query
from pydantic import AwareDatetime, BaseModel, ValidationError
from sqlalchemy import func, select, tuple_
from sqlalchemy.ext.asyncio import AsyncSession

from backend.auth import ViewerCredential
from backend.database import get_session
from backend.models import EventRecord
from backend.pipeline.records import from_record
from shared.events import AssetId, NormalizedEvent, Severity

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/alerts", tags=["alerts"])

_SEVERITIES = list(Severity)  # Ordered from least to most severe.


class Cursor(BaseModel):
    before_time: AwareDatetime
    before_id: UUID


class AlertPage(BaseModel):
    alerts: list[NormalizedEvent]
    # Send both values back to get the next page; None means this is the last one.
    next: Cursor | None


class AlertBucket(BaseModel):
    hour: datetime
    severity: Severity
    method: str
    count: int


@router.get("/summary")
async def summarize_alerts(
    _: ViewerCredential,
    session: Annotated[AsyncSession, Depends(get_session)],
    hours: Annotated[int, Query(ge=1, le=168)] = 24,
) -> list[AlertBucket]:
    """Count alerts by hour, severity and detection method."""
    hour = func.date_trunc("hour", EventRecord.event_time).label("hour")
    method = EventRecord.payload["method"].astext.label("method")
    rows = await session.execute(
        select(hour, EventRecord.severity, method, func.count())
        .where(
            EventRecord.kind == "detection",
            EventRecord.event_time >= datetime.now(UTC) - timedelta(hours=hours),
        )
        .group_by("hour", EventRecord.severity, "method")
        .order_by("hour")
    )
    return [
        AlertBucket(hour=time, severity=Severity(severity), method=name, count=count)
        for time, severity, name, count in rows.all()
    ]


@router.get("")
async def list_alerts(
    _: ViewerCredential,
    session: Annotated[AsyncSession, Depends(get_session)],
    asset_id: AssetId | None = None,
    min_severity: Severity = Severity.INFO,
    before_time: AwareDatetime | None = None,
    before_id: UUID | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> AlertPage:
    """Return alerts, newest first."""
    if (before_time is None) != (before_id is None):
        raise HTTPException(422, "Use before_time and before_id together")

    allowed = _SEVERITIES[_SEVERITIES.index(min_severity) :]
    query = select(EventRecord).where(
        EventRecord.kind == "detection",
        EventRecord.severity.in_([severity.value for severity in allowed]),
    )
    if asset_id is not None:
        query = query.where(EventRecord.asset_id == asset_id)
    if before_time is not None and before_id is not None:
        query = query.where(
            tuple_(EventRecord.event_time, EventRecord.event_id)
            < tuple_(before_time, before_id)
        )
    query = query.order_by(
        EventRecord.event_time.desc(), EventRecord.event_id.desc()
    ).limit(limit + 1)
    records = (await session.scalars(query)).all()

    page = records[:limit]
    alerts: list[NormalizedEvent] = []
    for record in page:
        try:
            alerts.append(from_record(record))
        except ValidationError:
            # One outdated row must not hide every other alert.
            logger.warning("alert_unreadable", extra={"event_id": str(record.event_id)})
    return AlertPage(
        alerts=alerts,
        next=Cursor(before_time=page[-1].event_time, before_id=page[-1].event_id)
        if len(records) > limit
        else None,
    )

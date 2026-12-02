"""Analyst verdicts on alerts and incidents."""

from collections import defaultdict
from collections.abc import Iterable
from datetime import datetime
from enum import StrEnum
from uuid import UUID

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import (
    EventRecord,
    FeedbackRecord,
    IncidentAlertRecord,
    IncidentRecord,
)


class Subject(StrEnum):
    ALERT = "alert"
    INCIDENT = "incident"


class Verdict(StrEnum):
    CONFIRMED = "confirmed"
    FALSE_POSITIVE = "false_positive"
    # People disagree. This is worked out from their verdicts, and cannot be submitted.
    CONFLICT = "conflict"


async def subject_exists(
    session: AsyncSession, subject: Subject, subject_id: UUID
) -> bool:
    if subject is Subject.INCIDENT:
        return await session.get(IncidentRecord, subject_id) is not None
    found = await session.scalar(
        select(EventRecord.event_id)
        .where(EventRecord.kind == "detection", EventRecord.event_id == subject_id)
        .limit(1)
    )
    return found is not None


def _combine(records: Iterable[FeedbackRecord]) -> dict[tuple[Subject, UUID], Verdict]:
    """Use each person's latest verdict. If they disagree, the result is a conflict."""
    latest: defaultdict[tuple[Subject, UUID], dict[UUID, str]] = defaultdict(dict)
    for record in records:  # Oldest first, so later verdicts replace earlier ones.
        key = (Subject(record.subject_type), record.subject_id)
        latest[key][record.actor] = record.verdict
    return {
        key: Verdict(next(iter(values)))
        if len(values := set(verdicts.values())) == 1
        else Verdict.CONFLICT
        for key, verdicts in latest.items()
    }


async def load_verdicts(
    session: AsyncSession, since: datetime | None = None
) -> dict[tuple[Subject, UUID], Verdict]:
    query = select(FeedbackRecord).order_by(FeedbackRecord.created_at)
    if since is not None:
        query = query.where(FeedbackRecord.created_at >= since)
    return _combine((await session.scalars(query)).all())


async def alert_verdicts(session: AsyncSession) -> dict[UUID, Verdict]:
    """Return alert verdicts. An alert without its own uses its incident's verdict.

    If the two disagree, the alert is treated as a conflict.
    """
    verdicts = await load_verdicts(session)
    results = {
        subject_id: verdict
        for (subject, subject_id), verdict in verdicts.items()
        if subject is Subject.ALERT
    }
    incidents = {
        subject_id: verdict
        for (subject, subject_id), verdict in verdicts.items()
        if subject is Subject.INCIDENT
    }
    if incidents:
        rows = await session.execute(
            select(IncidentAlertRecord.alert_id, IncidentAlertRecord.incident_id).where(
                IncidentAlertRecord.incident_id.in_(incidents.keys())
            )
        )
        for alert_id, incident_id in rows.all():
            verdict = incidents[incident_id]
            if results.setdefault(alert_id, verdict) is not verdict:
                results[alert_id] = Verdict.CONFLICT
    return results

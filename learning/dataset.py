"""Builds training data, with safeguards against poisoning.

These make it harder to teach a model that an attack is normal, but cannot stop a slow
attack that was never detected. Review the source details before approving a model.
"""

import hashlib
import json
from bisect import bisect_left
from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime, timedelta
from typing import Any

import numpy as np
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import EventRecord, FeatureWindowRecord
from detection.features import FEATURE_VERSION, FEATURES, Vector, to_vector
from detection.models.common import Matrix
from learning.feedback import Verdict, alert_verdicts
from shared.events import Severity

MIN_WINDOWS = 1000
MAX_WINDOWS = 50_000
MIN_DAYS = 3
# Gives detection and analysts time to find problems before the data is used.
QUARANTINE = timedelta(hours=24)
MAX_RISK = 40.0
CONFIRMED_MARGIN = timedelta(hours=1)
UNREVIEWED_MARGIN = timedelta(minutes=10)
REVIEWED_MARGIN = timedelta(minutes=2)
# No asset can supply more than this many times its equal share.
MAX_ASSET_SHARE = 2.0
MAX_FALSE_POSITIVE_SHARE = 0.05
MAX_OUTLIER_SCORE = 15.0
MAX_OUTLIER_SHARE = 0.02


class DatasetError(Exception):
    """There is too little data, or it looks unsafe to learn from."""


@dataclass(frozen=True, slots=True)
class Dataset:
    windows: Matrix  # Oldest first.
    provenance: dict[str, Any]


@dataclass(frozen=True, slots=True)
class _Row:
    asset_id: str
    start: datetime
    vector: Vector
    false_positive: bool


def _near(times: Sequence[datetime], time: datetime, margin: timedelta) -> bool:
    index = bisect_left(times, time - margin)
    return index < len(times) and times[index] <= time + margin


def _thin(rows: list[_Row], limit: int) -> list[_Row]:
    """Keep evenly spaced rows, so no part of the period is favoured."""
    if len(rows) <= limit:
        return rows
    indexes = np.linspace(0, len(rows) - 1, limit).round().astype(int)
    return [rows[index] for index in indexes]


async def build_dataset(
    session: AsyncSession,
    is_authorized: Callable[[str], bool],
    days: int,
    now: datetime,
) -> Dataset:
    start, end = now - timedelta(days=days), now - QUARANTINE
    verdicts = await alert_verdicts(session)
    times: dict[Verdict | None, defaultdict[str, list[datetime]]] = {
        verdict: defaultdict(list) for verdict in (None, *Verdict)
    }
    alerts = await session.execute(
        select(EventRecord.asset_id, EventRecord.event_id, EventRecord.event_time)
        .where(
            EventRecord.kind == "detection",
            EventRecord.severity.in_(
                [Severity.MEDIUM.value, Severity.HIGH.value, Severity.CRITICAL.value]
            ),
            EventRecord.event_time >= start - CONFIRMED_MARGIN,
            EventRecord.event_time <= end + CONFIRMED_MARGIN,
        )
        .order_by(EventRecord.event_time)
    )
    for asset_id, event_id, time in alerts.all():
        times[verdicts.get(event_id)][asset_id].append(time)

    records = await session.scalars(
        select(FeatureWindowRecord)
        .where(
            FeatureWindowRecord.feature_version == FEATURE_VERSION,
            FeatureWindowRecord.window_start >= start,
            FeatureWindowRecord.window_start < end,
        )
        .order_by(FeatureWindowRecord.window_start.desc())
        .limit(MAX_WINDOWS)
    )
    excluded: Counter[str] = Counter()
    rows: list[_Row] = []
    for record in records:
        asset_id, time = record.asset_id, record.window_start
        if not is_authorized(asset_id):
            excluded["asset not authorized"] += 1
            continue
        if _near(times[Verdict.CONFIRMED][asset_id], time, CONFIRMED_MARGIN):
            excluded["near a confirmed threat"] += 1
            continue
        if _near(times[None][asset_id], time, UNREVIEWED_MARGIN) or _near(
            times[Verdict.CONFLICT][asset_id], time, UNREVIEWED_MARGIN
        ):
            excluded["near an unreviewed or disputed alert"] += 1
            continue
        reviewed = _near(
            times[Verdict.FALSE_POSITIVE][asset_id], time, REVIEWED_MARGIN
        )
        if record.risk_score >= MAX_RISK and not reviewed:
            excluded["high risk"] += 1
            continue
        vector = to_vector(record.features)
        if not np.isfinite(vector).all() or (vector < 0).any():
            excluded["invalid values"] += 1
            continue
        rows.append(_Row(asset_id, time, vector, reviewed))

    rows = _limit_false_positives(_limit_assets(rows, excluded), excluded)
    if len(rows) < MIN_WINDOWS:
        raise DatasetError(
            f"Need {MIN_WINDOWS} usable one-minute windows, but found {len(rows)}"
        )
    rows = _remove_outliers(rows, excluded)
    active_days = {row.start.date() for row in rows}
    if len(rows) < MIN_WINDOWS or len(active_days) < MIN_DAYS:
        raise DatasetError(
            f"Need {MIN_WINDOWS} usable windows from {MIN_DAYS} or more days, but "
            f"found {len(rows)} from {len(active_days)}"
        )

    rows.sort(key=lambda row: (row.start, row.asset_id))
    windows = np.stack([row.vector for row in rows])
    # Covers the exact rows and values, so the dataset can be identified later.
    digest = hashlib.sha256(json.dumps([FEATURE_VERSION, FEATURES]).encode())
    for row in rows:
        digest.update(f"{row.asset_id}|{row.start.isoformat()}|".encode())
        digest.update(row.vector.astype("<f8").tobytes())
    return Dataset(
        windows,
        {
            "sha256": digest.hexdigest(),
            "feature_version": FEATURE_VERSION,
            "first_window": rows[0].start.isoformat(),
            "last_window": rows[-1].start.isoformat(),
            "quarantine_hours": QUARANTINE.total_seconds() / 3600,
            "windows": len(rows),
            "windows_by_asset": dict(Counter(row.asset_id for row in rows)),
            "reviewed_false_positives": sum(row.false_positive for row in rows),
            "excluded": dict(excluded),
        },
    )


def _limit_assets(rows: list[_Row], excluded: Counter[str]) -> list[_Row]:
    by_asset: defaultdict[str, list[_Row]] = defaultdict(list)
    for row in rows:
        by_asset[row.asset_id].append(row)
    if len(by_asset) < 2:
        return rows
    limit = int(MAX_ASSET_SHARE * len(rows) / len(by_asset))
    kept = [row for items in by_asset.values() for row in _thin(items, limit)]
    if dropped := len(rows) - len(kept):
        excluded["over the limit for one asset"] += dropped
    return kept


def _limit_false_positives(rows: list[_Row], excluded: Counter[str]) -> list[_Row]:
    """Limit how much mistaken or malicious feedback can change the model."""
    normal = [row for row in rows if not row.false_positive]
    reviewed = [row for row in rows if row.false_positive]
    kept = _thin(reviewed, int(MAX_FALSE_POSITIVE_SHARE * len(normal)))
    if dropped := len(reviewed) - len(kept):
        excluded["over the limit for false positives"] += dropped
    return normal + kept


def _remove_outliers(rows: list[_Row], excluded: Counter[str]) -> list[_Row]:
    values = np.log1p(np.stack([row.vector for row in rows]))
    median = np.median(values, axis=0)
    spread = np.maximum(1.4826 * np.median(np.abs(values - median), axis=0), 0.25)
    unusual = (np.abs(values - median) / spread).max(axis=1) > MAX_OUTLIER_SCORE
    if unusual.mean() > MAX_OUTLIER_SHARE:
        raise DatasetError(
            f"{unusual.mean():.1%} of the data is extremely unusual (limit "
            f"{MAX_OUTLIER_SHARE:.0%}). Review recent activity before retraining"
        )
    if dropped := int(unusual.sum()):
        excluded["extreme outlier"] += dropped
    return [row for row, remove in zip(rows, unusual, strict=True) if not remove]

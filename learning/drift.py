"""Data drift, model drift and alert quality.

Drift means something changed, not that anything is wrong. It can be caused by normal
changes, attacks or problems with data collection.
"""

from collections import Counter, defaultdict
from collections.abc import Callable, Sequence
from datetime import datetime, timedelta
from enum import StrEnum
from typing import Any

import numpy as np
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import EventRecord, FeatureWindowRecord
from detection.features import FEATURE_VERSION, FEATURES, Vector, to_vector
from detection.models import autoencoder, isolation_forest
from detection.models.common import Matrix
from detection.models.registry import ModelRegistry
from learning.feedback import Verdict, alert_verdicts
from learning.training import alert_rate, load_active

RECENT = timedelta(hours=24)
REFERENCE = timedelta(days=7)
MIN_WINDOWS = 200
MAX_ROWS = 20_000
BINS = 10
# Widely used limits for the population stability index (PSI).
MODERATE = 0.10
SIGNIFICANT = 0.25
MIN_LABELS = 10


class DriftStatus(StrEnum):
    INSUFFICIENT_DATA = "insufficient"
    STABLE = "stable"
    MODERATE = "moderate"
    SIGNIFICANT = "significant"


def stability_index(reference: Vector, recent: Vector) -> float:
    """Return the PSI, which measures how much a distribution has changed."""
    edges = np.unique(np.quantile(reference, np.linspace(0, 1, BINS + 1)[1:-1]))
    expected = np.bincount(
        np.searchsorted(edges, reference, side="right"), minlength=len(edges) + 1
    )
    actual = np.bincount(
        np.searchsorted(edges, recent, side="right"), minlength=len(edges) + 1
    )
    # Adding half a count avoids dividing by zero when a bin is empty.
    expected_share = (expected + 0.5) / (expected + 0.5).sum()
    actual_share = (actual + 0.5) / (actual + 0.5).sum()
    return float(
        ((actual_share - expected_share) * np.log(actual_share / expected_share)).sum()
    )


async def _windows(
    session: AsyncSession,
    is_authorized: Callable[[str], bool],
    start: datetime,
    end: datetime,
) -> Matrix:
    rows = await session.execute(
        select(FeatureWindowRecord.asset_id, FeatureWindowRecord.features)
        .where(
            FeatureWindowRecord.feature_version == FEATURE_VERSION,
            FeatureWindowRecord.window_start >= start,
            FeatureWindowRecord.window_start < end,
        )
        .order_by(FeatureWindowRecord.window_start.desc())
        .limit(MAX_ROWS)
    )
    vectors = [
        to_vector(features)
        for asset_id, features in rows.all()
        if is_authorized(asset_id)
    ]
    return np.stack(vectors) if vectors else np.empty((0, len(FEATURES)))


def _status(values: Sequence[float]) -> DriftStatus:
    highest = max(values, default=0.0)
    if highest >= SIGNIFICANT:
        return DriftStatus.SIGNIFICANT
    return DriftStatus.MODERATE if highest >= MODERATE else DriftStatus.STABLE


def _compare(
    reference: Matrix, recent: Matrix, registry: ModelRegistry
) -> tuple[DriftStatus, dict[str, Any]]:
    features = {
        name: round(stability_index(reference[:, index], recent[:, index]), 4)
        for index, name in enumerate(FEATURES)
    }
    data_status = _status(list(features.values()))

    models: list[dict[str, Any]] = []
    model_drift = False
    for name in (isolation_forest.NAME, autoencoder.NAME):
        try:
            model = load_active(registry, name)
        except Exception as error:
            models.append({"name": name, "error": type(error).__name__})
            continue
        if model is None:
            continue
        before, now = alert_rate(model, reference), alert_rate(model, recent)
        drifted = now > 0.02 and now > 3 * before
        model_drift = model_drift or drifted
        models.append(
            {
                "name": name,
                "reference_alert_rate": before,
                "recent_alert_rate": now,
                "drifted": drifted,
            }
        )
    status = DriftStatus.SIGNIFICANT if model_drift else data_status
    return status, {
        "data_status": data_status.value,
        "features": features,
        "models": models,
    }


async def _alert_quality(session: AsyncSession, since: datetime) -> list[dict[str, Any]]:
    """Return false-positive rates by detector, based only on reviewed alerts."""
    verdicts = {
        alert_id: verdict
        for alert_id, verdict in (await alert_verdicts(session)).items()
        if verdict is not Verdict.CONFLICT
    }
    if not verdicts:
        return []
    detector = EventRecord.payload["detector"].astext
    rows = await session.execute(
        select(EventRecord.event_id, detector).where(
            EventRecord.kind == "detection",
            EventRecord.event_time >= since,
            EventRecord.event_id.in_(verdicts.keys()),
        )
    )
    counts: defaultdict[str, Counter[Verdict]] = defaultdict(Counter)
    for alert_id, name in rows.all():
        counts[name][verdicts[alert_id]] += 1
    results: list[dict[str, Any]] = []
    for name, found in sorted(counts.items()):
        total = found.total()
        rate = found[Verdict.FALSE_POSITIVE] / total
        results.append(
            {
                "detector": name,
                "reviewed": total,
                "false_positive_rate": round(rate, 4),
                # Too few reviews would make the rate misleading.
                "needs_review": total >= MIN_LABELS and rate > 0.5,
            }
        )
    return results


async def check_drift(
    session: AsyncSession,
    is_authorized: Callable[[str], bool],
    registry: ModelRegistry,
    now: datetime,
    run: Callable[..., Any],
) -> tuple[DriftStatus, dict[str, Any]]:
    """Compare the last 24 hours with the 7 days before. `run` does the CPU work."""
    recent_start = now - RECENT
    recent = await _windows(session, is_authorized, recent_start, now)
    reference = await _windows(
        session, is_authorized, recent_start - REFERENCE, recent_start
    )
    status = DriftStatus.INSUFFICIENT_DATA
    result: dict[str, Any] = {"features": {}, "models": []}
    if min(len(recent), len(reference)) >= MIN_WINDOWS:
        status, result = await run(_compare, reference, recent, registry)
    result["recent_windows"] = len(recent)
    result["reference_windows"] = len(reference)
    result["alert_quality"] = await _alert_quality(session, now - timedelta(days=30))
    return status, result

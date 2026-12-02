"""In-memory detection state. It does no I/O; the service saves the results."""

import time
from collections.abc import Iterable, Iterator
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from detection.alerts import build_alert
from detection.baseline import RollingBaseline
from detection.features import (
    FEATURE_VERSION,
    WINDOW_SECONDS,
    FeatureWindow,
    Vector,
    label,
    to_vector,
)
from detection.models.loader import ModelSet
from detection.risk import MIN_ALERT_RISK, Assessment, assess
from detection.rules import RuleEngine, RuleMatch
from shared.events import (
    DetectionPayload,
    Event,
    NormalizedEvent,
    RiskFactor,
    ThreatCategory,
)

WINDOW = timedelta(seconds=WINDOW_SECONDS)
# Wait this long for late events before closing a window.
GRACE = timedelta(seconds=30)
# Also close an asset's windows once it has sent nothing for this long.
IDLE_SECONDS = 120
# Very old or invalid timestamps are not useful for real-time detection.
MAX_EVENT_AGE = timedelta(days=7)
# Repeat a behavioural alert sooner only if its risk rises by this much.
ALERT_COOLDOWN = timedelta(minutes=10)
RISK_INCREASE = 15.0

_TECHNIQUES = {
    ThreatCategory.RECONNAISSANCE: ("T1046",),
    ThreatCategory.BRUTE_FORCE: ("T1110",),
    ThreatCategory.DOS: ("T1498",),
}


@dataclass(frozen=True, slots=True)
class ClosedWindow:
    asset_id: str
    start: datetime
    window: FeatureWindow
    features: dict[str, float]
    vector: Vector


@dataclass(slots=True)
class _Asset:
    baseline: RollingBaseline
    windows: dict[datetime, FeatureWindow] = field(default_factory=dict)
    watermark: datetime = datetime.min.replace(tzinfo=UTC)
    last_seen: float = field(default_factory=time.monotonic)
    last_alerts: dict[ThreatCategory, tuple[datetime, float]] = field(
        default_factory=dict
    )


class DetectionEngine:
    def __init__(self, rules: RuleEngine, models: ModelSet) -> None:
        self._rules = rules
        self._models = models
        self._assets: dict[str, _Asset] = {}

    def knows(self, asset_id: str) -> bool:
        return asset_id in self._assets

    def add_asset(self, asset_id: str, history: Iterable[Vector]) -> None:
        self._assets[asset_id] = _Asset(RollingBaseline(history))

    def observe(self, normalized: NormalizedEvent) -> list[NormalizedEvent]:
        """Update state with one event and return any rule alerts.

        The asset must already have been added.
        """
        event = normalized.event
        # A device clock running ahead must not close windows early.
        event_time = min(normalized.event_time, normalized.received_at)
        if event_time < normalized.received_at - MAX_EVENT_AGE:
            return []

        asset = self._assets[event.asset_id]
        asset.last_seen = time.monotonic()
        asset.watermark = max(asset.watermark, event_time)
        seconds = int(event_time.timestamp()) // WINDOW_SECONDS * WINDOW_SECONDS
        start = datetime.fromtimestamp(seconds, UTC)
        # Any event, even a heartbeat, opens a window, so quiet minutes count as normal.
        asset.windows.setdefault(start, FeatureWindow()).add(event)

        matches = self._rules.evaluate(
            event.asset_id,
            event.event_id,
            event_time,
            event.payload.model_dump(mode="json"),
        )
        return [self._rule_alert(event, event_time, match) for match in matches]

    def discard_windows_before(self, cutoff: datetime) -> None:
        for asset in self._assets.values():
            for start in [start for start in asset.windows if start < cutoff]:
                del asset.windows[start]

    def closed_windows(self) -> Iterator[ClosedWindow]:
        """Remove and return finished windows, oldest first for each asset."""
        now = time.monotonic()
        for asset_id, asset in self._assets.items():
            idle = now - asset.last_seen >= IDLE_SECONDS
            for start in sorted(asset.windows):
                if not idle and asset.watermark < start + WINDOW + GRACE:
                    break
                window = asset.windows.pop(start)
                features = window.features()
                yield ClosedWindow(
                    asset_id, start, window, features, to_vector(features)
                )

    def assess_window(self, closed: ClosedWindow) -> Assessment | None:
        signals = self._models.signals(closed.features)
        baseline = self._assets[closed.asset_id].baseline.score(closed.vector)
        if baseline is not None:
            signals.append(baseline)
        return assess(signals)

    def record_window(
        self, closed: ClosedWindow, assessment: Assessment | None
    ) -> NormalizedEvent | None:
        """Add a newly saved window to the baseline and return its alert, if any."""
        asset = self._assets[closed.asset_id]
        asset.baseline.add(closed.vector)
        if assessment is None or assessment.risk < MIN_ALERT_RISK:
            return None

        last = asset.last_alerts.get(assessment.category)
        if last is not None:
            last_time, last_risk = last
            recent = closed.start - last_time < ALERT_COOLDOWN
            if recent and assessment.risk < last_risk + RISK_INCREASE:
                return None
        asset.last_alerts[assessment.category] = (closed.start, assessment.risk)
        return self._window_alert(closed, assessment)

    def _rule_alert(
        self, event: Event, event_time: datetime, match: RuleMatch
    ) -> NormalizedEvent:
        rule = match.rule
        risk = round(100 * rule.impact * rule.confidence, 2)
        payload = DetectionPayload(
            detector=f"rule:{rule.id}",
            detector_version=self._rules.version,
            method="conventional",
            title=rule.title,
            description=rule.description,
            category=rule.category,
            confidence=rule.confidence,
            risk_score=risk,
            explanations=(
                RiskFactor(
                    name=rule.id, contribution=risk, detail=match.detail[:1024]
                ),
            ),
            evidence_event_ids=match.evidence,
            technique_ids=rule.technique_ids,
        )
        return build_alert(
            event.asset_id, f"rule:{rule.id}:{event.event_id}", event_time, payload
        )

    @staticmethod
    def _window_alert(
        closed: ClosedWindow, assessment: Assessment
    ) -> NormalizedEvent:
        category = assessment.category
        title = (
            "Unusual device activity"
            if category is ThreatCategory.ANOMALY
            else f"Possible {label(category.value)}"
        )
        features = list(
            dict.fromkeys(
                name for signal in assessment.signals for name in signal.features
            )
        )
        detectors = ", ".join(label(s.detector) for s in assessment.signals)
        versions = [f"features={FEATURE_VERSION}"]
        versions += [f"{s.detector}={s.version}" for s in assessment.signals]
        payload = DetectionPayload(
            detector="behavioural",
            detector_version=";".join(versions),
            method="conventional",
            title=title,
            description=(
                f"Activity in the minute from {closed.start.isoformat()} was flagged "
                f"by: {detectors}."
            ),
            category=category,
            confidence=assessment.confidence,
            risk_score=assessment.risk,
            explanations=assessment.factors,
            evidence_event_ids=closed.window.evidence(features),
            technique_ids=_TECHNIQUES.get(category, ()),
        )
        return build_alert(
            closed.asset_id,
            f"window:{closed.start.isoformat()}",
            closed.start + WINDOW,
            payload,
        )

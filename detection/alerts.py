from datetime import UTC, datetime
from uuid import UUID, uuid5

from detection.risk import severity_for
from shared.events import DetectionPayload, Event, EventSource, NormalizedEvent

# Fixed namespace: reprocessing the same data gives alerts the same IDs, so the
# database ignores the copies.
_NAMESPACE = UUID("6f0c7a52-3b1e-4c55-9d0a-8f4f0f7c2e11")


def build_alert(
    asset_id: str,
    key: str,
    occurred_at: datetime,
    payload: DetectionPayload,
    correlation_id: UUID | None = None,
) -> NormalizedEvent:
    event = Event(
        event_id=uuid5(_NAMESPACE, f"{asset_id}:{key}"),
        correlation_id=correlation_id,
        asset_id=asset_id,
        source=EventSource.DETECTION,
        occurred_at=occurred_at,
        severity=severity_for(payload.risk_score),
        payload=payload,
    )
    return NormalizedEvent(
        event=event, event_time=occurred_at, received_at=datetime.now(UTC)
    )

"""Conversion between NormalizedEvent and its database row."""

from backend.models import EventRecord
from shared.events import Event, NormalizedEvent


def to_row(normalized: NormalizedEvent, ingest_id: str) -> dict[str, object]:
    event = normalized.event
    return {
        "asset_id": event.asset_id,
        "event_id": event.event_id,
        "ingest_id": ingest_id,
        "schema_version": event.schema_version,
        "correlation_id": event.correlation_id,
        "source": event.source.value,
        "kind": event.payload.kind,
        "severity": event.severity.value,
        "event_time": normalized.event_time,
        "occurred_at": event.occurred_at,
        "received_at": normalized.received_at,
        "payload": event.payload.model_dump(mode="json"),
    }


def from_record(record: EventRecord) -> NormalizedEvent:
    """Raises ValidationError if the row no longer matches the event schema."""
    return NormalizedEvent(
        event=Event.model_validate(
            {
                "schema_version": record.schema_version,
                "event_id": record.event_id,
                "correlation_id": record.correlation_id,
                "asset_id": record.asset_id,
                "source": record.source,
                "occurred_at": record.occurred_at,
                "severity": record.severity,
                "payload": record.payload,
            }
        ),
        event_time=record.event_time,
        received_at=record.received_at,
    )

from datetime import UTC, datetime, timedelta
from ipaddress import IPv6Address, ip_address
from typing import Any

from shared.events import Event, NormalizedEvent

MAX_CLOCK_AHEAD = timedelta(minutes=5)
_IP_FIELDS = ("source_ip", "destination_ip")


def _strip_nul(value: Any) -> Any:
    # PostgreSQL text and JSONB cannot store NUL characters.
    if isinstance(value, str):
        return value.replace("\x00", "")
    if isinstance(value, dict):
        return {key: _strip_nul(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_strip_nul(item) for item in value]
    return value


def _canonical_ip(value: str) -> str:
    address = ip_address(value)
    if isinstance(address, IPv6Address) and address.ipv4_mapped:
        return str(address.ipv4_mapped)
    return str(address)


def normalize(raw_event: str, received_at: str) -> NormalizedEvent:
    """Validate a queued event and convert it to its stored form.

    Raises ValueError (including ValidationError) or OverflowError for bad events.
    """
    received = datetime.fromisoformat(received_at).astimezone(UTC)
    data = _strip_nul(Event.model_validate_json(raw_event).model_dump(mode="json"))
    payload = data["payload"]
    for field in _IP_FIELDS:
        if payload.get(field):
            payload[field] = _canonical_ip(payload[field])

    event = Event.model_validate(data)
    occurred = event.occurred_at.astimezone(UTC)
    # Past times are kept: they are normal after an agent has been offline.
    clock_ahead = occurred > received + MAX_CLOCK_AHEAD
    return NormalizedEvent(
        event=event.model_copy(update={"occurred_at": occurred}),
        event_time=received if clock_ahead else occurred,
        received_at=received,
    )

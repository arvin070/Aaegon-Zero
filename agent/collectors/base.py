from collections.abc import Mapping, Sequence
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Protocol

from shared.events import EventPayload, Severity


def utc_now() -> datetime:
    return datetime.now(UTC)


def clean(value: str, limit: int = 256) -> str:
    """Make untrusted OS text valid, bounded UTF-8 (filenames can be any bytes)."""
    text = value.encode("utf-8", "backslashreplace").decode().replace("\x00", "")
    return text[:limit] or "unknown"


@dataclass(frozen=True, slots=True)
class Observation:
    payload: EventPayload
    severity: Severity = Severity.INFO
    occurred_at: datetime = field(default_factory=utc_now)


@dataclass(frozen=True, slots=True)
class Collection:
    observations: Sequence[Observation] = ()
    # Saved in the same transaction as the observations.
    state: Mapping[str, str] = field(default_factory=dict)


class Collector(Protocol):
    name: str
    interval: float

    def collect(self) -> Collection: ...

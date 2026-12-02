"""Turns decoy activity into events and alerts.

Only the interaction type, service and source address are kept. Submitted passwords,
commands, paths and other text are discarded. A username is only compared with decoy
accounts, because people sometimes type a real password there.
"""

import logging
from collections.abc import Iterable, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from ipaddress import IPv4Address, IPv6Address, ip_address
from typing import Annotated, Any
from uuid import UUID, uuid5

from pydantic import BaseModel, ConfigDict, Field, ValidationError

from backend.models import DecoyRecord
from deception.catalog import DecoyKind, ServiceName
from detection.alerts import build_alert
from detection.risk import IMPACT, severity_for
from shared.events import (
    DeceptionPayload,
    DecoyInteraction,
    DetectionPayload,
    Event,
    EventSource,
    NormalizedEvent,
    RiskFactor,
    ThreatCategory,
)

logger = logging.getLogger(__name__)

RULES_VERSION = "1"
MAX_EVENT_AGE = timedelta(days=1)
EVENT_BUCKET_SECONDS = 60
ALERT_BUCKET_SECONDS = 600
# Allows for the delay before the controller sees that a service started or stopped.
LIFETIME_MARGIN = timedelta(minutes=3)

_NAMESPACE = UUID("c9a3e0d1-7f42-4f5d-9a6b-31d7a2e58c04")
_CONTACT = DecoyInteraction.CONTACT
_LOGIN = DecoyInteraction.LOGIN_ATTEMPT

# OpenCanary log types. All others, such as start-up messages, are ignored.
_LOG_TYPES = {
    2000: (ServiceName.FTP, _LOGIN),
    2001: (ServiceName.FTP, _CONTACT),
    3000: (ServiceName.HTTP, _CONTACT),
    3001: (ServiceName.HTTP, _LOGIN),
    4000: (ServiceName.SSH, _CONTACT),
    4002: (ServiceName.SSH, _LOGIN),
    6001: (ServiceName.TELNET, _LOGIN),
    6002: (ServiceName.TELNET, _CONTACT),
    8001: (ServiceName.MYSQL, _LOGIN),
    9003: (ServiceName.MYSQL, _CONTACT),
    17001: (ServiceName.REDIS, _CONTACT),
}


@dataclass(frozen=True, slots=True)
class _Rule:
    id: str
    title: str
    description: str
    category: ThreatCategory
    confidence: float
    techniques: tuple[str, ...]


# DECOY-1xx is for services and DECOY-2xx is for files. Attack prediction relies on
# this difference; see prediction.evidence.
_RULES = {
    DecoyInteraction.CONTACT: _Rule(
        "DECOY-101",
        "Decoy service contacted",
        "Something connected to a decoy service, which has no normal use. This can "
        "also be an authorized scan.",
        ThreatCategory.RECONNAISSANCE,
        0.8,
        ("T1046",),
    ),
    DecoyInteraction.LOGIN_ATTEMPT: _Rule(
        "DECOY-102",
        "Login attempt on a decoy service",
        "Someone tried to sign in to a decoy service, which has no working accounts.",
        ThreatCategory.BRUTE_FORCE,
        0.9,
        ("T1110",),
    ),
    DecoyInteraction.CREDENTIAL_USED: _Rule(
        "DECOY-103",
        "Decoy account used",
        "Someone used a decoy account that appears only in a decoy file, so someone "
        "has probably read the file or obtained a copy.",
        ThreatCategory.CREDENTIAL_THEFT,
        0.97,
        ("T1552.001",),
    ),
    DecoyInteraction.FILE_OPENED: _Rule(
        "DECOY-201",
        "Decoy file opened",
        "A decoy file was opened. Backups, indexing and virus scans can also do this.",
        ThreatCategory.RECONNAISSANCE,
        0.5,
        ("T1083",),
    ),
    DecoyInteraction.FILE_CHANGED: _Rule(
        "DECOY-202",
        "Decoy file changed",
        "A decoy file was changed. Nothing should normally edit it.",
        ThreatCategory.MALWARE,
        0.6,
        (),
    ),
    DecoyInteraction.FILE_REMOVED: _Rule(
        "DECOY-203",
        "Decoy file moved or deleted",
        "A decoy file was moved or deleted, but not by automatic cleanup.",
        ThreatCategory.MALWARE,
        0.5,
        (),
    ),
}


class _RawEvent(BaseModel):
    model_config = ConfigDict(extra="ignore", hide_input_in_errors=True)

    logtype: int
    src_host: Annotated[str, Field(max_length=64)]
    utc_time: Annotated[str, Field(max_length=32)]
    logdata: dict[str, Any] | Any = None


@dataclass(frozen=True, slots=True)
class Interaction:
    decoy: DecoyRecord
    type: DecoyInteraction
    time: datetime
    asset_id: str  # Where it happened.
    service: ServiceName | None = None
    source_ip: IPv4Address | IPv6Address | None = None


def _username(raw: _RawEvent) -> str | None:
    value = raw.logdata.get("USERNAME") if isinstance(raw.logdata, dict) else None
    if not isinstance(value, str) or len(value) > 128:
        return None
    value = value.strip()
    # Some services log the username in Python's bytes format.
    if value.startswith(("b'", 'b"')) and value.endswith(value[1]):
        value = value[2:-1]
    return value


def _event_time(value: str, now: datetime) -> datetime | None:
    try:
        parsed = datetime.strptime(value, "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)
    except ValueError:
        return None
    if parsed < now - MAX_EVENT_AGE:
        return None
    return min(parsed, now)


def _was_running(decoy: DecoyRecord, time: datetime) -> bool:
    if decoy.deployed_at is None:
        return False
    ended = decoy.closed_at
    return decoy.deployed_at - LIFETIME_MARGIN <= time and (
        ended is None or time <= ended + LIFETIME_MARGIN
    )


def parse_sensor_lines(
    lines: Iterable[bytes],
    decoys: Sequence[DecoyRecord],
    sensor_asset: str,
    now: datetime,
) -> list[Interaction]:
    """Match log lines to decoys. The list must include recently closed decoys."""
    accounts = {
        decoy.username: decoy
        for decoy in decoys
        # Without a deployment time, the file was never known to be in place. Manual
        # files can be placed before an operator confirms it, so check those too.
        if decoy.username
        and (decoy.deployed_at is not None or decoy.placement == "manual")
    }
    interactions: list[Interaction] = []
    skipped = 0
    for line in lines:
        try:
            raw = _RawEvent.model_validate_json(line)
            known = _LOG_TYPES.get(raw.logtype)
            if known is None:
                continue
            source = ip_address(raw.src_host)
        except (ValidationError, ValueError):
            skipped += 1
            continue
        service, interaction = known
        time = _event_time(raw.utc_time, now)
        if time is None:
            continue

        # Report stolen accounts even after their decoy closes: they are still evidence.
        stolen = (
            accounts.get(_username(raw) or "") if interaction is _LOGIN else None
        )
        if stolen is not None:
            interaction = DecoyInteraction.CREDENTIAL_USED
        decoy = stolen or next(
            (
                item
                for item in decoys
                if item.kind == DecoyKind.SERVICE.value
                and item.template == service.value
                and _was_running(item, time)
            ),
            None,
        )
        if decoy is None:
            skipped += 1
            continue
        interactions.append(
            Interaction(decoy, interaction, time, sensor_asset, service, source)
        )
    if skipped:
        # Log only the count, because the lines can contain submitted passwords.
        logger.warning("sensor_lines_skipped", extra={"count": skipped})
    return interactions


def _bucket(time: datetime, seconds: int) -> int:
    return int(time.timestamp()) // seconds


def to_event(interaction: Interaction) -> NormalizedEvent:
    """Build an event. Repeats within a minute get the same ID, so one is stored."""
    decoy = interaction.decoy
    rule = _RULES[interaction.type]
    key = (
        f"{decoy.id}:{interaction.type.value}:{interaction.service}:"
        f"{interaction.source_ip}:{_bucket(interaction.time, EVENT_BUCKET_SECONDS)}"
    )
    event = Event(
        event_id=uuid5(_NAMESPACE, key),
        asset_id=interaction.asset_id,
        source=EventSource.DECEPTION,
        occurred_at=interaction.time,
        severity=severity_for(100 * IMPACT[rule.category] * rule.confidence),
        payload=DeceptionPayload(
            decoy_id=decoy.id,
            decoy_kind=DecoyKind(decoy.kind).value,
            template=decoy.template,
            placed_on=decoy.asset_id,
            interaction=interaction.type,
            service=interaction.service.value if interaction.service else None,
            source_ip=interaction.source_ip,
        ),
    )
    return NormalizedEvent(
        event=event,
        event_time=interaction.time,
        received_at=datetime.now(UTC),
    )


def to_alert(normalized: NormalizedEvent) -> NormalizedEvent:
    """Build an alert. Repeats within 10 minutes get the same ID, so one is stored."""
    event = normalized.event
    payload = event.payload
    if not isinstance(payload, DeceptionPayload):
        raise TypeError("expected a deception event")
    rule = _RULES[payload.interaction]
    risk = round(100 * IMPACT[rule.category] * rule.confidence, 2)
    source = f" from {payload.source_ip}" if payload.source_ip else ""
    where = f" through the {payload.service} decoy" if payload.service else ""
    detail = (
        f"{payload.interaction.value} on {payload.decoy_id} "
        f"({payload.template}, placed on {payload.placed_on}){where}{source}"
    )
    # "rule:" tells the knowledge graph that the evidence directly caused the alert.
    return build_alert(
        event.asset_id,
        f"decoy:{payload.decoy_id}:{rule.id}:{payload.service}:{payload.source_ip}:"
        f"{_bucket(normalized.event_time, ALERT_BUCKET_SECONDS)}",
        normalized.event_time,
        DetectionPayload(
            detector=f"rule:{rule.id}",
            detector_version=RULES_VERSION,
            method="conventional",
            title=rule.title,
            description=rule.description,
            category=rule.category,
            confidence=rule.confidence,
            risk_score=risk,
            explanations=(
                RiskFactor(name=rule.id, contribution=risk, detail=detail),
            ),
            evidence_event_ids=(event.event_id,),
            technique_ids=rule.techniques,
        ),
    )

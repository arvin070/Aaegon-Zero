"""Decoy states, allowed changes and history."""

import secrets
from collections.abc import Sequence
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Literal

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import DecoyHistoryRecord, DecoyRecord
from deception.catalog import (
    FILE_SPECS,
    DecoyKind,
    FileTemplate,
    ServiceName,
    create_file,
)
from deception.config import DeceptionSettings
from shared.events import ExecutionMode

MAX_OPEN_FILES = 20
MAX_PROPOSALS = 20
SYSTEM = "system"

Placement = Literal["local", "manual"]


class Status(StrEnum):
    PROPOSED = "proposed"
    REJECTED = "rejected"
    SIMULATED = "simulated"  # Approved in dry-run mode. Nothing was deployed.
    APPROVED = "approved"  # Being deployed.
    AWAITING_PLACEMENT = "awaiting_placement"  # A person must place the file.
    ACTIVE = "active"
    RETIRING = "retiring"  # Being removed.
    REMOVAL_REQUIRED = "removal_required"  # A person must remove the file.
    RETIRED = "retired"
    FAILED = "failed"


CLOSED = frozenset({Status.REJECTED, Status.RETIRED, Status.FAILED})
# These use resources or may be in place.
DEPLOYED = frozenset(
    {
        Status.APPROVED,
        Status.AWAITING_PLACEMENT,
        Status.ACTIVE,
        Status.RETIRING,
        Status.REMOVAL_REQUIRED,
    }
)

_ALLOWED: dict[Status, frozenset[Status]] = {
    Status.PROPOSED: frozenset(
        {
            Status.REJECTED,
            Status.SIMULATED,
            Status.APPROVED,
            Status.AWAITING_PLACEMENT,
        }
    ),
    Status.SIMULATED: frozenset({Status.RETIRED}),
    Status.APPROVED: frozenset({Status.ACTIVE, Status.RETIRING, Status.FAILED}),
    Status.AWAITING_PLACEMENT: frozenset({Status.ACTIVE, Status.REMOVAL_REQUIRED}),
    Status.ACTIVE: frozenset({Status.RETIRING, Status.REMOVAL_REQUIRED}),
    Status.RETIRING: frozenset({Status.RETIRED, Status.FAILED}),
    Status.REMOVAL_REQUIRED: frozenset({Status.RETIRED}),
}


class LifecycleError(ValueError):
    """The request is not allowed in the decoy's current state."""


def set_status(
    session: AsyncSession, decoy: DecoyRecord, status: Status, actor: str, detail: str
) -> None:
    current = Status(decoy.status)
    if status not in _ALLOWED.get(current, frozenset()):
        raise LifecycleError(f"A {current.value} decoy cannot become {status.value}")
    now = datetime.now(UTC)
    decoy.status = status.value
    decoy.status_detail = detail[:512]
    decoy.updated_at = now
    if status is Status.ACTIVE:
        decoy.deployed_at = now
    if status in CLOSED:
        decoy.closed_at = now
    _record(session, decoy, actor, now)


def _record(
    session: AsyncSession, decoy: DecoyRecord, actor: str, now: datetime
) -> None:
    session.add(
        DecoyHistoryRecord(
            decoy_id=decoy.id,
            time=now,
            status=decoy.status,
            actor=actor,
            detail=decoy.status_detail,
        )
    )


async def get_decoy(session: AsyncSession, decoy_id: str) -> DecoyRecord | None:
    """Lock the row, so the API and controller cannot change it at the same time."""
    return await session.get(DecoyRecord, decoy_id, with_for_update=True)


async def open_decoys(session: AsyncSession) -> Sequence[DecoyRecord]:
    """Lock and return decoys that are not closed. Every caller locks in ID order."""
    records = await session.scalars(
        select(DecoyRecord)
        .where(DecoyRecord.status.not_in([status.value for status in CLOSED]))
        .order_by(DecoyRecord.id)
        .with_for_update()
    )
    return records.all()


async def propose(
    session: AsyncSession,
    settings: DeceptionSettings,
    kind: DecoyKind,
    template: ServiceName | FileTemplate,
    asset_id: str,
    ttl_hours: int,
    actor: str,
    reasons: Sequence[str],
    risk_score: float = 0.0,
) -> DecoyRecord:
    """Add a proposal. It has no effect until an operator approves it."""
    if not settings.is_authorized(asset_id):
        raise LifecycleError("The asset is not authorized")
    if settings.deception_asset_id is None:
        raise LifecycleError("Set AEGIS_DECEPTION_ASSET_ID first")
    is_local = asset_id == settings.deception_asset_id
    if kind is DecoyKind.SERVICE and not is_local:
        raise LifecycleError("Service decoys can run only on the sensor's device")
    waiting = await session.scalar(
        select(func.count())
        .select_from(DecoyRecord)
        .where(DecoyRecord.status == Status.PROPOSED.value)
    )
    if (waiting or 0) >= MAX_PROPOSALS:
        raise LifecycleError("Too many proposals are waiting for review")

    now = datetime.now(UTC)
    decoy = DecoyRecord(
        id=f"decoy-{secrets.token_hex(8)}",
        kind=kind.value,
        template=template.value,
        asset_id=asset_id,
        placement="local" if is_local else "manual",
        status=Status.PROPOSED.value,
        status_detail="Waiting for approval",
        risk_score=risk_score,
        reasons=list(reasons),
        ttl_hours=ttl_hours,
        created_at=now,
        updated_at=now,
    )
    if kind is DecoyKind.FILE:
        file_template = FileTemplate(template)
        service = FILE_SPECS[file_template].service
        file = create_file(
            file_template, settings.decoy_address, settings.published_port(service)
        )
        decoy.filename = file.filename
        decoy.username = file.username
        decoy.content = file.content
        decoy.content_hash = file.content_hash
    session.add(decoy)
    await session.flush()
    _record(session, decoy, actor, now)
    return decoy


async def approve(
    session: AsyncSession, settings: DeceptionSettings, decoy_id: str, actor: str
) -> DecoyRecord:
    # Lock every open decoy, so approvals made together cannot pass the same limit.
    decoys = {decoy.id: decoy for decoy in await open_decoys(session)}
    decoy = decoys.get(decoy_id)
    if decoy is None:
        raise LifecycleError("The decoy does not exist or is closed")
    if decoy.status != Status.PROPOSED.value:
        raise LifecycleError("Only a proposed decoy can be approved")
    if not settings.is_authorized(decoy.asset_id):
        raise LifecycleError("The asset is no longer authorized")
    # The sensor's device may have changed since this was proposed.
    is_local = decoy.asset_id == settings.deception_asset_id
    if (decoy.placement == "local") != is_local:
        raise LifecycleError("The sensor's device has changed; create a new proposal")

    expires_at = datetime.now(UTC) + timedelta(hours=decoy.ttl_hours)
    if settings.deception_mode is ExecutionMode.DRY_RUN:
        decoy.expires_at = expires_at
        set_status(
            session,
            decoy,
            Status.SIMULATED,
            actor,
            "Approved in dry-run mode; nothing was deployed",
        )
        return decoy

    others = [item for item in decoys.values() if item.status in DEPLOYED]
    services = {
        item.template: item for item in others if item.kind == DecoyKind.SERVICE.value
    }
    if decoy.kind == DecoyKind.SERVICE.value:
        if decoy.template in services:
            raise LifecycleError(f"A {decoy.template} decoy is already open")
    else:
        if sum(item.kind == DecoyKind.FILE.value for item in others) >= MAX_OPEN_FILES:
            raise LifecycleError(f"The limit is {MAX_OPEN_FILES} open file decoys")
        needed = FILE_SPECS[FileTemplate(decoy.template)].service
        service = services.get(needed.value)
        if (
            service is None
            or service.status != Status.ACTIVE.value
            or service.expires_at is None
        ):
            raise LifecycleError(
                f"The {needed.value} service decoy must be active first, so that "
                "use of this file's account can be detected"
            )
        # A file must not outlast the service that detects its account.
        expires_at = min(expires_at, service.expires_at)

    decoy.expires_at = expires_at
    if decoy.placement == "manual":
        status = Status.AWAITING_PLACEMENT
        detail = "Approved; a person must place the file"
    else:
        status, detail = Status.APPROVED, "Approved; being deployed"
    set_status(session, decoy, status, actor, detail)
    return decoy


def retire(
    session: AsyncSession, decoy: DecoyRecord, actor: str, detail: str
) -> bool:
    """Start removing a decoy. Returns False if there is nothing to do."""
    match Status(decoy.status):
        case Status.PROPOSED:
            status = Status.REJECTED
        case Status.SIMULATED:
            status = Status.RETIRED
        case Status.AWAITING_PLACEMENT | Status.ACTIVE if decoy.placement == "manual":
            # Even while awaiting placement, the file may already be in place.
            status = Status.REMOVAL_REQUIRED
        case Status.APPROVED | Status.ACTIVE:
            status = Status.RETIRING
        case _:
            return False
    set_status(session, decoy, status, actor, detail)
    return True

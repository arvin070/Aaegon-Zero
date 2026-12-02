"""Operator and enforcer APIs."""

import json
import logging
import time
from datetime import UTC, datetime
from typing import Annotated, Any, TypeVar
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import ConfigDict, Field, TypeAdapter, ValidationError
from sqlalchemy import select

from backend.api.body import read_body
from backend.auth import (
    AdminCredential,
    AnalystCredential,
    ResponderCredential,
    ViewerCredential,
)
from backend.database import Database
from backend.models import (
    ResponseActionRecord,
    ResponseAuditRecord,
    ResponseControlRecord,
    ResponseEnforcerRecord,
)
from response.approvals import action_hash
from response.engine import (
    ENFORCER_ONLINE,
    DeniedError,
    EnforcerReport,
    ResponseEngine,
    ResponseError,
    Status,
)
from response.enforcer.protocol import (
    COMMANDS,
    MAX_CLOCK_SKEW_SECONDS,
    MAX_MESSAGE_BYTES,
    REPORT,
    ProtocolError,
    enforcer_key,
    read_asset_id,
    seal,
    unseal,
)
from shared.events import (
    AssetId,
    Contract,
    ExecutionMode,
    ResponseAction,
    ShortText,
)
from shared.response import Duration, Target

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/response", tags=["response"])
enforcer_router = APIRouter(prefix="/enforcer", tags=["enforcer"])

MAX_BODY_BYTES = 16 * 1024
MAX_NONCES = 10_000

ContractT = TypeVar("ContractT", bound=Contract)


class ProposalRequest(Contract):
    asset_id: AssetId
    action: ResponseAction
    target: Target
    duration_seconds: Duration | None = None
    reason: ShortText


class ApprovalRequest(Contract):
    # Copy this from the action you reviewed. If anything has changed, approval fails.
    action_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    reason: ShortText


class ReasonRequest(Contract):
    reason: ShortText


class ActionView(Contract):
    model_config = ConfigDict(from_attributes=True)

    id: UUID
    asset_id: str
    action: ResponseAction
    target: dict[str, Any]
    duration_seconds: int
    mode: ExecutionMode
    status: Status
    detail: str
    source: str
    proposed_by: str
    risk_score: float
    selection_score: float
    reasons: tuple[str, ...]
    alert_id: UUID | None
    incident_id: UUID | None
    policy: dict[str, Any]
    required_approvals: int
    created_at: datetime
    updated_at: datetime
    approved_at: datetime | None
    expires_at: datetime | None
    closed_at: datetime | None
    action_hash: str = ""


class EnforcerView(Contract):
    asset_id: str
    online: bool
    last_seen: datetime
    # An action is enforced only if the service and the device are both in enforce mode.
    mode: ExecutionMode
    ready: bool
    detail: str


class ResponseState(Contract):
    mode: ExecutionMode
    emergency_stop: bool
    stop_reason: str
    stop_changed_at: datetime
    audit_valid: bool
    audit_detail: str
    enforcers: tuple[EnforcerView, ...]


class AuditEntry(Contract):
    seq: int
    record: dict[str, Any]
    hash: str


class AuditResult(Contract):
    valid: bool
    records_checked: int
    detail: str


def _engine(request: Request) -> ResponseEngine:
    return request.app.state.engine


def _database(request: Request) -> Database:
    return request.app.state.database


Engine = Annotated[ResponseEngine, Depends(_engine)]
Db = Annotated[Database, Depends(_database)]


async def _parse(request: Request, contract: type[ContractT]) -> ContractT:
    """Read the body only after the caller has been authenticated."""
    try:
        return TypeAdapter(contract).validate_json(
            await read_body(request, MAX_BODY_BYTES)
        )
    except ValidationError:
        raise HTTPException(422, "Invalid request") from None


def _view(record: ResponseActionRecord) -> ActionView:
    return ActionView.model_validate(record).model_copy(
        update={"action_hash": action_hash(record)}
    )


def _error(error: ResponseError) -> HTTPException:
    return HTTPException(403 if isinstance(error, DeniedError) else 409, str(error))


@router.get("/status")
async def get_status(
    request: Request, _: ViewerCredential, engine: Engine, database: Db
) -> ResponseState:
    now = datetime.now(UTC)
    async with database.sessions() as session:
        control = await session.get(ResponseControlRecord, 1)
        enforcers = (await session.scalars(select(ResponseEnforcerRecord))).all()
    if control is None:
        raise HTTPException(503, "The emergency stop state is unknown")
    return ResponseState(
        mode=request.app.state.settings.containment_mode,
        emergency_stop=control.emergency_stop,
        stop_reason=control.reason,
        stop_changed_at=control.changed_at,
        audit_valid=engine.audit_check.valid,
        audit_detail=engine.audit_check.detail,
        enforcers=tuple(
            EnforcerView(
                asset_id=item.asset_id,
                online=item.last_seen >= now - ENFORCER_ONLINE,
                last_seen=item.last_seen,
                mode=ExecutionMode(item.mode),
                ready=item.ready,
                detail=item.detail,
            )
            for item in enforcers
        ),
    )


@router.get("/actions")
async def list_actions(
    _: ViewerCredential,
    database: Db,
    status: Status | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[ActionView]:
    """Return actions, newest first."""
    query = (
        select(ResponseActionRecord)
        .order_by(ResponseActionRecord.created_at.desc())
        .limit(limit)
    )
    if status is not None:
        query = query.where(ResponseActionRecord.status == status.value)
    async with database.sessions() as session:
        records = (await session.scalars(query)).all()
    return [_view(record) for record in records]


@router.get("/actions/{action_id}")
async def get_action(
    action_id: UUID, _: ViewerCredential, database: Db
) -> ActionView:
    async with database.sessions() as session:
        record = await session.get(ResponseActionRecord, action_id)
    if record is None:
        raise HTTPException(404, "Action not found")
    return _view(record)


@router.post("/actions", status_code=201)
async def propose_action(
    request: Request, credential: AnalystCredential, engine: Engine
) -> ActionView:
    """Propose an action. It must still be approved separately."""
    body = await _parse(request, ProposalRequest)
    settings = request.app.state.settings
    try:
        record = await engine.propose(
            body.asset_id,
            body.action,
            body.target,
            body.duration_seconds or settings.response_duration_seconds,
            body.reason,
            str(credential.actor_id),
        )
    except ResponseError as error:
        raise _error(error) from None
    return _view(record)


@router.post("/actions/{action_id}/approve")
async def approve_action(
    action_id: UUID,
    request: Request,
    credential: ResponderCredential,
    engine: Engine,
) -> ActionView:
    body = await _parse(request, ApprovalRequest)
    try:
        return _view(
            await engine.approve(
                action_id, credential.actor_id, body.action_hash, body.reason
            )
        )
    except ResponseError as error:
        raise _error(error) from None


@router.post("/actions/{action_id}/reject")
async def reject_action(
    action_id: UUID,
    request: Request,
    credential: ResponderCredential,
    engine: Engine,
) -> ActionView:
    body = await _parse(request, ReasonRequest)
    try:
        return _view(await engine.reject(action_id, str(credential.actor_id), body.reason))
    except ResponseError as error:
        raise _error(error) from None


@router.post("/actions/{action_id}/rollback")
async def rollback_action(
    action_id: UUID,
    request: Request,
    credential: ResponderCredential,
    engine: Engine,
) -> ActionView:
    """Cancel or undo an action. This does not need approval."""
    body = await _parse(request, ReasonRequest)
    try:
        return _view(await engine.rollback(action_id, str(credential.actor_id), body.reason))
    except ResponseError as error:
        raise _error(error) from None


@router.post("/emergency-stop")
async def emergency_stop(
    request: Request, credential: AnalystCredential, engine: Engine
) -> dict[str, int]:
    """Stop new actions, cancel waiting ones and undo the rest."""
    body = await _parse(request, ReasonRequest)
    changed = await engine.emergency_stop(str(credential.actor_id), body.reason)
    return {"actions_changed": changed}


@router.post("/emergency-stop/clear")
async def clear_emergency_stop(
    request: Request, credential: AdminCredential, engine: Engine
) -> dict[str, bool]:
    """Allow new actions again. Stopped actions and approvals are not restored."""
    body = await _parse(request, ReasonRequest)
    try:
        await engine.clear_stop(str(credential.actor_id), body.reason)
    except ResponseError as error:
        raise _error(error) from None
    return {"emergency_stop": False}


@router.get("/audit")
async def list_audit(
    _: ResponderCredential,
    database: Db,
    after: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 100,
) -> list[AuditEntry]:
    """Return audit records, oldest first. This does not verify them."""
    async with database.sessions() as session:
        records = (
            await session.scalars(
                select(ResponseAuditRecord)
                .where(ResponseAuditRecord.seq > after)
                .order_by(ResponseAuditRecord.seq)
                .limit(limit)
            )
        ).all()
    entries: list[AuditEntry] = []
    for item in records:
        try:
            record = json.loads(item.record)
        except ValueError:
            record = {"unreadable": True}
        entries.append(AuditEntry(seq=item.seq, record=record, hash=item.hash))
    return entries


@router.post("/audit/verify")
async def verify_audit(_: ResponderCredential, engine: Engine) -> AuditResult:
    """Check the whole audit log. New actions are blocked if it is not valid."""
    check = await engine.check_audit()
    return AuditResult(
        valid=check.valid, records_checked=check.records, detail=check.detail
    )


class NonceCache:
    """Rejects repeated messages. Each entry lasts longer than its message is valid."""

    def __init__(self) -> None:
        self._seen: dict[tuple[str, str], float] = {}

    def add(self, asset_id: str, nonce: str) -> bool:
        now = time.monotonic()
        if len(self._seen) >= MAX_NONCES:
            self._seen = {key: end for key, end in self._seen.items() if end > now}
        key = (asset_id, nonce)
        if len(self._seen) >= MAX_NONCES or self._seen.get(key, 0) > now:
            return False
        self._seen[key] = now + 3 * MAX_CLOCK_SKEW_SECONDS
        return True


@enforcer_router.post("/poll")
async def poll(request: Request, engine: Engine) -> Response:
    """Exchange signed messages with a device's enforcer.

    The device's own key authenticates it, so it does not need an API token.
    """
    body = await read_body(request, MAX_MESSAGE_BYTES)
    try:
        asset_id = read_asset_id(body)
        key = enforcer_key(request.app.state.master_key, asset_id)
        report = EnforcerReport.model_validate(
            unseal(key, REPORT, asset_id, body), strict=False
        )
    except (ProtocolError, ValidationError, UnicodeError):
        raise HTTPException(401, "Invalid message") from None
    if abs(time.time() - report.time) > MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(401, "The message time is wrong; check the device's clock")
    nonces: NonceCache = request.app.state.nonces
    if not nonces.add(asset_id, report.nonce):
        raise HTTPException(401, "Repeated message")

    reply = await engine.handle_report(report)
    return Response(
        seal(key, COMMANDS, asset_id, reply),
        media_type="application/json",
        headers={"Cache-Control": "no-store"},
    )

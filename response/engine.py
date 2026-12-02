"""Runs each containment action from suggestion to rollback.

Every change takes one database lock first, so changes happen one at a time and the
audit log stays in order. Rolling back never needs the policy, an approval or a valid
audit log.
"""

import asyncio
import hmac
import logging
import time
from collections.abc import AsyncIterator, Sequence
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from enum import StrEnum
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4, uuid5

from pydantic import Field, TypeAdapter, ValidationError
from redis.asyncio import Redis
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import Database
from backend.models import (
    EventRecord,
    IncidentAlertRecord,
    IncidentRecord,
    ResponseActionRecord,
    ResponseApprovalRecord,
    ResponseControlRecord,
    ResponseEnforcerRecord,
)
from backend.pipeline.publish import publish_events, save_events
from backend.pipeline.records import from_record
from backend.pipeline.streams import pause
from detection.risk import severity_for
from intelligence.store import load_events
from prediction.infrastructure import Infrastructure
from response.approvals import ApprovalSigner, action_hash
from response.audit import EMPTY, AuditCheck, AuditLog, Head
from response.config import ResponseSettings
from response.enforcer.protocol import canonical
from response.policy import Decision, PolicyClient, PolicyInput, Stage
from response.selector import Candidate, IncidentFacts, select as select_responses
from shared.events import (
    Contract,
    DetectionPayload,
    Event,
    EventSource,
    ExecutionMode,
    NormalizedEvent,
    ResponseAction,
    ResponsePayload,
    ResponseStatus,
    Severity,
)
from shared.response import ACTION_TARGETS, Target

logger = logging.getLogger(__name__)

# Any constant works, as long as nothing else in this database uses it.
WRITE_LOCK = 0x41454749535F5250
RECONCILE_SECONDS = 5
SUGGEST_SECONDS = 15
AUDIT_CHECK_SECONDS = 3600

COMMAND_LIFETIME = timedelta(seconds=60)
# After this, a command's result is unknown, so it is rolled back.
COMMAND_GRACE = timedelta(seconds=30)
OVERDUE = timedelta(minutes=2)
ENFORCER_ONLINE = timedelta(seconds=30)

ALERT_WINDOW = timedelta(minutes=15)
REPEAT_WINDOW = timedelta(hours=1)
MAX_ALERTS = 100
MAX_SUGGESTIONS = 20
SYSTEM = "system"

_NAMESPACE = UUID("7b0a1f64-6d0c-4d0e-8f1e-52c4ce7f5c19")
_TARGET: TypeAdapter[Contract] = TypeAdapter(Target)


class Status(StrEnum):
    PROPOSED = "proposed"
    REJECTED = "rejected"
    EXPIRED = "expired"
    CANCELLED = "cancelled"
    APPROVED = "approved"
    DISPATCHED = "dispatched"  # Sent, or about to be. The result is not known yet.
    ACTIVE = "active"
    SIMULATED = "simulated"  # Checked by the device, but not applied.
    ROLLING_BACK = "rolling_back"
    ROLLED_BACK = "rolled_back"
    FAILED = "failed"


WAITING = frozenset({Status.PROPOSED, Status.APPROVED})
# These may be in effect on a device.
IN_EFFECT = frozenset({Status.DISPATCHED, Status.ACTIVE, Status.ROLLING_BACK})
OPEN = WAITING | IN_EFFECT

_ALLOWED: dict[Status, frozenset[Status]] = {
    Status.PROPOSED: frozenset(
        {Status.APPROVED, Status.REJECTED, Status.EXPIRED, Status.CANCELLED}
    ),
    Status.APPROVED: frozenset(
        {Status.DISPATCHED, Status.EXPIRED, Status.CANCELLED}
    ),
    Status.DISPATCHED: frozenset(
        {
            Status.ACTIVE,
            Status.SIMULATED,
            Status.FAILED,
            Status.ROLLING_BACK,
            Status.ROLLED_BACK,
        }
    ),
    Status.ACTIVE: frozenset({Status.ROLLING_BACK, Status.ROLLED_BACK}),
    Status.ROLLING_BACK: frozenset({Status.ROLLED_BACK}),
}
# The status shown in events. Others do not create an event.
_EVENT_STATUS = {
    Status.PROPOSED: ResponseStatus.PROPOSED,
    Status.REJECTED: ResponseStatus.REJECTED,
    Status.EXPIRED: ResponseStatus.EXPIRED,
    Status.CANCELLED: ResponseStatus.CANCELLED,
    Status.APPROVED: ResponseStatus.APPROVED,
    Status.ACTIVE: ResponseStatus.EXECUTED,
    Status.SIMULATED: ResponseStatus.SIMULATED,
    Status.ROLLED_BACK: ResponseStatus.ROLLED_BACK,
    Status.FAILED: ResponseStatus.FAILED,
}


class ResponseError(ValueError):
    """The request does not fit the action's current state."""


class DeniedError(ResponseError):
    """A fixed limit or the policy denied the action."""


class CommandReport(Contract):
    id: UUID
    status: Literal[
        "applying",
        "active",
        "simulated",
        "refused",
        "failed",
        "rolled_back",
        "rollback_failed",
    ]
    detail: Annotated[str, Field(max_length=512)]
    expires_in: Annotated[float, Field(ge=0, le=7200)] | None = None


class EnforcerReport(Contract):
    version: int
    asset_id: str
    nonce: Annotated[str, Field(pattern=r"^[0-9a-f]{32}$")]
    time: float
    boot_id: UUID
    mode: ExecutionMode
    ready: bool
    detail: Annotated[str, Field(max_length=512)]
    commands: Annotated[tuple[CommandReport, ...], Field(max_length=200)]


_FINAL_REPORTS = frozenset({"simulated", "refused", "failed", "rolled_back"})


@dataclass(slots=True)
class _Write:
    """One locked transaction. Events are published after it commits."""

    session: AsyncSession
    head: Head | None = None
    events: list[NormalizedEvent] = field(default_factory=list)


class ResponseEngine:
    def __init__(
        self,
        settings: ResponseSettings,
        infrastructure: Infrastructure,
        database: Database,
        redis: Redis,
        master_key: bytes,
    ) -> None:
        self._settings = settings
        self._infrastructure = infrastructure
        self._database = database
        self._redis = redis
        self._policy = PolicyClient(settings.response_opa_url)
        self._audit = AuditLog(master_key, settings.response_anchor_dir)
        self._signer = ApprovalSigner(
            master_key, timedelta(minutes=settings.response_approval_minutes)
        )
        self._lock = asyncio.Lock()
        # Set before the database changes, so a stop takes effect straight away here.
        self._stopping = False
        self.audit_check = AuditCheck(False, 0, "Not checked yet")

    # Background work

    async def run(self, stop: asyncio.Event) -> None:
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(self._reconcile_loop(stop))
            tasks.create_task(self._suggest_loop(stop))

    async def _reconcile_loop(self, stop: asyncio.Event) -> None:
        next_check = 0.0
        while not stop.is_set():
            try:
                if time.monotonic() >= next_check:
                    await self.check_audit()
                    next_check = time.monotonic() + AUDIT_CHECK_SECONDS
                await self._reconcile()
            except Exception:
                logger.exception("response_reconcile_failed")
            await pause(stop, RECONCILE_SECONDS)

    async def _suggest_loop(self, stop: asyncio.Event) -> None:
        while not stop.is_set():
            try:
                await self._suggest()
            except Exception:
                logger.exception("response_suggestions_failed")
            await pause(stop, SUGGEST_SECONDS)

    # Transactions, audit and status changes

    @asynccontextmanager
    async def _write(self) -> AsyncIterator[_Write]:
        async with self._lock:
            async with self._database.sessions.begin() as session:
                await session.execute(select(func.pg_advisory_xact_lock(WRITE_LOCK)))
                write = _Write(session)
                yield write
            # Keep the last trusted position if the log is not valid. Replacing it
            # could hide that records are missing.
            if write.head is not None and self.audit_check.valid:
                try:
                    await asyncio.to_thread(self._audit.save_anchor, write.head)
                except OSError:
                    # Nothing new is sent until the saved position can be trusted.
                    logger.exception("audit_anchor_failed")
                    self.audit_check = AuditCheck(
                        False, write.head.seq, "The audit position could not be saved"
                    )
        await publish_events(self._redis, write.events)

    async def check_audit(self) -> AuditCheck:
        # Holding the lock stops the log from changing part way through.
        async with self._lock:
            async with self._database.sessions() as session:
                check = await self._audit.verify(session)
            if check.valid and check.records == 0:
                # Save a starting position, so a missing one is always suspicious.
                try:
                    await asyncio.to_thread(self._audit.save_anchor, EMPTY)
                except OSError:
                    check = AuditCheck(False, 0, "The audit position could not be saved")
            self.audit_check = check
        if not check.valid:
            logger.critical("audit_check_failed", extra={"detail": check.detail})
        return check

    async def _record(
        self,
        write: _Write,
        event: str,
        actor: str,
        action_id: UUID | None = None,
        **details: Any,
    ) -> None:
        write.head = await self._audit.append(
            write.session, event, actor, action_id, **details
        )

    async def _set_status(
        self,
        write: _Write,
        record: ResponseActionRecord,
        status: Status,
        actor: str,
        detail: str,
    ) -> None:
        current = Status(record.status)
        if status not in _ALLOWED.get(current, frozenset()):
            raise ResponseError(f"A {current.value} action cannot become {status.value}")
        now = datetime.now(UTC)
        record.status = status.value
        record.detail = detail[:512]
        record.updated_at = now
        if status not in OPEN:
            record.closed_at = now
        await self._record(
            write,
            f"action_{status.value}",
            actor,
            record.id,
            detail=record.detail,
            action_hash=action_hash(record),
        )
        await self._add_event(write, record)

    async def _add_event(self, write: _Write, record: ResponseActionRecord) -> None:
        status = _EVENT_STATUS.get(Status(record.status))
        if status is None:
            return
        approval_id = await write.session.scalar(
            select(ResponseApprovalRecord.id)
            .where(ResponseApprovalRecord.action_id == record.id)
            .limit(1)
        )
        mode = ExecutionMode(record.mode)
        if status is ResponseStatus.SIMULATED:
            mode = ExecutionMode.DRY_RUN  # The device may be in its own dry-run mode.
        now = record.updated_at
        event = Event(
            event_id=uuid5(_NAMESPACE, f"{record.id}:{record.status}"),
            correlation_id=record.incident_id,
            asset_id=record.asset_id,
            source=EventSource.RESPONSE,
            occurred_at=now,
            severity=severity_for(record.risk_score),
            payload=ResponsePayload(
                action_id=record.id,
                action=ResponseAction(record.action),
                target=canonical(record.target),
                reason=record.detail or "No details",
                mode=mode,
                status=status,
                approval_id=approval_id,
            ),
        )
        write.events += await save_events(
            write.session,
            [NormalizedEvent(event=event, event_time=now, received_at=now)],
        )

    # Policy

    def _criticality(self, asset_id: str) -> Any:
        asset = self._infrastructure.asset(asset_id)
        return asset.criticality if asset else None

    async def _decide(
        self,
        session: AsyncSession,
        record: ResponseActionRecord,
        stage: Stage,
        control: ResponseControlRecord,
        valid_approvals: int = 0,
    ) -> Decision:
        active = (
            await session.scalars(
                select(ResponseActionRecord).where(
                    ResponseActionRecord.status.in_([s.value for s in IN_EFFECT]),
                    ResponseActionRecord.mode == ExecutionMode.ENFORCE.value,
                    ResponseActionRecord.id != record.id,
                )
            )
        ).all()
        isolated = {
            item.asset_id
            for item in active
            if item.action == ResponseAction.ISOLATE_HOST.value
        }
        return await self._policy.decide(
            PolicyInput(
                stage=stage,
                mode=ExecutionMode(record.mode),
                emergency_stop=control.emergency_stop or self._stopping,
                audit_valid=self.audit_check.valid,
                asset_authorized=self._settings.is_authorized(record.asset_id),
                criticality=self._criticality(record.asset_id),
                action=ResponseAction(record.action),
                duration_seconds=record.duration_seconds,
                source="operator" if record.source == "operator" else "engine",
                risk_score=record.risk_score,
                valid_approvals=valid_approvals,
                active_on_asset=sum(i.asset_id == record.asset_id for i in active),
                isolated_assets=len(isolated),
            )
        )

    @staticmethod
    async def _control(session: AsyncSession) -> ResponseControlRecord:
        control = await session.get(ResponseControlRecord, 1)
        if control is None:
            # Without this row, the emergency stop state is unknown.
            raise RuntimeError("the response control record is missing")
        return control

    async def _valid_approvals(
        self, session: AsyncSession, record: ResponseActionRecord, epoch: int
    ) -> list[UUID]:
        approvals = await session.scalars(
            select(ResponseApprovalRecord).where(
                ResponseApprovalRecord.action_id == record.id
            )
        )
        return self._signer.valid(record, approvals.all(), epoch, datetime.now(UTC))

    # Operator requests

    async def propose(
        self,
        asset_id: str,
        action: ResponseAction,
        target: Contract,
        duration_seconds: int,
        reason: str,
        actor: str,
    ) -> ResponseActionRecord:
        """Create a proposal. It must still be approved separately."""
        record = self._new_record(
            uuid4(), asset_id, action, target, duration_seconds, "operator", actor
        )
        record.reasons = [reason]
        async with self._write() as write:
            denied = await self._add_proposal(write, record)
        if denied is not None:
            raise DeniedError("; ".join(denied.reasons))
        return record

    def _new_record(
        self,
        record_id: UUID,
        asset_id: str,
        action: ResponseAction,
        target: Contract,
        duration_seconds: int,
        source: Literal["engine", "operator"],
        actor: str,
    ) -> ResponseActionRecord:
        expected = ACTION_TARGETS.get(action)
        if expected is None or not isinstance(target, expected):
            raise ResponseError("The action and target do not match")
        now = datetime.now(UTC)
        return ResponseActionRecord(
            id=record_id,
            asset_id=asset_id,
            action=action.value,
            target=target.model_dump(mode="json"),
            duration_seconds=duration_seconds,
            # Fixed now, so changing the mode later cannot enforce this action.
            mode=self._settings.containment_mode.value,
            status=Status.PROPOSED.value,
            detail="Waiting for approval",
            source=source,
            proposed_by=actor,
            risk_score=0.0,
            selection_score=0.0,
            reasons=[],
            policy={},
            required_approvals=1,
            created_at=now,
            updated_at=now,
        )

    async def _add_proposal(
        self, write: _Write, record: ResponseActionRecord
    ) -> Decision | None:
        """Save the proposal, or return the decision that denied it."""
        similar = await write.session.scalar(
            select(ResponseActionRecord.id)
            .where(
                ResponseActionRecord.asset_id == record.asset_id,
                ResponseActionRecord.action == record.action,
                ResponseActionRecord.target == record.target,
                ResponseActionRecord.status.in_([status.value for status in OPEN]),
            )
            .limit(1)
        )
        if similar is not None:
            raise ResponseError(f"Action {similar} is already open for this target")
        control = await self._control(write.session)
        decision = await self._decide(write.session, record, "propose", control)
        if not decision.allow:
            # Suggestions can be denied often, so only log those from operators.
            if record.source == "operator":
                await self._record(
                    write,
                    "proposal_denied",
                    record.proposed_by,
                    record.id,
                    asset_id=record.asset_id,
                    action=record.action,
                    target=record.target,
                    policy=decision.model_dump(mode="json"),
                )
            return decision
        record.policy = decision.model_dump(mode="json")
        record.required_approvals = decision.required_approvals
        write.session.add(record)
        await write.session.flush()
        await self._record(
            write,
            "action_proposed",
            record.proposed_by,
            record.id,
            asset_id=record.asset_id,
            action=record.action,
            target=record.target,
            duration_seconds=record.duration_seconds,
            mode=record.mode,
            source=record.source,
            reasons=record.reasons,
            policy=record.policy,
            action_hash=action_hash(record),
        )
        await self._add_event(write, record)
        return None

    async def approve(
        self, action_id: UUID, credential_id: UUID, expected_hash: str, reason: str
    ) -> ResponseActionRecord:
        """Approve exactly the action the operator reviewed."""
        async with self._write() as write:
            record = await self._load(write.session, action_id)
            if record.status != Status.PROPOSED.value:
                raise ResponseError("Only a proposed action can be approved")
            if not hmac.compare_digest(action_hash(record), expected_hash):
                raise ResponseError("The hash does not match; review the action again")
            if record.mode != self._settings.containment_mode.value:
                raise ResponseError("The response mode changed; create a new proposal")
            if record.created_at < self._proposal_cutoff():
                raise ResponseError("The proposal has expired")
            existing = await write.session.scalar(
                select(ResponseApprovalRecord.id).where(
                    ResponseApprovalRecord.action_id == record.id,
                    ResponseApprovalRecord.credential_id == credential_id,
                )
            )
            if existing is not None:
                raise ResponseError("You have already approved this action")

            control = await self._control(write.session)
            decision = await self._decide(write.session, record, "approve", control)
            record.policy = decision.model_dump(mode="json")
            if decision.allow:
                approval = self._signer.create(
                    record, credential_id, control.epoch, reason
                )
                write.session.add(approval)
                await write.session.flush()
                await self._record(
                    write,
                    "approval_added",
                    str(credential_id),
                    record.id,
                    approval_id=str(approval.id),
                    action_hash=expected_hash,
                    reason=reason,
                    policy=record.policy,
                )
                record.required_approvals = decision.required_approvals
                valid = await self._valid_approvals(
                    write.session, record, control.epoch
                )
                if len(valid) >= decision.required_approvals:
                    record.approved_at = datetime.now(UTC)
                    await self._set_status(
                        write,
                        record,
                        Status.APPROVED,
                        str(credential_id),
                        "Approved; waiting for the device",
                    )
                else:
                    record.detail = (
                        f"{len(valid)} of {decision.required_approvals} approvals"
                    )
            else:
                await self._record(
                    write,
                    "approval_denied",
                    str(credential_id),
                    record.id,
                    policy=record.policy,
                )
        # Raised after the commit, so the denial stays in the audit log.
        if not decision.allow:
            raise DeniedError("; ".join(decision.reasons))
        return record

    async def reject(
        self, action_id: UUID, actor: str, reason: str
    ) -> ResponseActionRecord:
        async with self._write() as write:
            record = await self._load(write.session, action_id)
            await self._set_status(write, record, Status.REJECTED, actor, reason)
        return record

    async def rollback(
        self, action_id: UUID, actor: str, reason: str
    ) -> ResponseActionRecord:
        """Cancel or undo an action. This is always allowed while it is open."""
        async with self._write() as write:
            record = await self._load(write.session, action_id)
            if not await self._end(write, record, actor, reason):
                raise ResponseError("The action is closed or already being undone")
        return record

    async def _end(
        self, write: _Write, record: ResponseActionRecord, actor: str, reason: str
    ) -> bool:
        match Status(record.status):
            case Status.PROPOSED | Status.APPROVED:
                status = Status.CANCELLED
            case Status.DISPATCHED | Status.ACTIVE:
                # A sent command may have been applied, so ask the device to undo it.
                status = Status.ROLLING_BACK
            case _:
                return False
        await self._set_status(write, record, status, actor, reason)
        return True

    @staticmethod
    async def _load(session: AsyncSession, action_id: UUID) -> ResponseActionRecord:
        record = await session.get(ResponseActionRecord, action_id)
        if record is None:
            raise ResponseError("Action not found")
        return record

    @staticmethod
    async def _open(session: AsyncSession) -> Sequence[ResponseActionRecord]:
        records = await session.scalars(
            select(ResponseActionRecord)
            .where(ResponseActionRecord.status.in_([status.value for status in OPEN]))
            .order_by(ResponseActionRecord.created_at, ResponseActionRecord.id)
        )
        return records.all()

    async def emergency_stop(self, actor: str, reason: str) -> int:
        """Stop all new actions, cancel waiting ones and undo the rest."""
        self._stopping = True
        async with self._write() as write:
            control = await self._control(write.session)
            control.emergency_stop = True
            control.epoch += 1  # Makes every existing approval invalid.
            control.changed_at = datetime.now(UTC)
            control.changed_by = actor
            control.reason = reason
            await self._record(
                write, "emergency_stop", actor, reason=reason, epoch=control.epoch
            )
            changed = 0
            for record in await self._open(write.session):
                changed += await self._end(write, record, actor, "Emergency stop")
        logger.critical("emergency_stop", extra={"actions_changed": changed})
        return changed

    async def clear_stop(self, actor: str, reason: str) -> None:
        """Allow new actions again. Stopped actions and approvals are not restored."""
        async with self._write() as write:
            control = await self._control(write.session)
            if not control.emergency_stop:
                raise ResponseError("The emergency stop is not on")
            control.emergency_stop = False
            control.epoch += 1
            control.changed_at = datetime.now(UTC)
            control.changed_by = actor
            control.reason = reason
            await self._record(
                write,
                "emergency_stop_cleared",
                actor,
                reason=reason,
                epoch=control.epoch,
            )
        self._stopping = False

    # Enforcers

    async def handle_report(self, report: EnforcerReport) -> dict[str, Any]:
        """Process a verified report, then return the device's commands.

        Devices that are no longer authorized still get rollbacks, but no new commands.
        """
        async with self._write() as write:
            await self._save_enforcer(write, report)
            rollback: set[UUID] = set()
            acknowledged: set[UUID] = set()
            for item in report.commands:
                await self._apply_report(
                    write, report.asset_id, item, rollback, acknowledged
                )

            control = await self._control(write.session)
            stopped = control.emergency_stop or self._stopping
            commands: list[dict[str, Any]] = []
            for record in await self._open(write.session):
                if record.asset_id != report.asset_id:
                    continue
                if record.status == Status.ROLLING_BACK.value:
                    rollback.add(record.id)
                elif (
                    not stopped
                    and report.ready
                    and record.status in (Status.APPROVED.value, Status.DISPATCHED.value)
                    and await self._can_send(write, record, control)
                ):
                    commands.append(self._command(record))
        # Signed and sent only after the status and audit records are saved.
        return {
            "nonce": report.nonce,
            "time": time.time(),
            "emergency_stop": stopped,
            "commands": commands,
            "rollback": sorted(str(item) for item in rollback),
            "acknowledged": sorted(str(item) for item in acknowledged),
        }

    @staticmethod
    async def _save_enforcer(write: _Write, report: EnforcerReport) -> None:
        enforcer = await write.session.get(ResponseEnforcerRecord, report.asset_id)
        if enforcer is None:
            enforcer = ResponseEnforcerRecord(asset_id=report.asset_id)
            write.session.add(enforcer)
        enforcer.last_seen = datetime.now(UTC)
        enforcer.mode = report.mode.value
        enforcer.boot_id = report.boot_id
        enforcer.ready = report.ready
        enforcer.detail = report.detail

    async def _apply_report(
        self,
        write: _Write,
        asset_id: str,
        item: CommandReport,
        rollback: set[UUID],
        acknowledged: set[UUID],
    ) -> None:
        record = await write.session.get(ResponseActionRecord, item.id)
        is_final = item.status in _FINAL_REPORTS
        if record is None or record.asset_id != asset_id:
            # For example, the database was restored from an older backup.
            (acknowledged if is_final else rollback).add(item.id)
            return

        actor = f"enforcer:{asset_id}"[:64]
        status = Status(record.status)
        new_status: Status | None = None
        match item.status:
            case "applying":
                pass  # The result will come in a later report.
            case "active":
                if (
                    status is Status.DISPATCHED
                    and record.mode == ExecutionMode.ENFORCE.value
                ):
                    seconds = min(item.expires_in or 0, record.duration_seconds)
                    record.expires_at = datetime.now(UTC) + timedelta(seconds=seconds)
                    new_status = Status.ACTIVE
                elif status is not Status.ACTIVE:
                    # It should not be in effect, so undo it.
                    rollback.add(record.id)
                    if status is Status.DISPATCHED:
                        new_status = Status.ROLLING_BACK
            case "simulated" | "refused" | "failed":
                if status is Status.DISPATCHED:
                    simulated = item.status == "simulated"
                    new_status = Status.SIMULATED if simulated else Status.FAILED
                elif status in (Status.ACTIVE, Status.ROLLING_BACK):
                    new_status = Status.ROLLED_BACK
            case "rolled_back":
                if status in IN_EFFECT:
                    new_status = Status.ROLLED_BACK
            case "rollback_failed":
                rollback.add(record.id)
                detail = f"Rollback failed on the device: {item.detail}"[:512]
                if status in (Status.DISPATCHED, Status.ACTIVE):
                    await self._set_status(
                        write, record, Status.ROLLING_BACK, actor, detail
                    )
                elif record.detail != detail:
                    record.detail = detail
                    await self._record(
                        write, "rollback_failed", actor, record.id, detail=item.detail
                    )
                    logger.critical(
                        "rollback_failed", extra={"action_id": str(record.id)}
                    )
        if new_status is not None:
            await self._set_status(
                write, record, new_status, actor, item.detail or new_status.value
            )
        if is_final and Status(record.status) not in OPEN:
            acknowledged.add(record.id)

    async def _can_send(
        self,
        write: _Write,
        record: ResponseActionRecord,
        control: ResponseControlRecord,
    ) -> bool:
        now = datetime.now(UTC)
        if (
            record.mode != self._settings.containment_mode.value
            or not self._settings.is_authorized(record.asset_id)
            or not self.audit_check.valid
        ):
            return False
        valid = await self._valid_approvals(write.session, record, control.epoch)
        if record.status == Status.DISPATCHED.value:
            # The first reply may have been lost. The device runs each ID only once.
            return (
                bool(valid)
                and record.command_valid_until is not None
                and now < record.command_valid_until
            )

        decision = await self._decide(
            write.session, record, "dispatch", control, len(valid)
        )
        policy = decision.model_dump(mode="json")
        if not decision.allow:
            # Try again until the approval expires, since the problem may be temporary.
            if record.policy != policy:
                record.policy = policy
                record.detail = f"Waiting: {'; '.join(decision.reasons)}"[:512]
                await self._record(
                    write, "dispatch_denied", SYSTEM, record.id, policy=policy
                )
            return False
        record.policy = policy
        record.command_valid_until = now + COMMAND_LIFETIME
        await self._record(
            write,
            "dispatch_allowed",
            SYSTEM,
            record.id,
            policy=policy,
            approvals=[str(item) for item in valid],
        )
        await self._set_status(
            write, record, Status.DISPATCHED, SYSTEM, "Sent to the device"
        )
        return True

    @staticmethod
    def _command(record: ResponseActionRecord) -> dict[str, Any]:
        if record.command_valid_until is None:
            raise RuntimeError("the command has no expiry")
        return {
            "id": str(record.id),
            "action": record.action,
            # Validate it again, in case the stored target was changed.
            "target": _TARGET.validate_python(record.target).model_dump(mode="json"),
            "mode": record.mode,
            "duration_seconds": record.duration_seconds,
            "valid_until": record.command_valid_until.timestamp(),
        }

    # Expiry and cleanup

    def _proposal_cutoff(self) -> datetime:
        return datetime.now(UTC) - timedelta(
            minutes=self._settings.response_proposal_minutes
        )

    async def _reconcile(self) -> None:
        async with self._database.sessions() as session:
            waiting = [record.id for record in await self._open(session)]
        if not waiting:
            return
        async with self._write() as write:
            control = await self._control(write.session)
            for record in await self._open(write.session):
                await self._reconcile_one(write, record, control)

    async def _reconcile_one(
        self,
        write: _Write,
        record: ResponseActionRecord,
        control: ResponseControlRecord,
    ) -> None:
        now = datetime.now(UTC)
        status = Status(record.status)
        if control.emergency_stop or self._stopping:
            await self._end(write, record, SYSTEM, "Emergency stop")
            return
        if not self._settings.is_authorized(record.asset_id):
            await self._end(
                write, record, SYSTEM, "The asset is no longer authorized"
            )
            return
        if record.mode != self._settings.containment_mode.value:
            await self._end(write, record, SYSTEM, "The response mode changed")
            return

        approval_life = timedelta(minutes=self._settings.response_approval_minutes)
        if status is Status.PROPOSED and record.created_at < self._proposal_cutoff():
            await self._set_status(
                write, record, Status.EXPIRED, SYSTEM, "It was not approved in time"
            )
        elif status is Status.APPROVED and (
            record.approved_at is None or record.approved_at < now - approval_life
        ):
            await self._set_status(
                write,
                record,
                Status.EXPIRED,
                SYSTEM,
                "The approval expired before the action could be sent",
            )
        elif status is Status.DISPATCHED and (
            record.command_valid_until is None
            or record.command_valid_until + COMMAND_GRACE < now
        ):
            await self._end(
                write, record, SYSTEM, "No result arrived in time, so it is being undone"
            )
        elif status is Status.ACTIVE and (
            record.expires_at is None or record.expires_at + OVERDUE < now
        ):
            # The device should already have undone this, but has not confirmed it.
            await self._end(
                write,
                record,
                SYSTEM,
                "It expired, but the device has not confirmed that it was undone",
            )

    # Suggestions

    async def _suggest(self) -> None:
        now = datetime.now(UTC)
        since = now - ALERT_WINDOW
        async with self._database.sessions() as session:
            control = await self._control(session)
            if control.emergency_stop or self._stopping or not self.audit_check.valid:
                return
            enforcers = {
                item.asset_id: item.boot_id
                for item in await session.scalars(
                    select(ResponseEnforcerRecord).where(
                        ResponseEnforcerRecord.last_seen >= now - ENFORCER_ONLINE
                    )
                )
                if self._settings.is_authorized(item.asset_id)
            }
            if not enforcers:
                return
            records = await session.scalars(
                select(EventRecord)
                .where(
                    EventRecord.kind == "detection",
                    EventRecord.source == EventSource.DETECTION.value,
                    EventRecord.asset_id.in_(enforcers.keys()),
                    EventRecord.severity.in_(
                        [
                            Severity.MEDIUM.value,
                            Severity.HIGH.value,
                            Severity.CRITICAL.value,
                        ]
                    ),
                    # Old alerts may no longer describe what is happening now.
                    EventRecord.event_time >= since,
                    EventRecord.received_at >= since,
                )
                .order_by(EventRecord.received_at.desc())
                .limit(MAX_ALERTS)
            )
            alerts: list[tuple[NormalizedEvent, DetectionPayload]] = []
            for record in records.all():
                try:
                    alert = from_record(record)
                except ValidationError:
                    continue
                if isinstance(alert.event.payload, DetectionPayload):
                    alerts.append((alert, alert.event.payload))
            evidence = await load_events(
                session,
                {
                    (alert.event.asset_id, event_id)
                    for alert, payload in alerts
                    for event_id in payload.evidence_event_ids
                },
            )
            incidents = await self._incidents(
                session, [alert.event.event_id for alert, _ in alerts]
            )

        for alert, payload in alerts:
            asset_id = alert.event.asset_id
            incident = incidents.get(alert.event.event_id)
            found = [
                evidence[(asset_id, event_id)]
                for event_id in payload.evidence_event_ids
                if (asset_id, event_id) in evidence
            ]
            for candidate in select_responses(
                payload, found, incident, self._criticality(asset_id)
            ):
                boot_id = getattr(candidate.target, "boot_id", None)
                if boot_id is not None and boot_id != enforcers[asset_id]:
                    continue  # The process ended when the device restarted.
                await self._add_suggestion(alert, incident, candidate)

    @staticmethod
    async def _incidents(
        session: AsyncSession, alert_ids: Sequence[UUID]
    ) -> dict[UUID, IncidentFacts]:
        if not alert_ids:
            return {}
        rows = await session.execute(
            select(IncidentAlertRecord.alert_id, IncidentRecord)
            .join(IncidentRecord, IncidentRecord.id == IncidentAlertRecord.incident_id)
            .where(IncidentAlertRecord.alert_id.in_(alert_ids))
        )
        return {
            alert_id: IncidentFacts(
                record.id, record.risk_score, tuple(record.technique_ids)
            )
            for alert_id, record in rows.all()
        }

    async def _add_suggestion(
        self,
        alert: NormalizedEvent,
        incident: IncidentFacts | None,
        candidate: Candidate,
    ) -> None:
        asset_id = alert.event.asset_id
        target = candidate.target.model_dump(mode="json")
        # A fixed ID means the same alert can never suggest the same action twice.
        record_id = uuid5(
            _NAMESPACE,
            f"{alert.event.event_id}:{candidate.action.value}:{canonical(target)}",
        )
        async with self._database.sessions() as session:
            recent = await session.scalar(
                select(ResponseActionRecord.id)
                .where(
                    (ResponseActionRecord.id == record_id)
                    | (
                        (ResponseActionRecord.asset_id == asset_id)
                        & (ResponseActionRecord.action == candidate.action.value)
                        & (ResponseActionRecord.target == target)
                        & (
                            ResponseActionRecord.created_at
                            >= datetime.now(UTC) - REPEAT_WINDOW
                        )
                    )
                )
                .limit(1)
            )
            waiting = await session.scalar(
                select(func.count())
                .select_from(ResponseActionRecord)
                .where(
                    ResponseActionRecord.status == Status.PROPOSED.value,
                    ResponseActionRecord.source == "engine",
                )
            )
        if recent is not None or (waiting or 0) >= MAX_SUGGESTIONS:
            return

        record = self._new_record(
            record_id,
            asset_id,
            candidate.action,
            candidate.target,
            self._settings.response_duration_seconds,
            "engine",
            SYSTEM,
        )
        record.risk_score = candidate.risk
        record.selection_score = candidate.score
        record.reasons = list(candidate.reasons)
        record.alert_id = alert.event.event_id
        record.incident_id = incident.id if incident else None
        try:
            async with self._write() as write:
                denied = await self._add_proposal(write, record)
        except ResponseError:
            return  # An operator opened the same action first.
        if denied is not None:
            logger.info("suggestion_denied", extra={"reasons": list(denied.reasons)})

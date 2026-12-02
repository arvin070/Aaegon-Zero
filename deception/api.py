"""Operator-only API for reviewing and managing decoys."""

from datetime import datetime
from typing import Annotated, Any, Self

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from fastapi.responses import PlainTextResponse
from pydantic import ConfigDict, Field, ValidationError, model_validator
from sqlalchemy import select

from backend.api.body import read_body
from backend.auth import AnalystCredential, ResponderCredential, ViewerCredential
from backend.database import Database
from backend.models import DecoyHistoryRecord, DecoyRecord
from deception.catalog import DecoyKind, FileTemplate, ServiceName
from deception.config import DeceptionSettings
from deception.controller import DeceptionController
from deception.lifecycle import (
    LifecycleError,
    Placement,
    Status,
    approve,
    get_decoy,
    open_decoys,
    propose,
    retire,
    set_status,
)
from shared.events import AssetId, Contract, ExecutionMode

router = APIRouter(prefix="/decoys", tags=["decoys"])

MAX_BODY_BYTES = 16 * 1024


class DecoyRequest(Contract):
    kind: DecoyKind
    template: str
    # If not set, this is the sensor's device. Files on other devices must be placed
    # by hand.
    asset_id: AssetId | None = None
    ttl_hours: int | None = Field(default=None, ge=1, le=720)

    @model_validator(mode="after")
    def check_template(self) -> Self:
        self.parsed_template()  # Raises ValueError if it does not match the kind.
        return self

    def parsed_template(self) -> ServiceName | FileTemplate:
        if self.kind is DecoyKind.SERVICE:
            return ServiceName(self.template)
        return FileTemplate(self.template)


class DecoyView(Contract):
    model_config = ConfigDict(from_attributes=True)

    id: str
    kind: DecoyKind
    template: str
    asset_id: str
    placement: Placement
    status: Status
    status_detail: str
    risk_score: float
    reasons: tuple[str, ...]
    ttl_hours: int
    filename: str | None
    created_at: datetime
    updated_at: datetime
    expires_at: datetime | None
    deployed_at: datetime | None
    closed_at: datetime | None


class HistoryView(Contract):
    model_config = ConfigDict(from_attributes=True)

    time: datetime
    status: Status
    actor: str
    detail: str


class RecommendationView(Contract):
    model_config = ConfigDict(from_attributes=True)

    kind: DecoyKind
    template: str
    asset_id: str
    placement: Placement
    score: float
    reasons: tuple[str, ...]


class DeceptionStatus(Contract):
    mode: ExecutionMode
    sensor_asset_id: str | None
    sensor_online: bool
    # Whether the sensor is using the latest config.
    sensor_in_sync: bool
    running_services: tuple[ServiceName, ...]
    last_reconciled: datetime | None
    # Events not stored because of the rate limit, since the last restart.
    events_dropped: int
    warnings: tuple[str, ...]


def _settings(request: Request) -> DeceptionSettings:
    return request.app.state.settings


def _database(request: Request) -> Database:
    return request.app.state.database


def _controller(request: Request) -> DeceptionController:
    return request.app.state.controller


Settings = Annotated[DeceptionSettings, Depends(_settings)]
Db = Annotated[Database, Depends(_database)]
Controller = Annotated[DeceptionController, Depends(_controller)]


def _conflict(error: LifecycleError) -> HTTPException:
    return HTTPException(409, str(error))


async def _load(session: Any, decoy_id: str) -> DecoyRecord:
    decoy = await get_decoy(session, decoy_id)
    if decoy is None:
        raise HTTPException(404, "Decoy not found")
    return decoy


@router.get("/status")
async def get_status(
    _: ViewerCredential, settings: Settings, controller: Controller, database: Db
) -> DeceptionStatus:
    sensor = controller.sensor
    if sensor is not None and not sensor.is_recent:
        sensor = None  # The controller has stopped refreshing it.
    async with database.sessions() as session:
        statuses = set(
            await session.scalars(
                select(DecoyRecord.status).where(DecoyRecord.closed_at.is_(None))
            )
        )
        failed = await session.scalar(
            select(DecoyRecord.id)
            .where(DecoyRecord.status == Status.FAILED.value)
            .limit(1)
        )

    warnings: list[str] = []
    if settings.deception_asset_id is None:
        warnings.append("AEGIS_DECEPTION_ASSET_ID is not set, so decoys are off.")
    if settings.deception_mode is ExecutionMode.DRY_RUN:
        warnings.append("Dry-run mode is on, so nothing is deployed.")
    elif sensor is None:
        warnings.append("The sensor is offline, so service decoys are not monitored.")
    if Status.REMOVAL_REQUIRED.value in statuses:
        warnings.append("Some file decoys need to be removed by hand.")
    if failed is not None:
        warnings.append("Some decoys failed. Check their details.")
    return DeceptionStatus(
        mode=settings.deception_mode,
        sensor_asset_id=settings.deception_asset_id,
        sensor_online=sensor is not None,
        sensor_in_sync=sensor is not None
        and sensor.config_hash == controller.config_hash,
        running_services=tuple(sorted(sensor.services)) if sensor else (),
        last_reconciled=controller.last_reconciled,
        events_dropped=controller.events_dropped,
        warnings=tuple(warnings),
    )


@router.get("/recommendations")
async def get_recommendations(
    _: ViewerCredential, controller: Controller
) -> list[RecommendationView]:
    """Return risk-based suggestions, highest score first."""
    return [
        RecommendationView.model_validate(item) for item in controller.recommendations
    ]


@router.get("")
async def list_decoys(
    _: ViewerCredential,
    database: Db,
    status: Status | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> list[DecoyView]:
    """Return decoys, newest first."""
    query = select(DecoyRecord).order_by(DecoyRecord.created_at.desc()).limit(limit)
    if status is not None:
        query = query.where(DecoyRecord.status == status.value)
    async with database.sessions() as session:
        records = (await session.scalars(query)).all()
    return [DecoyView.model_validate(record) for record in records]


@router.post("", status_code=201)
async def create_decoy(
    request: Request, credential: AnalystCredential, settings: Settings, database: Db
) -> DecoyView:
    """Propose a decoy. It must still be approved separately."""
    try:
        body = DecoyRequest.model_validate_json(
            await read_body(request, MAX_BODY_BYTES)
        )
    except ValidationError:
        raise HTTPException(422, "Invalid decoy request") from None
    asset_id = body.asset_id or settings.deception_asset_id
    if asset_id is None:
        raise HTTPException(409, "Set AEGIS_DECEPTION_ASSET_ID first")
    try:
        async with database.sessions.begin() as session:
            decoy = await propose(
                session,
                settings,
                body.kind,
                body.parsed_template(),
                asset_id,
                body.ttl_hours or settings.decoy_ttl_hours,
                str(credential.actor_id),
                ["Requested by an operator"],
            )
    except LifecycleError as error:
        raise _conflict(error) from None
    return DecoyView.model_validate(decoy)


@router.post("/retire-all")
async def retire_all(credential: ResponderCredential, database: Db) -> dict[str, int]:
    """Reject every proposal and start removing every decoy."""
    async with database.sessions.begin() as session:
        changed = sum(
            retire(session, decoy, str(credential.actor_id), "An operator retired all decoys")
            for decoy in await open_decoys(session)
        )
    return {"changed": changed}


@router.get("/{decoy_id}")
async def get_one(
    decoy_id: str, _: ViewerCredential, database: Db
) -> DecoyView:
    async with database.sessions() as session:
        decoy = await session.get(DecoyRecord, decoy_id)
    if decoy is None:
        raise HTTPException(404, "Decoy not found")
    return DecoyView.model_validate(decoy)


@router.get("/{decoy_id}/history")
async def get_history(
    decoy_id: str, _: ViewerCredential, database: Db
) -> list[HistoryView]:
    async with database.sessions() as session:
        records = (
            await session.scalars(
                select(DecoyHistoryRecord)
                .where(DecoyHistoryRecord.decoy_id == decoy_id)
                .order_by(DecoyHistoryRecord.time)
            )
        ).all()
    if not records:
        raise HTTPException(404, "Decoy not found")
    return [HistoryView.model_validate(record) for record in records]


@router.get("/{decoy_id}/file", response_class=PlainTextResponse)
async def download_file(
    decoy_id: str, _: ResponderCredential, database: Db
) -> Response:
    """Download an approved file, to place by hand on its authorized device."""
    async with database.sessions() as session:
        decoy = await session.get(DecoyRecord, decoy_id)
    if decoy is None or decoy.content is None or decoy.placement != "manual":
        raise HTTPException(404, "No file needs to be placed by hand")
    if decoy.status not in (Status.AWAITING_PLACEMENT.value, Status.ACTIVE.value):
        raise HTTPException(409, "This file is not approved for placement")
    return PlainTextResponse(
        decoy.content,
        headers={
            # Generated names use only letters, digits, hyphens and one dot.
            "Content-Disposition": f'attachment; filename="{decoy.filename}"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@router.post("/{decoy_id}/approve")
async def approve_decoy(
    decoy_id: str, credential: ResponderCredential, settings: Settings, database: Db
) -> DecoyView:
    """Approve one proposal. In dry-run mode, this deploys nothing."""
    try:
        async with database.sessions.begin() as session:
            decoy = await approve(session, settings, decoy_id, str(credential.actor_id))
    except LifecycleError as error:
        raise _conflict(error) from None
    return DecoyView.model_validate(decoy)


async def _change(
    database: Database, decoy_id: str, status: Status, actor: str, detail: str
) -> DecoyView:
    try:
        async with database.sessions.begin() as session:
            decoy = await _load(session, decoy_id)
            if decoy.placement != "manual" and status in (
                Status.ACTIVE,
                Status.RETIRED,
            ):
                raise LifecycleError("This decoy is managed automatically")
            set_status(session, decoy, status, actor, detail)
    except LifecycleError as error:
        raise _conflict(error) from None
    return DecoyView.model_validate(decoy)


@router.post("/{decoy_id}/reject")
async def reject_decoy(
    decoy_id: str, credential: ResponderCredential, database: Db
) -> DecoyView:
    return await _change(
        database, decoy_id, Status.REJECTED, str(credential.actor_id), "Rejected"
    )


@router.post("/{decoy_id}/confirm-placement")
async def confirm_placement(
    decoy_id: str, credential: ResponderCredential, database: Db
) -> DecoyView:
    """Confirm that you placed the file on its device."""
    return await _change(
        database,
        decoy_id,
        Status.ACTIVE,
        str(credential.actor_id),
        "An operator confirmed that the file was placed",
    )


@router.post("/{decoy_id}/confirm-removal")
async def confirm_removal(
    decoy_id: str, credential: ResponderCredential, database: Db
) -> DecoyView:
    """Confirm that you removed the file from its device, or never placed it."""
    return await _change(
        database,
        decoy_id,
        Status.RETIRED,
        str(credential.actor_id),
        "An operator confirmed that the file is not in place",
    )


@router.post("/{decoy_id}/retire")
async def retire_decoy(
    decoy_id: str, credential: ResponderCredential, database: Db
) -> DecoyView:
    async with database.sessions.begin() as session:
        decoy = await _load(session, decoy_id)
        if not retire(session, decoy, str(credential.actor_id), "Retired by an operator"):
            raise HTTPException(409, "This decoy is closed or already being removed")
    return DecoyView.model_validate(decoy)

import asyncio
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, TypeVar
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response
from pydantic import ConfigDict, Field, ValidationError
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
    DriftReportRecord,
    FeedbackRecord,
    IncidentReportRecord,
    ModelPromotionRecord,
    RecoveryWorkflowRecord,
    TrainingRunRecord,
)
from backend.pipeline.replay import replay_dead_letters
from backend.pipeline.streams import QueueFullError
from learning.feedback import Subject, Verdict, load_verdicts, subject_exists
from learning.promotion import ModelCatalog, ModelView, PromotionError
from learning.recovery import acknowledge
from learning.reports import build_report, find_incident
from learning.service import LearningService, TrainingBusyError
from shared.events import Contract, Severity, ShortText

learning_router = APIRouter(prefix="/learning", tags=["learning"])
recovery_router = APIRouter(prefix="/recovery", tags=["recovery"])
report_router = APIRouter(prefix="/reports", tags=["reports"])

MAX_BODY_BYTES = 16 * 1024
MAX_REPLAY = 500

ContractT = TypeVar("ContractT", bound=Contract)
Limit = Annotated[int, Query(ge=1, le=200)]


class _Record(Contract):
    model_config = ConfigDict(from_attributes=True)


class FeedbackRequest(Contract):
    subject: Subject
    subject_id: UUID
    verdict: Literal["confirmed", "false_positive"]
    note: Annotated[str, Field(max_length=1024)] = ""


class FeedbackView(Contract):
    subject: Subject
    subject_id: UUID
    verdict: Verdict


class DriftView(_Record):
    created_at: datetime
    status: str
    result: dict[str, Any]


class TrainingRunView(_Record):
    id: UUID
    status: str
    requested_by: str
    reason: str
    created_at: datetime
    finished_at: datetime | None
    provenance: dict[str, Any]
    results: list[dict[str, Any]]
    error: str


class ReasonRequest(Contract):
    reason: ShortText


class PromotionRequest(Contract):
    family: Literal["detection", "ai", "prediction"]
    name: Annotated[str, Field(pattern=r"^[a-z_]{1,32}$")]
    version: Annotated[str, Field(pattern=r"^\d{8}T\d{12}Z$")]
    # Copy this from the model you reviewed. If it has changed, promotion fails.
    manifest_hash: Annotated[str, Field(pattern=r"^[0-9a-f]{64}$")]
    reason: ShortText


class PromotionView(_Record):
    id: UUID
    family: str
    name: str
    version: str
    previous_version: str | None
    actor: UUID
    reason: str
    created_at: datetime


class ServiceHealth(Contract):
    checked_at: datetime | None
    services: dict[str, bool]


class WorkflowView(_Record):
    id: UUID
    service: str
    status: str
    problem: str
    steps: list[str]
    history: list[dict[str, Any]]
    detected_at: datetime
    resolved_at: datetime | None


class ReportView(_Record):
    id: UUID
    incident_id: UUID
    title: str
    severity: Severity
    simulated: bool
    created_at: datetime
    created_by: str
    sha256: str


def _database(request: Request) -> Database:
    return request.app.state.database


def _service(request: Request) -> LearningService:
    return request.app.state.learning


def _catalog(request: Request) -> ModelCatalog:
    return request.app.state.catalog


Db = Annotated[Database, Depends(_database)]
Service = Annotated[LearningService, Depends(_service)]
Catalog = Annotated[ModelCatalog, Depends(_catalog)]


async def _parse(request: Request, contract: type[ContractT]) -> ContractT:
    """Read the body only after the caller has been authenticated."""
    try:
        return contract.model_validate_json(await read_body(request, MAX_BODY_BYTES))
    except ValidationError:
        raise HTTPException(422, "Invalid request") from None


# Feedback, drift, training and models


@learning_router.get("/feedback")
async def list_feedback(_: ViewerCredential, database: Db) -> list[FeedbackView]:
    """Return the combined verdict for each reviewed alert and incident."""
    async with database.sessions() as session:
        verdicts = await load_verdicts(session)
    return [
        FeedbackView(subject=subject, subject_id=subject_id, verdict=verdict)
        for (subject, subject_id), verdict in verdicts.items()
    ]


@learning_router.post("/feedback", status_code=201)
async def add_feedback(
    request: Request, credential: AnalystCredential, database: Db
) -> FeedbackView:
    body = await _parse(request, FeedbackRequest)
    async with database.sessions.begin() as session:
        if not await subject_exists(session, body.subject, body.subject_id):
            raise HTTPException(404, "Alert or incident not found")
        session.add(
            FeedbackRecord(
                subject_type=body.subject.value,
                subject_id=body.subject_id,
                verdict=body.verdict,
                note=body.note,
                actor=credential.actor_id,
                created_at=datetime.now(UTC),
            )
        )
        await session.flush()
        verdicts = await load_verdicts(session)
    return FeedbackView(
        subject=body.subject,
        subject_id=body.subject_id,
        verdict=verdicts[(body.subject, body.subject_id)],
    )


@learning_router.get("/drift")
async def list_drift(
    _: ViewerCredential, database: Db, limit: Limit = 24
) -> list[DriftView]:
    """Return drift checks, newest first."""
    async with database.sessions() as session:
        records = await session.scalars(
            select(DriftReportRecord)
            .order_by(DriftReportRecord.created_at.desc())
            .limit(limit)
        )
        return [DriftView.model_validate(record) for record in records]


@learning_router.get("/training")
async def list_training(
    _: ViewerCredential, database: Db, limit: Limit = 20
) -> list[TrainingRunView]:
    """Return training runs and their data sources, newest first."""
    async with database.sessions() as session:
        records = await session.scalars(
            select(TrainingRunRecord)
            .order_by(TrainingRunRecord.created_at.desc())
            .limit(limit)
        )
        return [TrainingRunView.model_validate(record) for record in records]


@learning_router.post("/training", status_code=202)
async def start_training(
    request: Request, credential: AdminCredential, service: Service
) -> TrainingRunView:
    """Retrain the anomaly models. The new versions stay inactive."""
    body = await _parse(request, ReasonRequest)
    try:
        run = await service.start_training(str(credential.actor_id), body.reason)
    except TrainingBusyError:
        raise HTTPException(409, "Training is already running") from None
    return TrainingRunView.model_validate(run)


@learning_router.get("/models")
async def list_models(_: ViewerCredential, catalog: Catalog) -> list[ModelView]:
    return await asyncio.to_thread(catalog.list)


@learning_router.get("/promotions")
async def list_promotions(
    _: ViewerCredential, database: Db, limit: Limit = 50
) -> list[PromotionView]:
    async with database.sessions() as session:
        records = await session.scalars(
            select(ModelPromotionRecord)
            .order_by(ModelPromotionRecord.created_at.desc())
            .limit(limit)
        )
        return [PromotionView.model_validate(record) for record in records]


@learning_router.post("/promotions", status_code=201)
async def promote_model(
    request: Request, credential: AdminCredential, database: Db, catalog: Catalog
) -> PromotionView:
    """Activate one reviewed model. Choose an older version to roll back."""
    body = await _parse(request, PromotionRequest)
    try:
        async with (
            request.app.state.promotion_lock,
            database.sessions.begin() as session,
        ):
            record = await catalog.promote(
                session,
                body.family,
                body.name,
                body.version,
                body.manifest_hash,
                credential.actor_id,
                body.reason,
            )
    except PromotionError as error:
        raise HTTPException(409, str(error)) from None
    return PromotionView.model_validate(record)


# Recovery


@recovery_router.get("/services")
async def service_health(_: ViewerCredential, service: Service) -> ServiceHealth:
    return ServiceHealth(
        checked_at=service.health.checked_at, services=service.health.healthy
    )


@recovery_router.get("/workflows")
async def list_workflows(
    _: ViewerCredential, database: Db, limit: Limit = 50
) -> list[WorkflowView]:
    """Return recovery workflows, with open ones first."""
    async with database.sessions() as session:
        records = await session.scalars(
            select(RecoveryWorkflowRecord)
            .order_by(
                RecoveryWorkflowRecord.resolved_at.is_not(None),
                RecoveryWorkflowRecord.detected_at.desc(),
            )
            .limit(limit)
        )
        return [WorkflowView.model_validate(record) for record in records]


@recovery_router.post("/workflows/{workflow_id}/acknowledge")
async def acknowledge_workflow(
    workflow_id: UUID,
    request: Request,
    credential: ResponderCredential,
    database: Db,
) -> WorkflowView:
    body = await _parse(request, ReasonRequest)
    async with database.sessions.begin() as session:
        record = await acknowledge(
            session, workflow_id, str(credential.actor_id), body.reason
        )
    if record is None:
        raise HTTPException(409, "The workflow was not found or is already closed")
    return WorkflowView.model_validate(record)


@recovery_router.post("/replay-dead-letters")
async def replay(
    request: Request,
    _: AdminCredential,
    database: Db,
    limit: Annotated[int, Query(ge=1, le=MAX_REPLAY)] = 100,
) -> dict[str, int]:
    """Try failed pipeline events again. Fix the cause first."""
    try:
        count = await replay_dead_letters(
            request.app.state.redis,
            database,
            request.app.state.settings.pipeline_max_queue,
            limit,
        )
    except QueueFullError:
        raise HTTPException(503, "The event queue is too full") from None
    return {"requeued": count}


# Reports


@report_router.get("")
async def list_reports(
    _: ViewerCredential,
    database: Db,
    incident_id: UUID | None = None,
    limit: Limit = 50,
) -> list[ReportView]:
    query = (
        select(IncidentReportRecord)
        .order_by(IncidentReportRecord.created_at.desc())
        .limit(limit)
    )
    if incident_id is not None:
        query = query.where(IncidentReportRecord.incident_id == incident_id)
    async with database.sessions() as session:
        records = await session.scalars(query)
        return [ReportView.model_validate(record) for record in records]


@report_router.post("/incidents/{incident_id}", status_code=201)
async def create_report(
    incident_id: UUID, credential: AnalystCredential, database: Db
) -> ReportView:
    async with database.sessions.begin() as session:
        incident = await find_incident(session, incident_id)
        if incident is None:
            raise HTTPException(404, "Incident not found")
        record = await build_report(session, incident, str(credential.actor_id))
    return ReportView.model_validate(record)


@report_router.get("/{report_id}/download")
async def download_report(
    report_id: UUID, _: ViewerCredential, database: Db
) -> Response:
    """Download the report as Markdown."""
    async with database.sessions() as session:
        record = await session.get(IncidentReportRecord, report_id)
    if record is None:
        raise HTTPException(404, "Report not found")
    prefix = "simulated-" if record.simulated else ""
    return Response(
        record.markdown,
        media_type="text/markdown; charset=utf-8",
        headers={
            "Content-Disposition": (
                f'attachment; filename="{prefix}incident-{record.incident_id}.md"'
            ),
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )

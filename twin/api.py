"""Operator-only digital twin API. No request can change a real system."""

import asyncio
import logging
from datetime import UTC, datetime
from typing import Annotated, TypeVar
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import ValidationError

from backend.api.body import read_body
from backend.auth import AnalystCredential, ViewerCredential
from backend.database import Database
from backend.models import TwinSimulationRecord, TwinSnapshotRecord
from shared.events import Contract
from twin import ENGINE_VERSION
from twin.actions import ActionError
from twin.model import TwinModel, content_hash
from twin.schemas import (
    ReplayResult,
    SimulationRequest,
    SimulationResult,
    SimulationSummary,
    SimulationView,
    SnapshotDetail,
    SnapshotRequest,
    SnapshotView,
    Topology,
    TwinState,
)
from twin.store import (
    IntegrityError,
    list_simulations,
    list_snapshots,
    new_simulation,
    new_snapshot,
    read_model,
    read_simulation,
    snapshot_view,
)
from twin.strategies import StrategyPlanner
from twin.sync import TwinSync
from twin.topology import build_topology

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/twin", tags=["twin"])

MAX_BODY_BYTES = 256 * 1024
QUEUE_TIMEOUT_SECONDS = 5

ContractT = TypeVar("ContractT", bound=Contract)
Limit = Annotated[int, Query(ge=1, le=100)]


def _sync(request: Request) -> TwinSync:
    return request.app.state.twin_sync


def _current(request: Request) -> TwinModel:
    model = _sync(request).model
    if model is None:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "The twin has not synced yet",
            headers={"Retry-After": "10"},
        )
    return model


def _fresh(request: Request) -> TwinModel:
    model = _current(request)
    if _sync(request).is_stale(model):
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "The twin's data is out of date",
            headers={"Retry-After": "60"},
        )
    return model


def _database(request: Request) -> Database:
    return request.app.state.database


Current = Annotated[TwinModel, Depends(_current)]
Sync = Annotated[TwinSync, Depends(_sync)]
Db = Annotated[Database, Depends(_database)]


async def _parse(request: Request, contract: type[ContractT]) -> ContractT:
    """Read the body only after the caller has been authenticated."""
    try:
        return contract.model_validate_json(await read_body(request, MAX_BODY_BYTES))
    except ValidationError as error:
        problems = error.errors(
            include_url=False, include_context=False, include_input=False
        )
        raise HTTPException(422, problems[:10]) from None


async def _run(
    request: Request, model: TwinModel, simulation: SimulationRequest
) -> SimulationResult:
    """Run one simulation at a time, in a worker thread."""
    lock: asyncio.Lock = request.app.state.simulation_lock
    try:
        async with asyncio.timeout(QUEUE_TIMEOUT_SECONDS):
            await lock.acquire()
    except TimeoutError:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Another simulation is running",
            headers={"Retry-After": "30"},
        ) from None

    def work() -> SimulationResult:
        return StrategyPlanner(model, simulation).run()

    task = asyncio.create_task(asyncio.to_thread(work))
    # Threads cannot be cancelled, so release the lock only when the work really ends.
    task.add_done_callback(lambda _: lock.release())
    try:
        return await asyncio.shield(task)
    except ActionError as error:
        raise HTTPException(422, str(error)) from None


def _read_model(request: Request, record: TwinSnapshotRecord) -> TwinModel:
    """Load a snapshot only if every asset in it is still authorized."""
    try:
        model = read_model(record)
    except IntegrityError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None
    settings = request.app.state.settings
    if not all(settings.is_authorized(asset_id) for asset_id in model.asset_ids):
        raise HTTPException(
            status.HTTP_403_FORBIDDEN,
            "The snapshot includes an asset that is no longer authorized",
        )
    return model


async def _get_snapshot(database: Database, snapshot_id: UUID) -> TwinSnapshotRecord:
    async with database.sessions() as session:
        record = await session.get(TwinSnapshotRecord, snapshot_id)
    if record is None:
        raise HTTPException(404, "Snapshot not found")
    return record


async def _get_simulation(
    request: Request, database: Database, simulation_id: UUID
) -> tuple[SimulationView, TwinModel]:
    async with database.sessions() as session:
        record = await session.get(TwinSimulationRecord, simulation_id)
    if record is None:
        raise HTTPException(404, "Simulation not found")
    model = _read_model(request, await _get_snapshot(database, record.snapshot_id))
    try:
        return read_simulation(record), model
    except IntegrityError as error:
        raise HTTPException(status.HTTP_409_CONFLICT, str(error)) from None


@router.get("/health")
async def health() -> dict[str, str]:
    return {"status": "ok"}


@router.get("/state")
async def get_state(_: ViewerCredential, model: Current, sync: Sync) -> TwinState:
    return TwinState(
        synced_at=model.synced_at,
        sync_age_seconds=round(model.age_seconds(datetime.now(UTC)), 1),
        stale=sync.is_stale(model),
        metadata_version=model.infrastructure.version,
        telemetry=model.telemetry,
        starts=model.starts,
        undeclared_connections=model.undeclared_connections(),
        warnings=model.warnings,
    )


@router.get("/topology")
async def get_topology(_: ViewerCredential, model: Current) -> Topology:
    return build_topology(model)


@router.post("/snapshots", status_code=status.HTTP_201_CREATED)
async def create_snapshot(
    request: Request, credential: AnalystCredential, database: Db
) -> SnapshotView:
    body = await _parse(request, SnapshotRequest)
    record = new_snapshot(_fresh(request), body.label, credential.actor_id)
    async with database.sessions.begin() as session:
        session.add(record)
    return snapshot_view(record)


@router.get("/snapshots")
async def get_snapshots(
    _: ViewerCredential, database: Db, limit: Limit = 20
) -> list[SnapshotView]:
    """Return snapshots, newest first."""
    async with database.sessions() as session:
        return await list_snapshots(session, limit)


@router.get("/snapshots/{snapshot_id}")
async def get_snapshot(
    snapshot_id: UUID, request: Request, _: ViewerCredential, database: Db
) -> SnapshotDetail:
    record = await _get_snapshot(database, snapshot_id)
    model = _read_model(request, record)
    return SnapshotDetail(**snapshot_view(record).model_dump(), model=model)


@router.post("/simulations", status_code=status.HTTP_201_CREATED)
async def create_simulation(
    request: Request, credential: AnalystCredential, database: Db
) -> SimulationView:
    """Simulate an attack, and compare defences with making no change.

    Results are advice only. Nothing is ever applied to a real system.
    """
    body = await _parse(request, SimulationRequest)
    snapshot: TwinSnapshotRecord | None = None
    if body.snapshot_id is None:
        model = _fresh(request)
    else:
        record = await _get_snapshot(database, body.snapshot_id)
        model = _read_model(request, record)

    result = await _run(request, model, body)
    async with database.sessions.begin() as session:
        snapshot_id = body.snapshot_id
        if snapshot_id is None:
            # Saved with the result, so a failed simulation leaves nothing behind.
            snapshot = new_snapshot(
                model, "Created automatically for a simulation", credential.actor_id
            )
            session.add(snapshot)
            await session.flush()
            snapshot_id = snapshot.id
        simulation = new_simulation(snapshot_id, body, result, credential.actor_id)
        session.add(simulation)
    logger.info(
        "simulation_completed",
        extra={
            "simulation_id": str(simulation.id),
            "strategy_count": len(result.strategies),
        },
    )
    return read_simulation(simulation)


@router.get("/simulations")
async def get_simulations(
    _: ViewerCredential, database: Db, limit: Limit = 20
) -> list[SimulationSummary]:
    """Return simulations, newest first."""
    async with database.sessions() as session:
        return await list_simulations(session, limit)


@router.get("/simulations/{simulation_id}")
async def get_simulation(
    simulation_id: UUID, request: Request, _: ViewerCredential, database: Db
) -> SimulationView:
    simulation, _model = await _get_simulation(request, database, simulation_id)
    return simulation


@router.post("/simulations/{simulation_id}/replay")
async def replay_simulation(
    simulation_id: UUID, request: Request, _: AnalystCredential, database: Db
) -> ReplayResult:
    """Run a saved simulation again and compare the results. Nothing is saved.

    Results can differ if the engine, NumPy or the processor type has changed.
    """
    original, model = await _get_simulation(request, database, simulation_id)
    result = await _run(request, model, original.request)
    replay_hash = content_hash(result)
    return ReplayResult(
        simulation_id=simulation_id,
        matches=replay_hash == original.result_hash,
        original_engine_version=original.result.engine_version,
        current_engine_version=ENGINE_VERSION,
        original_hash=original.result_hash,
        replay_hash=replay_hash,
        result=result,
    )

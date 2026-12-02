"""Saved snapshots and simulations. The twin only writes to these two tables."""

from datetime import UTC, datetime
from uuid import UUID

from pydantic import ValidationError
from sqlalchemy import Delete, delete, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import TwinSimulationRecord, TwinSnapshotRecord
from backend.pipeline.retention import DELETE_BATCH
from twin.model import TwinModel, content_hash
from twin.schemas import (
    SimulationRequest,
    SimulationResult,
    SimulationSummary,
    SimulationView,
    SnapshotView,
)


class IntegrityError(Exception):
    """Saved data is damaged, was changed, or uses an unsupported format."""


def snapshot_view(record: TwinSnapshotRecord) -> SnapshotView:
    return SnapshotView(
        id=record.id,
        created_at=record.created_at,
        label=record.label,
        content_hash=record.content_hash,
    )


def simulation_summary(record: TwinSimulationRecord) -> SimulationSummary:
    return SimulationSummary(
        id=record.id,
        snapshot_id=record.snapshot_id,
        created_at=record.created_at,
        engine_version=record.engine_version,
    )


def read_model(record: TwinSnapshotRecord) -> TwinModel:
    """Load a snapshot and check its hash. This finds changes but does not stop them."""
    try:
        model = TwinModel.model_validate(record.model)
    except ValidationError:
        raise IntegrityError("The snapshot cannot be read") from None
    if content_hash(model) != record.content_hash:
        raise IntegrityError("The snapshot does not match its hash")
    return model


def read_simulation(record: TwinSimulationRecord) -> SimulationView:
    try:
        request = SimulationRequest.model_validate(record.request)
        result = SimulationResult.model_validate(record.result)
    except ValidationError:
        raise IntegrityError("The simulation cannot be read") from None
    if content_hash(result) != record.result_hash:
        raise IntegrityError("The simulation result does not match its hash")
    return SimulationView(
        id=record.id,
        snapshot_id=record.snapshot_id,
        created_at=record.created_at,
        request=request,
        result=result,
        result_hash=record.result_hash,
    )


def new_snapshot(
    model: TwinModel, label: str, credential_id: UUID
) -> TwinSnapshotRecord:
    return TwinSnapshotRecord(
        created_at=datetime.now(UTC),
        created_by=credential_id,
        label=label,
        content_hash=content_hash(model),
        model=model.model_dump(mode="json"),
    )


def new_simulation(
    snapshot_id: UUID,
    request: SimulationRequest,
    result: SimulationResult,
    credential_id: UUID,
) -> TwinSimulationRecord:
    return TwinSimulationRecord(
        snapshot_id=snapshot_id,
        created_at=datetime.now(UTC),
        created_by=credential_id,
        engine_version=result.engine_version,
        request=request.model_dump(mode="json"),
        result=result.model_dump(mode="json"),
        result_hash=content_hash(result),
    )


async def list_snapshots(
    session: AsyncSession, limit: int
) -> list[SnapshotView]:
    records = await session.scalars(
        select(TwinSnapshotRecord)
        .order_by(TwinSnapshotRecord.created_at.desc(), TwinSnapshotRecord.id.desc())
        .limit(limit)
    )
    return [snapshot_view(record) for record in records]


async def list_simulations(
    session: AsyncSession, limit: int
) -> list[SimulationSummary]:
    records = await session.scalars(
        select(TwinSimulationRecord)
        .order_by(
            TwinSimulationRecord.created_at.desc(), TwinSimulationRecord.id.desc()
        )
        .limit(limit)
    )
    return [simulation_summary(record) for record in records]


def expired(cutoff: datetime) -> Delete:
    """Delete old snapshots. This also deletes their simulations."""
    old = (
        select(TwinSnapshotRecord.id)
        .where(TwinSnapshotRecord.created_at < cutoff)
        .limit(DELETE_BATCH)
    )
    return delete(TwinSnapshotRecord).where(TwinSnapshotRecord.id.in_(old))

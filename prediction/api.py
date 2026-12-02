"""Operator-only prediction results. All of these are read-only."""

import asyncio
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status

from backend.auth import ViewerCredential
from prediction.engine import Snapshot
from prediction.schemas import (
    AssetRisk,
    AttackGraphView,
    IncidentPrediction,
    PathList,
    PredictionStatus,
)
from prediction.service import PredictionService
from shared.events import AssetId

router = APIRouter(prefix="/predictions", tags=["predictions"])


def _snapshot(request: Request) -> Snapshot:
    service: PredictionService = request.app.state.prediction_service
    if service.snapshot is None:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Predictions are not ready",
            headers={"Retry-After": "10"},
        )
    return service.snapshot


Current = Annotated[Snapshot, Depends(_snapshot)]


@router.get("/status")
async def get_status(_: ViewerCredential, snapshot: Current) -> PredictionStatus:
    return snapshot.status


@router.get("/incidents")
async def list_incidents(
    _: ViewerCredential, snapshot: Current
) -> list[IncidentPrediction]:
    """Return next-stage predictions for active incidents, highest risk first."""
    return sorted(
        snapshot.incidents.values(), key=lambda item: item.incident_risk, reverse=True
    )


@router.get("/incidents/{incident_id}")
async def get_incident(
    incident_id: UUID, _: ViewerCredential, snapshot: Current
) -> IncidentPrediction:
    prediction = snapshot.incidents.get(incident_id)
    if prediction is None:
        raise HTTPException(404, "No prediction for this incident")
    return prediction


@router.get("/assets")
async def list_assets(
    _: ViewerCredential,
    snapshot: Current,
    min_risk: Annotated[float, Query(ge=0, le=100)] = 0,
) -> list[AssetRisk]:
    """Return assets, highest risk first."""
    return [risk for risk in snapshot.assets if risk.risk_score >= min_risk]


@router.get("/paths")
async def list_paths(
    request: Request,
    _: ViewerCredential,
    snapshot: Current,
    k: Annotated[int, Query(ge=1, le=20)] = 10,
    target: AssetId | None = None,
) -> PathList:
    """Return the top K attack paths by likelihood and impact."""
    if target is not None and snapshot.infrastructure.asset(target) is None:
        raise HTTPException(404, "Asset is not in the infrastructure metadata")
    # One search at a time, so repeated requests cannot use up the worker threads.
    async with request.app.state.path_lock:
        return await asyncio.to_thread(snapshot.paths, k, {target} if target else None)


@router.get("/graph")
async def get_graph(_: ViewerCredential, snapshot: Current) -> AttackGraphView:
    """Return the asset and permission graph used for path predictions."""
    return snapshot.graph_view()

import asyncio
import logging
import time
from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from pydantic import BaseModel, ValidationError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.api.body import read_body
from backend.auth import (
    AgentCredential,
    Permission,
    ViewerCredential,
    authenticate,
    permissions_for,
)
from backend.config import BackendSettings
from backend.database import Database, get_session
from backend.models import EventRecord
from backend.pipeline.live import (
    EventQueue,
    LiveBroadcaster,
    TooManySubscribersError,
)
from backend.pipeline.records import from_record
from backend.pipeline.streams import QueueFullError, enqueue
from shared.events import EventBatch, EventSource, NormalizedEvent

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/events", tags=["events"])

MAX_BODY_BYTES = 1024 * 1024
AUTH_TIMEOUT_SECONDS = 5
CREDENTIAL_CHECK_SECONDS = 60

# Agents may only report what they observe, never detections or response actions.
AGENT_KINDS = frozenset(
    {
        "process",
        "network",
        "file",
        "authentication",
        "resource",
        "system_log",
        "heartbeat",
    }
)


class IngestResult(BaseModel):
    accepted: int


@router.post("", status_code=status.HTTP_202_ACCEPTED)
async def ingest(request: Request, credential: AgentCredential) -> IngestResult:
    """Queue an EventBatch. The body is read only after the agent is authorized."""
    settings: BackendSettings = request.app.state.settings
    asset_id = credential.asset_id
    if asset_id is None or not settings.is_authorized(asset_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Asset not authorized")

    try:
        batch = EventBatch.model_validate_json(await read_body(request, MAX_BODY_BYTES))
    except ValidationError:
        raise HTTPException(422, "Invalid event batch") from None
    if batch.asset_id != asset_id:
        raise HTTPException(
            status.HTTP_403_FORBIDDEN, "Token does not belong to this asset"
        )
    if any(
        event.source is not EventSource.AGENT or event.payload.kind not in AGENT_KINDS
        for event in batch.events
    ):
        raise HTTPException(422, "Event type not allowed for agents")

    try:
        await enqueue(
            request.app.state.redis,
            batch.events,
            datetime.now(UTC),
            settings.pipeline_max_queue,
        )
    except QueueFullError:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Event queue full",
            headers={"Retry-After": "30"},
        ) from None
    return IngestResult(accepted=len(batch.events))


@router.get("/recent")
async def recent_events(
    _: ViewerCredential,
    session: Annotated[AsyncSession, Depends(get_session)],
    limit: Annotated[int, Query(ge=1, le=200)] = 100,
) -> list[NormalizedEvent]:
    """Return the latest events, newest first. Routine resource data is left out."""
    records = await session.scalars(
        select(EventRecord)
        .where(
            EventRecord.received_at >= datetime.now(UTC) - timedelta(hours=24),
            EventRecord.kind.not_in(["resource", "heartbeat"]),
        )
        .order_by(EventRecord.received_at.desc())
        .limit(limit)
    )
    events: list[NormalizedEvent] = []
    for record in records:
        try:
            events.append(from_record(record))
        except ValidationError:
            continue  # One outdated row must not hide the others.
    return events


async def _can_view(database: Database, token: str) -> bool:
    credential = await authenticate(database, token)
    return credential is not None and Permission.VIEW in permissions_for(credential)


async def _receive_token(websocket: WebSocket) -> str:
    try:
        async with asyncio.timeout(AUTH_TIMEOUT_SECONDS):
            message = await websocket.receive_json()
    except (TimeoutError, ValueError, KeyError):
        return ""
    token = message.get("token") if isinstance(message, dict) else None
    return token if isinstance(token, str) else ""


async def _send_events(websocket: WebSocket, queue: EventQueue) -> int:
    await websocket.send_text('{"type":"ready"}')
    while (event := await queue.get()) is not None:
        # event is already serialized NormalizedEvent JSON.
        await websocket.send_text(f'{{"type":"event","data":{event}}}')
    return status.WS_1013_TRY_AGAIN_LATER


async def _watch_client(websocket: WebSocket) -> int:
    """Detect disconnects. Clients must not send anything after the token."""
    await websocket.receive_text()
    return status.WS_1008_POLICY_VIOLATION


async def _watch_credential(database: Database, token: str) -> int:
    """Close the connection soon after its token is revoked."""
    while True:
        await asyncio.sleep(CREDENTIAL_CHECK_SECONDS)
        if not await _can_view(database, token):
            return status.WS_1008_POLICY_VIOLATION


@router.websocket("/ws")
async def stream_events(websocket: WebSocket) -> None:
    """Live events for anyone with permission to view.

    The client sends {"token": "..."} first, which keeps the token out of URLs and
    access logs. The server replies {"type": "ready"}, then sends
    {"type": "event", "data": NormalizedEvent}. Delivery is best effort.
    """
    database: Database = websocket.app.state.database
    live: LiveBroadcaster = websocket.app.state.live
    started = time.monotonic()
    await websocket.accept()
    try:
        token = await _receive_token(websocket)
        if not await _can_view(database, token):
            await websocket.close(status.WS_1008_POLICY_VIOLATION)
            return
        with live.subscribe() as queue:
            code = await _run_until_first(websocket, queue, database, token)
        if code is not None:
            await websocket.close(code)
    except TooManySubscribersError:
        await websocket.close(status.WS_1013_TRY_AGAIN_LATER)
    except WebSocketDisconnect:
        pass
    except Exception:
        # If the credential cannot be checked, close instead of continuing to stream.
        logger.exception("event_stream_failed")
        await websocket.close(status.WS_1011_INTERNAL_ERROR)
    finally:
        logger.info(
            "event_stream_closed",
            extra={"duration_seconds": round(time.monotonic() - started, 1)},
        )


async def _run_until_first(
    websocket: WebSocket, queue: EventQueue, database: Database, token: str
) -> int | None:
    """Return the close code from whichever task ends first; None if disconnected."""
    tasks = [
        asyncio.create_task(_send_events(websocket, queue)),
        asyncio.create_task(_watch_client(websocket)),
        asyncio.create_task(_watch_credential(database, token)),
    ]
    try:
        done, _ = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        # A disconnect can end several tasks at once, and needs no close message.
        if any(isinstance(task.exception(), WebSocketDisconnect) for task in done):
            return None
        return done.pop().result()
    finally:
        for task in tasks:
            task.cancel()
        await asyncio.gather(*tasks, return_exceptions=True)

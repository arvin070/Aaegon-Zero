"""AI detection API. Run with: uvicorn --factory detection.ai.app:create_app

Run only one copy: behaviour and action limits are tracked in memory.
"""

import asyncio
import logging
from collections.abc import AsyncIterator, Callable
from contextlib import asynccontextmanager, suppress

from fastapi import APIRouter, FastAPI, HTTPException, Request, status
from pydantic import ValidationError

from backend.api import health
from backend.api.body import read_body
from backend.auth import ApplicationCredential
from backend.broker import create_redis
from backend.database import Database
from backend.errors import install_error_handlers
from backend.middleware import log_requests
from backend.models import Credential
from backend.pipeline.publish import publish_events, save_events
from detection.ai.analyzer import Analyzer
from detection.ai.config import AISettings
from detection.ai.policy import load_policy
from detection.ai.transformer import TransformerSet
from detection.models.registry import ModelRegistry
from shared.ai import ActionRequest, ContentRequest, Verdict
from shared.events import NormalizedEvent
from shared.logs import configure_logging

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/ai", tags=["ai"])

# Leaves room for JSON escapes around the longest allowed text.
MAX_BODY_BYTES = 512 * 1024
MAX_ANALYSES = 2
QUEUE_TIMEOUT_SECONDS = 5
MODEL_REFRESH_SECONDS = 60


def _authorized_asset(request: Request, credential: Credential) -> str:
    asset_id = credential.asset_id
    if asset_id is None or not request.app.state.settings.is_authorized(asset_id):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Application not authorized")
    return asset_id


async def _analyze(
    request: Request,
    analyze: Callable[[], tuple[Verdict, list[NormalizedEvent]]],
) -> Verdict:
    """Run CPU work in a thread, with limits, then save alerts before replying."""
    slots: asyncio.Semaphore = request.app.state.slots
    try:
        async with asyncio.timeout(QUEUE_TIMEOUT_SECONDS):
            await slots.acquire()
    except TimeoutError:
        raise HTTPException(
            status.HTTP_503_SERVICE_UNAVAILABLE,
            "Analyzer busy",
            headers={"Retry-After": "5"},
        ) from None

    task = asyncio.create_task(asyncio.to_thread(analyze))
    # Threads cannot be cancelled, so free the slot only when the work really ends.
    task.add_done_callback(lambda _: slots.release())
    verdict, alerts = await asyncio.shield(task)
    if alerts:
        async with request.app.state.database.sessions.begin() as session:
            saved = await save_events(session, alerts)
        await publish_events(request.app.state.redis, saved)
    return verdict


@router.post("/content")
async def check_content(
    request: Request, credential: ApplicationCredential
) -> Verdict:
    asset_id = _authorized_asset(request, credential)
    try:
        content = ContentRequest.model_validate_json(
            await read_body(request, MAX_BODY_BYTES)
        )
    except ValidationError:
        # Validation errors could repeat private content.
        raise HTTPException(422, "Invalid content request") from None
    analyzer: Analyzer = request.app.state.analyzer
    return await _analyze(request, lambda: analyzer.analyze_content(asset_id, content))


@router.post("/actions")
async def check_action(request: Request, credential: ApplicationCredential) -> Verdict:
    asset_id = _authorized_asset(request, credential)
    try:
        action = ActionRequest.model_validate_json(
            await read_body(request, MAX_BODY_BYTES)
        )
    except ValidationError:
        raise HTTPException(422, "Invalid action request") from None
    analyzer: Analyzer = request.app.state.analyzer
    return await _analyze(request, lambda: analyzer.analyze_action(asset_id, action))


async def _refresh_models(transformers: TransformerSet) -> None:
    while True:
        await asyncio.sleep(MODEL_REFRESH_SECONDS)
        await asyncio.to_thread(transformers.refresh)


def create_app() -> FastAPI:
    settings = AISettings()
    configure_logging("ai-detection", settings.log_level)
    # An invalid policy stops the service, so it never runs with rules missing.
    policy = load_policy(settings.ai_policy_file)
    transformers = TransformerSet(
        ModelRegistry(settings.ai_model_dir), settings.ai_device
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        await asyncio.to_thread(transformers.refresh)
        app.state.settings = settings
        app.state.database = Database(settings)
        app.state.redis = create_redis(settings)
        app.state.analyzer = Analyzer(policy, transformers)
        app.state.slots = asyncio.Semaphore(MAX_ANALYSES)
        refresh_task = asyncio.create_task(_refresh_models(transformers))
        logger.info(
            "ai_detection_started",
            extra={
                "policy_version": policy.version,
                "application_count": len(policy.applications),
            },
        )
        try:
            yield
        finally:
            refresh_task.cancel()
            with suppress(asyncio.CancelledError):
                await refresh_task
            try:
                await app.state.redis.aclose()
            finally:
                await app.state.database.close()
            logger.info("ai_detection_stopped")

    app = FastAPI(
        title="AegisZero X AI detection",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.middleware("http")(log_requests)
    install_error_handlers(app)
    for module_router in (health.router, router):
        app.include_router(module_router, prefix="/api/v1")
    return app

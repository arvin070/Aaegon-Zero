"""Application factory. Run with: uvicorn --factory backend.main:create_app"""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager, suppress

from fastapi import FastAPI

from backend.api import alerts, assets, auth, events, health, pipeline
from backend.broker import create_redis
from backend.config import BackendSettings
from backend.database import Database
from backend.errors import install_error_handlers
from backend.middleware import log_requests
from backend.pipeline.live import LiveBroadcaster
from shared.logs import configure_logging

logger = logging.getLogger(__name__)


def create_app() -> FastAPI:
    settings = BackendSettings()
    configure_logging("backend", settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.database = Database(settings)
        app.state.redis = create_redis(settings)
        app.state.live = LiveBroadcaster(app.state.redis)
        live_task = asyncio.create_task(app.state.live.run())
        logger.info(
            "backend_started",
            extra={
                "environment": settings.environment,
                "containment_mode": settings.containment_mode.value,
                "authorized_asset_count": len(settings.authorized_assets),
            },
        )
        try:
            yield
        finally:
            live_task.cancel()
            with suppress(asyncio.CancelledError):
                await live_task
            try:
                await app.state.redis.aclose()
            finally:
                await app.state.database.close()
            logger.info("backend_stopped")

    # Interactive API docs are only served in development.
    development = settings.environment == "development"
    app = FastAPI(
        title="AegisZero X",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url="/api/openapi.json" if development else None,
        docs_url="/api/docs" if development else None,
        redoc_url=None,
    )
    app.middleware("http")(log_requests)
    install_error_handlers(app)
    for module in (health, auth, assets, events, alerts, pipeline):
        app.include_router(module.router, prefix="/api/v1")
    return app

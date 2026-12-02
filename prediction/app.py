"""Prediction service. Run with: uvicorn --factory prediction.app:create_app"""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.api import health
from backend.broker import create_redis
from backend.database import Database
from backend.errors import install_error_handlers
from backend.middleware import log_requests
from prediction.api import router
from prediction.config import PredictionSettings
from prediction.infrastructure import load_infrastructure
from prediction.service import PredictionService
from shared.logs import configure_logging

logger = logging.getLogger(__name__)

SHUTDOWN_SECONDS = 10


def create_app() -> FastAPI:
    settings = PredictionSettings()
    configure_logging("prediction", settings.log_level)
    # Invalid or unauthorized metadata stops the service from starting.
    infrastructure = load_infrastructure(
        settings.infrastructure_file, settings.is_authorized
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.database = Database(settings)
        app.state.redis = create_redis(settings)
        app.state.path_lock = asyncio.Lock()
        app.state.prediction_service = PredictionService(
            settings, infrastructure, app.state.database, app.state.redis
        )
        stop = asyncio.Event()
        task = asyncio.create_task(app.state.prediction_service.run(stop))
        logger.info(
            "prediction_started",
            extra={
                "metadata_version": infrastructure.version,
                "asset_count": len(infrastructure.assets),
            },
        )
        try:
            yield
        finally:
            stop.set()
            _, pending = await asyncio.wait({task}, timeout=SHUTDOWN_SECONDS)
            for unfinished in pending:
                unfinished.cancel()
            await asyncio.gather(task, return_exceptions=True)
            try:
                await app.state.redis.aclose()
            finally:
                await app.state.database.close()
            logger.info("prediction_stopped")

    # Interactive API docs are only served in development.
    development = settings.environment == "development"
    app = FastAPI(
        title="AegisZero X prediction",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url="/api/openapi.json" if development else None,
        docs_url="/api/docs" if development else None,
        redoc_url=None,
    )
    app.middleware("http")(log_requests)
    install_error_handlers(app)
    for module_router in (health.router, router):
        app.include_router(module_router, prefix="/api/v1")
    return app

"""Learning and recovery service. Run with: uvicorn --factory learning.app:create_app"""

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
from learning.api import learning_router, recovery_router, report_router
from learning.config import LearningSettings
from learning.promotion import ModelCatalog
from learning.service import LearningService
from shared.logs import configure_logging

logger = logging.getLogger(__name__)

SHUTDOWN_SECONDS = 10


def create_app() -> FastAPI:
    settings = LearningSettings()
    configure_logging("learning", settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.database = Database(settings)
        app.state.redis = create_redis(settings)
        app.state.catalog = ModelCatalog(settings.model_dir)
        app.state.promotion_lock = asyncio.Lock()
        app.state.learning = LearningService(
            settings, app.state.database, app.state.redis
        )
        stop = asyncio.Event()
        task = asyncio.create_task(app.state.learning.run(stop))
        logger.info("learning_started")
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
            logger.info("learning_stopped")

    app = FastAPI(
        title="AegisZero X learning",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.middleware("http")(log_requests)
    install_error_handlers(app)
    for router in (health.router, learning_router, recovery_router, report_router):
        app.include_router(router, prefix="/api/v1")
    return app

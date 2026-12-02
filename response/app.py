"""Response service. Run with: uvicorn --factory response.app:create_app

Run only one copy, because it remembers recent messages to reject repeats.
"""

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
from prediction.infrastructure import load_infrastructure
from response.api import NonceCache, enforcer_router, router
from response.config import ResponseSettings
from response.engine import ResponseEngine
from shared.logs import configure_logging

logger = logging.getLogger(__name__)

SHUTDOWN_SECONDS = 10


def create_app() -> FastAPI:
    settings = ResponseSettings()
    configure_logging("response", settings.log_level)
    # Invalid metadata or a missing key stops the service from starting.
    infrastructure = load_infrastructure(
        settings.infrastructure_file, settings.is_authorized
    )
    master_key = settings.read_master_key()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.master_key = master_key
        app.state.nonces = NonceCache()
        app.state.database = Database(settings)
        app.state.redis = create_redis(settings)
        app.state.engine = ResponseEngine(
            settings, infrastructure, app.state.database, app.state.redis, master_key
        )
        stop = asyncio.Event()
        task = asyncio.create_task(app.state.engine.run(stop))
        logger.info("response_started", extra={"mode": settings.containment_mode.value})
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
            logger.info("response_stopped")

    # Interactive API docs are only served in development.
    development = settings.environment == "development"
    app = FastAPI(
        title="AegisZero X response",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url="/api/openapi.json" if development else None,
        docs_url="/api/docs" if development else None,
        redoc_url=None,
    )
    app.middleware("http")(log_requests)
    install_error_handlers(app)
    for module_router in (health.router, router, enforcer_router):
        app.include_router(module_router, prefix="/api/v1")
    return app

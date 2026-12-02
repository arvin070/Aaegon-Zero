"""Digital twin service. Run with: uvicorn --factory twin.app:create_app"""

import asyncio
import logging
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

from fastapi import FastAPI

from backend.database import Database
from backend.errors import install_error_handlers
from backend.middleware import log_requests
from prediction.infrastructure import load_infrastructure
from shared.logs import configure_logging
from twin.api import router
from twin.config import TwinSettings
from twin.sync import TwinSync

logger = logging.getLogger(__name__)

SHUTDOWN_SECONDS = 10


def create_app() -> FastAPI:
    settings = TwinSettings()
    configure_logging("twin", settings.log_level)
    # Invalid or unauthorized metadata stops the service from starting.
    infrastructure = load_infrastructure(
        settings.infrastructure_file, settings.is_authorized
    )

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        # The twin only connects to PostgreSQL. It does not use Redis or call assets.
        app.state.database = Database(settings)
        app.state.simulation_lock = asyncio.Lock()
        app.state.twin_sync = TwinSync(settings, infrastructure, app.state.database)
        stop = asyncio.Event()
        task = asyncio.create_task(app.state.twin_sync.run(stop))
        logger.info(
            "twin_started",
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
            await app.state.database.close()
            logger.info("twin_stopped")

    app = FastAPI(
        title="AegisZero X digital twin",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url=None,
        docs_url=None,
        redoc_url=None,
    )
    app.middleware("http")(log_requests)
    install_error_handlers(app)
    app.include_router(router, prefix="/api/v1")
    return app

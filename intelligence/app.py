"""Intelligence service. Run with: uvicorn --factory intelligence.app:create_app

Run only one copy: it is the only writer of the graph and incidents.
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
from intelligence.api import graph_router, incident_router
from intelligence.config import IntelligenceSettings
from intelligence.neo4j_mirror import Neo4jMirror
from intelligence.service import GraphService
from shared.logs import configure_logging

logger = logging.getLogger(__name__)

SHUTDOWN_SECONDS = 10


def create_app() -> FastAPI:
    settings = IntelligenceSettings()
    configure_logging("intelligence", settings.log_level)

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        app.state.settings = settings
        app.state.database = Database(settings)
        app.state.redis = create_redis(settings)  # Used by the readiness check.
        app.state.graph_service = GraphService(settings, app.state.database)
        mirror = Neo4jMirror(settings, app.state.database)
        stop = asyncio.Event()
        tasks = [
            asyncio.create_task(app.state.graph_service.run(stop)),
            asyncio.create_task(mirror.run(stop)),
        ]
        logger.info(
            "intelligence_started", extra={"neo4j_enabled": bool(settings.neo4j_uri)}
        )
        try:
            yield
        finally:
            stop.set()
            # Let the current batch finish. An interrupted batch is rolled back.
            _, pending = await asyncio.wait(tasks, timeout=SHUTDOWN_SECONDS)
            for task in pending:
                task.cancel()
            await asyncio.gather(*tasks, return_exceptions=True)
            try:
                await app.state.redis.aclose()
            finally:
                await app.state.database.close()
            logger.info("intelligence_stopped")

    # Interactive API docs are only served in development.
    development = settings.environment == "development"
    app = FastAPI(
        title="AegisZero X intelligence",
        version="0.1.0",
        lifespan=lifespan,
        openapi_url="/api/openapi.json" if development else None,
        docs_url="/api/docs" if development else None,
        redoc_url=None,
    )
    app.middleware("http")(log_requests)
    install_error_handlers(app)
    for router in (health.router, graph_router, incident_router):
        app.include_router(router, prefix="/api/v1")
    return app

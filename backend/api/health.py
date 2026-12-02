import asyncio
import logging
from collections.abc import Awaitable, Callable
from typing import Literal

from fastapi import APIRouter, Request, Response, status
from pydantic import BaseModel

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/health", tags=["health"])

PROBE_TIMEOUT_SECONDS = 2


class Liveness(BaseModel):
    status: Literal["ok"] = "ok"


class Readiness(BaseModel):
    status: Literal["ready", "unavailable"]
    database: bool
    redis: bool


async def _available(name: str, probe: Callable[[], Awaitable[object]]) -> bool:
    try:
        async with asyncio.timeout(PROBE_TIMEOUT_SECONDS):
            await probe()
    except Exception as error:
        logger.warning(
            "dependency_unavailable",
            extra={"dependency": name, "error_type": type(error).__name__},
        )
        return False
    return True


@router.get("/live")
async def live() -> Liveness:
    return Liveness()


@router.get("/ready", responses={503: {"model": Readiness}})
async def ready(request: Request, response: Response) -> Readiness:
    database, redis = await asyncio.gather(
        _available("database", request.app.state.database.ping),
        _available("redis", request.app.state.redis.ping),
    )
    if not (database and redis):
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
    return Readiness(
        status="ready" if database and redis else "unavailable",
        database=database,
        redis=redis,
    )

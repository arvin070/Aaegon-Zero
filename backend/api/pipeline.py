import time
from typing import Literal

from fastapi import APIRouter, Request
from pydantic import BaseModel
from redis.asyncio import Redis
from redis.exceptions import ResponseError

from backend.auth import ViewerCredential
from backend.pipeline.streams import (
    COUNTERS,
    QUEUE,
    QUEUE_GROUP,
    WORKER_HEARTBEAT,
    Counter,
)

router = APIRouter(prefix="/pipeline", tags=["pipeline"])

MAX_HEALTHY_AGE_SECONDS = 60
MAX_HEALTHY_QUEUE_RATIO = 0.8


class PipelineMetrics(BaseModel):
    status: Literal["healthy", "degraded"]
    worker_alive: bool
    queue_depth: int
    queue_limit: int
    # Delivered to a consumer but not finished yet.
    in_progress: int
    oldest_event_age_seconds: float
    # Totals since the Redis data was created. Best effort, for monitoring only.
    counters: dict[Counter, int]


async def _in_progress(redis: Redis) -> int:
    try:
        return (await redis.xpending(QUEUE, QUEUE_GROUP))["pending"]
    except ResponseError as error:
        if "NOGROUP" in str(error):
            return 0  # The worker has not started for the first time yet.
        raise


@router.get("/metrics")
async def metrics(request: Request, _: ViewerCredential) -> PipelineMetrics:
    redis: Redis = request.app.state.redis
    limit: int = request.app.state.settings.pipeline_max_queue

    depth = await redis.xlen(QUEUE)
    worker_alive = bool(await redis.exists(WORKER_HEARTBEAT))
    counters = await redis.hgetall(COUNTERS)
    oldest = await redis.xrange(QUEUE, count=1)
    age = 0.0
    if oldest:
        # Stream IDs start with their creation time in milliseconds.
        created_ms = int(oldest[0][0].split("-")[0])
        age = max(0.0, time.time() - created_ms / 1000)

    healthy = (
        worker_alive
        and age <= MAX_HEALTHY_AGE_SECONDS
        and depth <= limit * MAX_HEALTHY_QUEUE_RATIO
    )
    return PipelineMetrics(
        status="healthy" if healthy else "degraded",
        worker_alive=worker_alive,
        queue_depth=depth,
        queue_limit=limit,
        in_progress=await _in_progress(redis),
        oldest_event_age_seconds=round(age, 3),
        counters={counter: int(counters.get(counter, 0)) for counter in Counter},
    )

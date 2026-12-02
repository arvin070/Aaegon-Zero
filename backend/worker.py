"""Pipeline worker. Run with: python -m backend.worker"""

import asyncio
import logging
import signal
import socket

from redis.asyncio import Redis
from redis.exceptions import RedisError

from backend.broker import create_redis
from backend.config import BackendSettings
from backend.database import Database
from backend.pipeline.consumer import Consumer
from backend.pipeline.retention import run_retention
from backend.pipeline.streams import WORKER_HEARTBEAT, pause
from shared.logs import configure_logging

logger = logging.getLogger(__name__)

HEARTBEAT_INTERVAL_SECONDS = 10
HEARTBEAT_EXPIRY_SECONDS = 30


async def _heartbeat(redis: Redis, stop: asyncio.Event) -> None:
    while not stop.is_set():
        try:
            await redis.set(WORKER_HEARTBEAT, "1", ex=HEARTBEAT_EXPIRY_SECONDS)
        except (RedisError, OSError) as error:
            logger.warning(
                "heartbeat_failed", extra={"error_type": type(error).__name__}
            )
        await pause(stop, HEARTBEAT_INTERVAL_SECONDS)


async def main() -> None:
    settings = BackendSettings()
    configure_logging("worker", settings.log_level)
    stop = asyncio.Event()
    loop = asyncio.get_running_loop()
    for signum in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(signum, stop.set)

    database = Database(settings)
    redis = create_redis(settings)
    # Compose fixes the hostname, so restarts reuse the same consumer names.
    host = socket.gethostname()
    logger.info("worker_started", extra={"consumers": settings.pipeline_consumers})
    try:
        async with asyncio.TaskGroup() as tasks:
            for index in range(settings.pipeline_consumers):
                consumer = Consumer(f"{host}-{index}", settings, database, redis)
                tasks.create_task(consumer.run(stop))
            tasks.create_task(_heartbeat(redis, stop))
            tasks.create_task(run_retention(settings, database, stop))
    finally:
        try:
            await redis.aclose()
        finally:
            await database.close()
        logger.info("worker_stopped")


if __name__ == "__main__":
    asyncio.run(main())

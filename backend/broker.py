from fastapi import Request
from redis.asyncio import Redis

from backend.config import BackendSettings


def create_redis(settings: BackendSettings) -> Redis:
    return Redis(
        host=settings.redis_host,
        port=settings.redis_port,
        password=settings.redis_password.get_secret_value(),
        decode_responses=True,
        socket_connect_timeout=2,
        # Must be longer than the blocking stream reads (streams.BLOCK_MS).
        socket_timeout=15,
        protocol=2,  # Stream replies have a different shape in RESP3.
    )


def get_redis(request: Request) -> Redis:
    return request.app.state.redis

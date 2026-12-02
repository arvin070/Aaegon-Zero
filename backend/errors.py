import logging

from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy.exc import SQLAlchemyError

logger = logging.getLogger(__name__)


async def _dependency_unavailable(_: Request, error: Exception) -> JSONResponse:
    """Return 503 so that clients keep their data and retry."""
    logger.error("dependency_error", extra={"error_type": type(error).__name__})
    return JSONResponse(
        {"detail": "Service temporarily unavailable"},
        status_code=503,
        headers={"Retry-After": "30"},
    )


def install_error_handlers(app: FastAPI) -> None:
    # asyncpg and DNS connection failures can surface as plain OSError.
    for error_type in (SQLAlchemyError, RedisError, OSError):
        app.add_exception_handler(error_type, _dependency_unavailable)

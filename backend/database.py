from collections.abc import AsyncIterator

from fastapi import Request
from sqlalchemy import URL, text
from sqlalchemy.ext.asyncio import (
    AsyncEngine,
    AsyncSession,
    async_sessionmaker,
    create_async_engine,
)
from sqlalchemy.orm import DeclarativeBase

from backend.config import BackendSettings


class Base(DeclarativeBase):
    """Base for all ORM models."""


def create_engine(settings: BackendSettings) -> AsyncEngine:
    return create_async_engine(
        URL.create(
            "postgresql+asyncpg",
            username=settings.db_user,
            password=settings.db_password.get_secret_value(),
            host=settings.db_host,
            port=settings.db_port,
            database=settings.db_name,
        ),
        # About 11 services share PostgreSQL, so keep each pool small.
        pool_size=3,
        max_overflow=5,
        pool_timeout=5,
        pool_pre_ping=True,
        connect_args={"timeout": 5, "command_timeout": 60},
        hide_parameters=True,  # Keep telemetry and token hashes out of error logs.
    )


class Database:
    def __init__(self, settings: BackendSettings) -> None:
        self._engine = create_engine(settings)
        self.sessions = async_sessionmaker(self._engine, expire_on_commit=False)

    async def ping(self) -> None:
        async with self._engine.connect() as connection:
            await connection.execute(text("SELECT 1"))

    async def close(self) -> None:
        await self._engine.dispose()


async def get_session(request: Request) -> AsyncIterator[AsyncSession]:
    """Request-scoped session. Callers commit explicitly."""
    database: Database = request.app.state.database
    async with database.sessions() as session:
        yield session

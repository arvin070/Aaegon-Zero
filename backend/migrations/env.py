import asyncio

from alembic import context
from sqlalchemy import Connection

import backend.models  # noqa: F401  (registers the tables)
from backend.config import BackendSettings
from backend.database import Base, create_engine


def _run(connection: Connection) -> None:
    context.configure(connection=connection, target_metadata=Base.metadata)
    with context.begin_transaction():
        context.run_migrations()


async def _migrate() -> None:
    engine = create_engine(BackendSettings())
    try:
        async with engine.connect() as connection:
            await connection.run_sync(_run)
    finally:
        await engine.dispose()


if context.is_offline_mode():
    raise SystemExit("Offline migrations are not supported.")
asyncio.run(_migrate())

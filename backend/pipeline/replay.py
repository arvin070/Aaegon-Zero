from datetime import UTC, datetime

from redis.asyncio import Redis
from sqlalchemy import select

from backend.database import Database
from backend.models import DeadLetter
from backend.pipeline.streams import QUEUE, QueueFullError, add_to_queue


async def replay_dead_letters(
    redis: Redis, database: Database, max_queue: int, limit: int
) -> int:
    """Requeue dead letters and return how many.

    If interrupted, some may be requeued twice, which is safe.
    """
    async with database.sessions.begin() as session:
        letters = (
            await session.scalars(
                select(DeadLetter)
                .where(DeadLetter.replayed_at.is_(None))
                .order_by(DeadLetter.failed_at)
                .limit(limit)
                .with_for_update(skip_locked=True)
            )
        ).all()
        if await redis.xlen(QUEUE) + len(letters) > max_queue:
            raise QueueFullError
        if letters:
            async with redis.pipeline(transaction=True) as pipe:
                for letter in letters:
                    add_to_queue(pipe, letter.event, letter.received_at)
                    letter.replayed_at = datetime.now(UTC)
                await pipe.execute()
    return len(letters)

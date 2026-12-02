import asyncio
import logging
from collections.abc import Iterator
from contextlib import contextmanager

from redis.asyncio import Redis
from redis.exceptions import RedisError

from backend.pipeline.streams import BLOCK_MS, LIVE

logger = logging.getLogger(__name__)

MAX_SUBSCRIBERS = 20
SUBSCRIBER_QUEUE = 500
RETRY_SECONDS = 2

# None means the subscriber fell too far behind and has been disconnected.
EventQueue = asyncio.Queue[str | None]


class TooManySubscribersError(Exception):
    pass


class LiveBroadcaster:
    """Reads the live stream once and shares it with every subscriber."""

    def __init__(self, redis: Redis) -> None:
        self._redis = redis
        self._subscribers: set[EventQueue] = set()

    @contextmanager
    def subscribe(self) -> Iterator[EventQueue]:
        if len(self._subscribers) >= MAX_SUBSCRIBERS:
            raise TooManySubscribersError
        queue: EventQueue = asyncio.Queue(SUBSCRIBER_QUEUE)
        self._subscribers.add(queue)
        try:
            yield queue
        finally:
            self._subscribers.discard(queue)

    async def run(self) -> None:
        last_id: str | None = None
        while True:
            try:
                if last_id is None:
                    # A fixed starting ID, unlike "$", misses nothing between reads.
                    newest = await self._redis.xrevrange(LIVE, count=1)
                    last_id = newest[0][0] if newest else "0-0"
                response = await self._redis.xread(
                    {LIVE: last_id}, count=100, block=BLOCK_MS
                )
                for _, messages in response or []:
                    for entry_id, fields in messages:
                        last_id = entry_id
                        self._publish(fields["event"])
            except (RedisError, OSError) as error:
                logger.warning(
                    "live_read_failed", extra={"error_type": type(error).__name__}
                )
                await asyncio.sleep(RETRY_SECONDS)
            except Exception:
                logger.exception("live_broadcast_failed")
                await asyncio.sleep(RETRY_SECONDS)

    def _publish(self, event: str) -> None:
        for queue in tuple(self._subscribers):
            try:
                queue.put_nowait(event)
            except asyncio.QueueFull:
                # Disconnect a slow viewer instead of slowing down everyone else.
                self._subscribers.discard(queue)
                queue.get_nowait()
                queue.put_nowait(None)

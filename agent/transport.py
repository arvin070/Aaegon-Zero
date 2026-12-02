"""Batched, at-least-once delivery from the buffer to the backend."""

import json
import logging
import random
import ssl
import threading
from enum import Enum, auto
from http.client import HTTPException
from pathlib import Path
from urllib.error import HTTPError
from urllib.request import (
    HTTPRedirectHandler,
    HTTPSHandler,
    ProxyHandler,
    Request,
    build_opener,
)

from agent import __version__
from agent.buffer import EventBuffer
from shared.events import MAX_BATCH_BYTES

logger = logging.getLogger(__name__)

REQUEST_TIMEOUT_SECONDS = 10
MAX_BACKOFF_SECONDS = 300
# The batch content itself was refused, so resending it unchanged cannot succeed.
_REJECTED = frozenset({413, 422})


class _NoRedirect(HTTPRedirectHandler):
    """Never forward the bearer token or telemetry to a redirect target."""

    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class HttpTransport:
    def __init__(self, backend_url: str, token: str, ca_file: Path | None) -> None:
        self._url = f"{backend_url}/api/v1/events"
        self._token = token
        context = ssl.create_default_context(cafile=ca_file)
        # Ignore proxy variables so telemetry only goes to the configured backend.
        self._opener = build_opener(
            ProxyHandler({}), _NoRedirect(), HTTPSHandler(context=context)
        )

    def send(self, body: bytes) -> int:
        """Return the HTTP status. Connection failures raise OSError or HTTPException."""
        request = Request(
            self._url,
            data=body,
            method="POST",
            headers={
                "Authorization": f"Bearer {self._token}",
                "Content-Type": "application/json",
                "User-Agent": f"aegis-agent/{__version__}",
            },
        )
        try:
            with self._opener.open(request, timeout=REQUEST_TIMEOUT_SECONDS) as response:
                return response.status
        except HTTPError as error:
            with error:
                return error.code


class _Outcome(Enum):
    IDLE = auto()
    PROGRESS = auto()
    RETRY = auto()


class Sender:
    def __init__(
        self,
        buffer: EventBuffer,
        transport: HttpTransport,
        asset_id: str,
        batch_events: int,
        interval: float,
    ) -> None:
        self._buffer = buffer
        self._transport = transport
        self._prefix = f'{{"asset_id":{json.dumps(asset_id)},"events":['
        self._batch_events = batch_events
        self._limit = batch_events
        self._interval = interval

    def run(self, stop: threading.Event) -> None:
        failures = 0
        while not stop.is_set():
            try:
                outcome = self._send_batch()
            except (OSError, HTTPException) as error:
                logger.warning(
                    "transmission_failed", extra={"error_type": type(error).__name__}
                )
                outcome = _Outcome.RETRY
            except Exception:
                logger.exception("sender_failed")
                outcome = _Outcome.RETRY

            if outcome is _Outcome.RETRY:
                failures += 1
                ceiling = min(MAX_BACKOFF_SECONDS, self._interval * 2 ** min(failures, 10))
                # Jitter stops many agents retrying together after an outage.
                stop.wait(random.uniform(ceiling / 2, ceiling))
                continue
            failures = 0
            if outcome is _Outcome.IDLE:
                stop.wait(self._interval)

    def _send_batch(self) -> _Outcome:
        batch = self._buffer.peek(self._limit, MAX_BATCH_BYTES)
        if not batch:
            return _Outcome.IDLE
        body = self._prefix + ",".join(event for _, event in batch) + "]}"
        status = self._transport.send(body.encode())

        if 200 <= status < 300:
            self._buffer.acknowledge([event_id for event_id, _ in batch])
            full = len(batch) == self._limit
            self._limit = min(self._batch_events, self._limit * 2)
            return _Outcome.PROGRESS if full else _Outcome.IDLE

        if status in _REJECTED:
            # Halve the batch until the bad event is alone, then drop only that event.
            if len(batch) > 1:
                self._limit = len(batch) // 2
            else:
                self._buffer.discard(batch[0][0])
                logger.error("event_rejected", extra={"status_code": status})
            return _Outcome.PROGRESS

        # Other statuses, such as 401 or 404, may be fixed on the server: keep the events.
        logger.warning("transmission_refused", extra={"status_code": status})
        return _Outcome.RETRY

import logging
import signal
import threading
import time
from collections.abc import Sequence

from agent import __version__
from agent.buffer import EventBuffer
from agent.collectors.base import Collector
from agent.collectors.files import FileCollector
from agent.collectors.heartbeat import HeartbeatCollector
from agent.collectors.journal import JournalCollector
from agent.collectors.network import NetworkCollector
from agent.collectors.processes import ProcessCollector
from agent.collectors.resources import ResourceCollector
from agent.config import AgentSettings
from agent.transport import REQUEST_TIMEOUT_SECONDS, HttpTransport, Sender
from shared.events import Event, EventSource

logger = logging.getLogger(__name__)

FAILED_COLLECTOR_DELAY_SECONDS = 30


def _collect(collector: Collector, buffer: EventBuffer, asset_id: str) -> bool:
    try:
        collection = collector.collect()
        bodies = [
            Event(
                asset_id=asset_id,
                source=EventSource.AGENT,
                occurred_at=observation.occurred_at,
                severity=observation.severity,
                payload=observation.payload,
            ).model_dump_json()
            for observation in collection.observations
        ]
        buffer.append(bodies, collection.state)
    except Exception:
        # One failing collector must not stop the others.
        logger.exception("collector_failed", extra={"collector": collector.name})
        return False
    return True


def _run_collectors(
    collectors: Sequence[Collector],
    buffer: EventBuffer,
    asset_id: str,
    stop: threading.Event,
) -> None:
    due = [0.0] * len(collectors)
    while not stop.is_set():
        for index, collector in enumerate(collectors):
            if stop.is_set():
                return
            if due[index] > time.monotonic():
                continue
            delay = collector.interval
            if not _collect(collector, buffer, asset_id):
                delay = max(delay, FAILED_COLLECTOR_DELAY_SECONDS)
            due[index] = time.monotonic() + delay
        stop.wait(max(0.0, min(due) - time.monotonic()))


def run(settings: AgentSettings, asset_id: str, token: str) -> None:
    """Collect and send telemetry until SIGTERM or SIGINT.

    The caller must already have confirmed that asset_id is authorized.
    """
    stop = threading.Event()
    for signum in (signal.SIGTERM, signal.SIGINT):
        signal.signal(signum, lambda *_: stop.set())

    transport = HttpTransport(
        settings.agent_backend_url, token, settings.agent_ca_file
    )
    buffer = EventBuffer(
        settings.agent_state_dir / "agent.db",
        settings.agent_buffer_megabytes * 1024 * 1024,
    )
    collectors: list[Collector] = [
        HeartbeatCollector(settings.agent_heartbeat_interval, buffer),
        ProcessCollector(settings.agent_process_interval),
        NetworkCollector(settings.agent_network_interval),
        JournalCollector(settings.agent_journal_interval, buffer),
        ResourceCollector(settings.agent_resource_interval),
        FileCollector(
            settings.agent_file_interval, settings.agent_file_paths, buffer
        ),
    ]
    sender = Sender(
        buffer,
        transport,
        asset_id,
        settings.agent_batch_events,
        settings.agent_send_interval,
    )
    # Sending has its own thread so a slow or offline backend cannot delay collection.
    sender_thread = threading.Thread(
        target=sender.run, args=(stop,), name="sender", daemon=True
    )

    logger.info(
        "agent_started", extra={"asset_id": asset_id, "agent_version": __version__}
    )
    sender_thread.start()
    try:
        _run_collectors(collectors, buffer, asset_id, stop)
    finally:
        stop.set()
        sender_thread.join(timeout=REQUEST_TIMEOUT_SECONDS + 5)
        # Unsent events stay on disk for the next start.
        if not sender_thread.is_alive():
            buffer.close()
        logger.info("agent_stopped")

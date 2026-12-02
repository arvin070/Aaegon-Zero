"""Sends made-up activity through the real pipeline. It runs only in demo mode."""

import asyncio
import logging
import secrets
import time
from datetime import UTC, datetime
from http.client import HTTPException
from pathlib import Path
from typing import Any
from urllib.request import Request, urlopen
from uuid import UUID

from redis.asyncio import Redis
from sqlalchemy import select

from backend.auth import hash_token
from backend.broker import create_redis
from backend.config import BackendSettings
from backend.database import Database
from backend.models import Credential, DecoyRecord, Role
from backend.pipeline.publish import publish_events, save_events
from deception.interactions import Interaction, to_alert, to_event
from demo.scenarios import (
    ASSISTANT,
    DEVICES,
    SCENARIOS,
    AICheck,
    DecoyUse,
    Observed,
    Step,
)
from response.enforcer.protocol import (
    COMMANDS,
    MAX_MESSAGE_BYTES,
    REPORT,
    ProtocolError,
    derive_key,
    enforcer_key,
    parse_key,
    seal,
    unseal,
)
from shared.ai import ActionRequest
from shared.config import is_simulated_asset
from shared.events import (
    Event,
    EventBatch,
    EventSource,
    HeartbeatPayload,
    ProcessUsage,
    ResourcePayload,
)

logger = logging.getLogger(__name__)

BACKEND = "http://backend:8000/api/v1"
AI = "http://ai-detection:8001/api/v1"
RESPONSE = "http://response:8006/api/v1"
KEY_FILE = Path("/run/secrets/response_master_key")

TELEMETRY_SECONDS = 15
ENFORCER_SECONDS = 5
# Steps are sent in order, with time for each one to be processed.
STEP_SECONDS = 5
SCENARIO_SECONDS = 60
CYCLE_SECONDS = 1800
GIB = 1024**3
EXPECTED_ERRORS = (OSError, HTTPException, ProtocolError, ValueError)


def _send(url: str, body: bytes, token: str | None = None) -> bytes:
    headers = {"Content-Type": "application/json"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    request = Request(url, data=body, headers=headers, method="POST")
    with urlopen(request, timeout=20) as response:
        return response.read(MAX_MESSAGE_BYTES + 1)


class Simulator:
    def __init__(self, settings: BackendSettings) -> None:
        assets = (*DEVICES, ASSISTANT)
        if not settings.demo_mode or not all(
            is_simulated_asset(asset) and settings.is_authorized(asset)
            for asset in assets
        ):
            raise SystemExit("This runs only in the demo. Use: ./aegis.sh demo start")
        # The demo has its own key, which cannot control any real device.
        self._key = parse_key(KEY_FILE.read_text(encoding="ascii"))
        self._database = Database(settings)
        self._redis: Redis = create_redis(settings)
        self._started = time.monotonic()
        self._results: dict[str, dict[str, dict[str, Any]]] = {
            asset: {} for asset in DEVICES
        }

    async def close(self) -> None:
        try:
            await self._redis.aclose()
        finally:
            await self._database.close()

    # Derived from the demo key, so a restart or a one-off command uses the same values.

    def _token(self, asset_id: str) -> str:
        return derive_key(self._key, f"demo-token/{asset_id}").hex()

    def _boot_id(self, asset_id: str) -> UUID:
        return UUID(bytes=derive_key(self._key, f"demo-boot/{asset_id}")[:16], version=4)

    async def enroll(self) -> None:
        async with self._database.sessions.begin() as session:
            for asset_id in (*DEVICES, ASSISTANT):
                digest = hash_token(self._token(asset_id))
                known = await session.scalar(
                    select(Credential.id).where(Credential.token_hash == digest)
                )
                if known is None:
                    role = Role.APPLICATION if asset_id == ASSISTANT else Role.AGENT
                    session.add(
                        Credential(
                            role=role.value, asset_id=asset_id, token_hash=digest
                        )
                    )

    async def run(self) -> None:
        await self.enroll()
        async with asyncio.TaskGroup() as tasks:
            tasks.create_task(self._repeat(self._telemetry, TELEMETRY_SECONDS))
            tasks.create_task(self._repeat(self._check_in, ENFORCER_SECONDS))
            tasks.create_task(self._repeat(self._cycle, CYCLE_SECONDS))

    @staticmethod
    async def _repeat(work: Any, seconds: int) -> None:
        while True:
            try:
                await work()
            except EXPECTED_ERRORS as error:
                # For example, a service is still starting.
                logger.warning(
                    "demo_task_failed",
                    extra={"task": work.__name__, "error_type": type(error).__name__},
                )
            await asyncio.sleep(seconds)

    # Scenarios

    async def _cycle(self) -> None:
        # Wait until the devices are online, so containment can be suggested.
        await asyncio.sleep(SCENARIO_SECONDS)
        for name in SCENARIOS:
            await self.run_scenario(name)
            await asyncio.sleep(SCENARIO_SECONDS)

    async def run_scenario(self, name: str) -> bool:
        """Run one scenario. Returns False if any step failed."""
        complete = True
        for step in SCENARIOS[name](self._boot_id):
            try:
                await self._run_step(step)
            except EXPECTED_ERRORS as error:
                # AI detection is not running with --lite.
                complete = False
                logger.warning(
                    "demo_step_failed",
                    extra={"scenario": name, "error_type": type(error).__name__},
                )
            await asyncio.sleep(STEP_SECONDS)
        logger.info("demo_scenario_sent", extra={"scenario": name})
        return complete

    async def _run_step(self, step: Step) -> None:
        match step:
            case Observed():
                await self._observe(step.asset_id, step.payloads)
            case AICheck(request=request):
                path = "actions" if isinstance(request, ActionRequest) else "content"
                await asyncio.to_thread(
                    _send,
                    f"{AI}/ai/{path}",
                    request.model_dump_json().encode(),
                    self._token(ASSISTANT),
                )
            case DecoyUse():
                await self._use_decoy(step)

    async def _observe(self, asset_id: str, payloads: tuple[Any, ...]) -> None:
        batch = EventBatch(
            asset_id=asset_id,
            events=tuple(
                Event(
                    asset_id=asset_id,
                    source=EventSource.AGENT,
                    occurred_at=datetime.now(UTC),
                    payload=payload,
                )
                for payload in payloads
            ),
        )
        await asyncio.to_thread(
            _send,
            f"{BACKEND}/events",
            batch.model_dump_json().encode(),
            self._token(asset_id),
        )

    async def _use_decoy(self, step: DecoyUse) -> None:
        # This record is never saved. It only describes the made-up decoy.
        record = DecoyRecord(
            id=f"demo-decoy-{step.service.value}",
            kind="service",
            template=step.service.value,
            asset_id=step.asset_id,
        )
        event = to_event(
            Interaction(
                decoy=record,
                type=step.interaction,
                time=datetime.now(UTC),
                asset_id=step.asset_id,
                service=step.service,
                source_ip=step.source_ip,
            )
        )
        async with self._database.sessions.begin() as session:
            saved = await save_events(session, [event])
            alerts = await save_events(session, [to_alert(item) for item in saved])
        await publish_events(self._redis, [*saved, *alerts])

    # Made-up devices

    async def _telemetry(self) -> None:
        for asset_id in DEVICES:
            cpu = 8 + secrets.randbelow(250) / 10
            memory = 40 + secrets.randbelow(100) / 10
            await self._observe(
                asset_id,
                (
                    HeartbeatPayload(
                        agent_version="demo",
                        hostname=asset_id,
                        operating_system="Demo Linux (simulated)",
                        kernel="demo",
                        architecture="x86_64",
                        boot_id=self._boot_id(asset_id),
                        uptime_seconds=int(time.monotonic() - self._started),
                        buffered_events=0,
                        dropped_events=0,
                    ),
                    ResourcePayload(
                        cpu_percent=cpu,
                        memory_percent=memory,
                        memory_used_bytes=int(8 * GIB * memory / 100),
                        memory_total_bytes=8 * GIB,
                        load_1m=round(cpu / 25, 2),
                        process_count=120 + secrets.randbelow(20),
                        top_processes=(
                            ProcessUsage(
                                pid=800,
                                name="demo-service",
                                cpu_percent=cpu / 2,
                                memory_bytes=GIB // 2,
                            ),
                        ),
                    ),
                ),
            )

    async def _check_in(self) -> None:
        for asset_id in DEVICES:
            await self._poll(asset_id)

    async def _poll(self, asset_id: str) -> None:
        """Check in like an enforcer, but never do anything with a command."""
        results = self._results[asset_id]
        key = enforcer_key(self._key, asset_id)
        nonce = secrets.token_hex(16)
        report = {
            "nonce": nonce,
            "time": time.time(),
            "boot_id": str(self._boot_id(asset_id)),
            "mode": "dry_run",
            "ready": True,
            "detail": "Simulated device",
            "commands": list(results.values()),
        }
        body = await asyncio.to_thread(
            _send, f"{RESPONSE}/enforcer/poll", seal(key, REPORT, asset_id, report)
        )
        reply = unseal(key, COMMANDS, asset_id, body)
        if reply.get("nonce") != nonce:
            raise ProtocolError("the reply does not match")
        for command_id in reply["acknowledged"]:
            results.pop(command_id, None)
        for command_id in reply["rollback"]:
            results[command_id] = self._result(command_id, "rolled_back")
        if reply["emergency_stop"] is False:
            for command in reply["commands"]:
                results.setdefault(
                    command["id"], self._result(command["id"], "simulated")
                )

    @staticmethod
    def _result(command_id: str, status: str) -> dict[str, Any]:
        return {
            "id": command_id,
            "status": status,
            "detail": "Simulated device: nothing was changed",
            "expires_in": 0.0,
        }

"""Finds services that are not working, and tracks their recovery.

This service has no access to Docker, so it cannot restart anything itself. Docker
restarts crashed containers. For other problems, each workflow gives a command to run.
"""

import asyncio
import logging
from collections import Counter
from dataclasses import dataclass
from datetime import UTC, datetime
from http.client import HTTPException
from typing import Any
from urllib.request import ProxyHandler, build_opener
from uuid import UUID

from redis.asyncio import Redis
from redis.exceptions import RedisError
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.database import Database
from backend.models import RecoveryWorkflowRecord
from backend.pipeline.streams import DETECTION_HEARTBEAT, WORKER_HEARTBEAT

logger = logging.getLogger(__name__)

TIMEOUT_SECONDS = 3
FAILURES_TO_OPEN = 3
MAX_HISTORY = 50


@dataclass(frozen=True, slots=True)
class _Service:
    name: str
    impact: str
    url: str | None = None
    heartbeat: str | None = None
    optional: bool = False


def _http(host: str, port: int) -> str:
    return f"http://{host}:{port}/api/v1/health/live"


SERVICES = (
    _Service("backend", "Events and sign-ins stop.", _http("backend", 8000)),
    _Service("worker", "Events wait in the queue.", heartbeat=WORKER_HEARTBEAT),
    _Service(
        "detection",
        "There are no new alerts, and agent activity is not added to the graph.",
        heartbeat=DETECTION_HEARTBEAT,
    ),
    _Service(
        "intelligence", "Alerts are not grouped.", _http("intelligence", 8002)
    ),
    _Service(
        "prediction", "Predictions become out of date.", _http("prediction", 8003)
    ),
    _Service(
        "response",
        "Devices undo active restrictions when they lose contact.",
        _http("response", 8006),
    ),
    _Service(
        "ai-detection",
        "Applications must treat AI checks as failed.",
        _http("ai-detection", 8001),
        optional=True,
    ),
    _Service(
        "deception",
        "Decoy services shut down within about a minute.",
        _http("deception", 8005),
        optional=True,
    ),
    # The twin is isolated, so it can only be reached through the web gateway.
    _Service(
        "twin",
        "Simulations are unavailable.",
        "http://frontend:8080/api/v1/twin/health",
        optional=True,
    ),
)


def _steps(service: _Service) -> list[str]:
    steps = [
        f"Look for errors: ./aegis.sh logs {service.name}",
        f"Restart the service: ./aegis.sh recover {service.name}",
        "Wait about a minute. The workflow closes itself once the service works.",
        "If it is still not working, check free disk space and memory, then check "
        "PostgreSQL and Redis: ./aegis.sh status",
    ]
    if service.name in ("worker", "detection"):
        steps.append(
            "Once it works, check the pipeline's failed events. After fixing the cause, "
            "an administrator can replay them."
        )
    if service.name == "response":
        steps.insert(
            0,
            "In an emergency, on each device run: "
            "sudo touch /etc/aegiszero/enforcer.stop",
        )
    return steps


class HealthMonitor:
    def __init__(self, database: Database, redis: Redis, optional: bool) -> None:
        self._database = database
        self._redis = redis
        self._services = tuple(s for s in SERVICES if optional or not s.optional)
        self._opener = build_opener(ProxyHandler({}))
        self._failures: Counter[str] = Counter()
        self.checked_at: datetime | None = None
        self.healthy: dict[str, bool] = {}

    async def check(self) -> None:
        results = await asyncio.gather(*(self._probe(s) for s in self._services))
        now = datetime.now(UTC)
        self.healthy = {
            service.name: result
            for service, result in zip(self._services, results, strict=True)
        }
        self.checked_at = now
        for name, healthy in self.healthy.items():
            self._failures[name] = 0 if healthy else self._failures[name] + 1

        async with self._database.sessions.begin() as session:
            records = await session.scalars(
                select(RecoveryWorkflowRecord).where(
                    RecoveryWorkflowRecord.resolved_at.is_(None)
                )
            )
            open_workflows = {record.service: record for record in records}
            for service in self._services:
                workflow = open_workflows.pop(service.name, None)
                if workflow is not None and self.healthy[service.name]:
                    _close(workflow, "The service is working again", now)
                elif (
                    workflow is None
                    and self._failures[service.name] >= FAILURES_TO_OPEN
                ):
                    logger.error("service_unhealthy", extra={"service": service.name})
                    session.add(
                        RecoveryWorkflowRecord(
                            service=service.name,
                            status="open",
                            problem=f"The service is not responding. {service.impact}",
                            steps=_steps(service),
                            history=[_entry("opened", "system", "Found automatically")],
                            detected_at=now,
                        )
                    )
            for workflow in open_workflows.values():
                _close(workflow, "The service is no longer in use", now)

    async def _probe(self, service: _Service) -> bool:
        try:
            if service.heartbeat is not None:
                return bool(await self._redis.exists(service.heartbeat))
            async with asyncio.timeout(TIMEOUT_SECONDS + 1):
                return await asyncio.to_thread(self._get, service.url or "")
        except (OSError, HTTPException, RedisError, ValueError):
            return False

    def _get(self, url: str) -> bool:
        with self._opener.open(url, timeout=TIMEOUT_SECONDS) as response:
            return response.status == 200


def _entry(event: str, actor: str, note: str) -> dict[str, Any]:
    return {
        "time": datetime.now(UTC).isoformat(),
        "event": event,
        "actor": actor,
        "note": note,
    }


def _close(workflow: RecoveryWorkflowRecord, note: str, now: datetime) -> None:
    workflow.status = "resolved"
    workflow.resolved_at = now
    workflow.history = [
        *workflow.history[-(MAX_HISTORY - 1) :],
        _entry("resolved", "system", note),
    ]


async def acknowledge(
    session: AsyncSession, workflow_id: UUID, actor: str, note: str
) -> RecoveryWorkflowRecord | None:
    """Record that someone is working on an open workflow."""
    workflow = await session.get(
        RecoveryWorkflowRecord, workflow_id, with_for_update=True
    )
    if workflow is None or workflow.resolved_at is not None:
        return None
    workflow.status = "acknowledged"
    workflow.history = [
        *workflow.history[-(MAX_HISTORY - 1) :],
        _entry("acknowledged", actor, note),
    ]
    return workflow

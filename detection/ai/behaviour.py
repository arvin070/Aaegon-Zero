"""Automated behaviour tracking.

How automated activity looks is scored separately from harm, because much automation is
legitimate. An alert needs repeated harmful or denied activity too. State is kept in
memory, so run only one copy of the service.
"""

import hashlib
import secrets
import statistics
import threading
import time
from collections import OrderedDict, deque
from dataclasses import dataclass, field
from uuid import UUID

from shared.ai import Finding
from shared.events import ThreatCategory

WINDOW_SECONDS = 600
MAX_REQUESTS = 200
MAX_ACTORS = 10_000
MIN_REQUESTS = 8
AUTOMATION_THRESHOLD = 0.7
MIN_HARMFUL = 3
MIN_DENIED = 5


@dataclass(frozen=True, slots=True)
class _Request:
    id: UUID
    time: float
    digest: bytes
    harmful: bool
    denied: bool


@dataclass(frozen=True, slots=True)
class Behaviour:
    automation_likelihood: float | None
    finding: Finding | None


@dataclass(slots=True)
class _State:
    requests: deque[_Request] = field(
        default_factory=lambda: deque(maxlen=MAX_REQUESTS)
    )
    actions: deque[float] = field(default_factory=deque)


def _clamp(value: float) -> float:
    return min(1.0, max(0.0, value))


def _automation_score(requests: deque[_Request]) -> float | None:
    """Score regular timing, high speed and repeated content.

    Uses server arrival times, which clients cannot fake. The weights are hand-set.
    """
    if len(requests) < MIN_REQUESTS:
        return None
    times = [request.time for request in requests]
    gaps = [later - earlier for earlier, later in zip(times, times[1:], strict=False)]
    mean = statistics.fmean(gaps)
    variation = statistics.pstdev(gaps) / mean if mean > 0 else 0.0
    per_minute = 60 / max(mean, 0.001)

    regularity = _clamp(1 - variation / 0.5)
    speed = _clamp((per_minute - 20) / 40)
    repetition = 1 - len({request.digest for request in requests}) / len(requests)
    return round(
        1 - (1 - 0.6 * regularity) * (1 - 0.6 * speed) * (1 - 0.4 * repetition), 4
    )


class BehaviourTracker:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._states: OrderedDict[tuple[str, str], _State] = OrderedDict()
        # A random key means the in-memory digests cannot be matched to known text.
        self._key = secrets.token_bytes(32)

    def digest(self, content: str) -> bytes:
        data = content.encode("utf-8", "surrogatepass")
        return hashlib.blake2b(data, key=self._key, digest_size=16).digest()

    def within_action_limit(self, asset_id: str, agent_id: str, limit: int) -> bool:
        """Count this action and return whether the agent is within its limit."""
        now = time.monotonic()
        with self._lock:
            actions = self._state(asset_id, f"agent/{agent_id}").actions
            while actions and actions[0] < now - 60:
                actions.popleft()
            if len(actions) >= limit:
                return False
            actions.append(now)
            return True

    def record(
        self,
        asset_id: str,
        actor: str,
        request_id: UUID,
        digest: bytes,
        *,
        harmful: bool,
        denied: bool,
    ) -> Behaviour:
        now = time.monotonic()
        with self._lock:
            requests = self._state(asset_id, actor).requests
            while requests and requests[0].time < now - WINDOW_SECONDS:
                requests.popleft()
            # A retried request is still only one action.
            if all(request.id != request_id for request in requests):
                requests.append(_Request(request_id, now, digest, harmful, denied))
            score = _automation_score(requests)
            harmful_count = sum(request.harmful for request in requests)
            denied_count = sum(request.denied for request in requests)

        repeated = harmful_count >= MIN_HARMFUL or denied_count >= MIN_DENIED
        if score is None or score < AUTOMATION_THRESHOLD or not repeated:
            return Behaviour(score, None)
        return Behaviour(
            score,
            Finding(
                rule_id="AUTO-001",
                category=ThreatCategory.MALICIOUS_AUTOMATION,
                title="Repeated harmful activity that looks automated",
                # Strength depends on the harmful activity, not the automation score.
                strength=min(0.9, 0.5 + 0.05 * (harmful_count + denied_count)),
                detail=(
                    f"In {WINDOW_SECONDS // 60} minutes: {harmful_count} harmful "
                    f"requests and {denied_count} denied actions. The automation "
                    f"score is {score:.2f}."
                ),
            ),
        )

    def _state(self, asset_id: str, actor: str) -> _State:
        key = (asset_id, actor)
        state = self._states.get(key)
        if state is None:
            state = self._states[key] = _State()
            if len(self._states) > MAX_ACTORS:
                self._states.popitem(last=False)  # Drop the least recently used.
        else:
            self._states.move_to_end(key)
        return state

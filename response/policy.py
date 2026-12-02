"""Open Policy Agent client, and fixed limits that no policy can relax."""

import asyncio
import json
import logging
from dataclasses import dataclass
from http.client import HTTPException
from typing import Annotated, Any, Literal
from urllib.request import HTTPRedirectHandler, ProxyHandler, Request, build_opener

from pydantic import Field, ValidationError

from prediction.infrastructure import Criticality
from shared.events import Contract, ExecutionMode, ResponseAction, ShortText
from shared.response import (
    ACTION_TARGETS,
    MAX_DURATION_SECONDS,
    MIN_DURATION_SECONDS,
)

logger = logging.getLogger(__name__)

TIMEOUT_SECONDS = 2
MAX_RESPONSE_BYTES = 64 * 1024

Stage = Literal["propose", "approve", "dispatch"]


@dataclass(frozen=True, slots=True)
class PolicyInput:
    stage: Stage
    mode: ExecutionMode
    emergency_stop: bool
    audit_valid: bool
    asset_authorized: bool
    criticality: Criticality | None  # None if the asset is not in the metadata.
    action: ResponseAction
    duration_seconds: int
    source: Literal["engine", "operator"]
    risk_score: float
    valid_approvals: int
    active_on_asset: int
    isolated_assets: int

    def to_json(self) -> dict[str, Any]:
        return {
            "stage": self.stage,
            "mode": self.mode.value,
            "emergency_stop": self.emergency_stop,
            "audit_valid": self.audit_valid,
            "asset": {
                "authorized": self.asset_authorized,
                "criticality": self.criticality.value if self.criticality else None,
            },
            "action": {
                "type": self.action.value,
                "duration_seconds": self.duration_seconds,
                "source": self.source,
            },
            "risk_score": self.risk_score,
            "valid_approvals": self.valid_approvals,
            "active": {
                "on_asset": self.active_on_asset,
                "isolated_assets": self.isolated_assets,
            },
        }


class Decision(Contract):
    allow: bool
    reasons: Annotated[tuple[ShortText, ...], Field(max_length=20)]
    required_approvals: int = Field(ge=1, le=10)
    version: ShortText


def _deny(*reasons: str) -> Decision:
    return Decision(
        allow=False, reasons=reasons, required_approvals=1, version="fixed-limits"
    )


def check_fixed_limits(request: PolicyInput) -> list[str]:
    """Return every reason the action must be denied, whatever the policy says."""
    reasons: list[str] = []
    if request.emergency_stop:
        reasons.append("The emergency stop is on")
    if not request.audit_valid:
        reasons.append("The audit log could not be verified")
    if not request.asset_authorized:
        reasons.append("The asset is not authorized")
    if request.action not in ACTION_TARGETS:
        reasons.append("This action is not supported")
    if not MIN_DURATION_SECONDS <= request.duration_seconds <= MAX_DURATION_SECONDS:
        reasons.append("The duration is outside the fixed limits")
    if request.action is ResponseAction.ISOLATE_HOST and request.criticality in (
        None,
        Criticality.CRITICAL,
    ):
        reasons.append("Critical or unlisted assets cannot be isolated")
    if request.stage == "dispatch" and request.valid_approvals < 1:
        reasons.append("The action has no valid approval")
    return reasons


class _NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, *args: object, **kwargs: object) -> None:
        return None


class PolicyClient:
    """Denies the action if OPA is unavailable or its answer is missing or invalid."""

    def __init__(self, url: str) -> None:
        self._url = f"{url}/v1/data/aegis/response/decision"
        self._opener = build_opener(ProxyHandler({}), _NoRedirect())

    async def decide(self, request: PolicyInput) -> Decision:
        if reasons := check_fixed_limits(request):
            return _deny(*reasons)
        try:
            async with asyncio.timeout(TIMEOUT_SECONDS + 1):
                decision = await asyncio.to_thread(self._query, request.to_json())
        except (
            OSError,
            HTTPException,
            ValidationError,
            ValueError,
            KeyError,
            TypeError,
        ) as error:
            logger.error(
                "policy_unavailable", extra={"error_type": type(error).__name__}
            )
            return _deny("The policy service is unavailable or gave an invalid answer")
        if (
            request.stage == "dispatch"
            and request.valid_approvals < decision.required_approvals
        ):
            return _deny("The action does not have enough valid approvals")
        if not decision.allow and not decision.reasons:
            return decision.model_copy(
                update={"reasons": ("The policy does not allow this action",)}
            )
        return decision

    def _query(self, data: dict[str, Any]) -> Decision:
        request = Request(
            self._url,
            data=json.dumps({"input": data}).encode(),
            method="POST",
            headers={"Content-Type": "application/json"},
        )
        with self._opener.open(request, timeout=TIMEOUT_SECONDS) as response:
            body = response.read(MAX_RESPONSE_BYTES + 1)
        if len(body) > MAX_RESPONSE_BYTES:
            raise ValueError("response too large")
        # "result" is missing if the policy is not loaded or the decision is undefined.
        return Decision.model_validate(json.loads(body)["result"], strict=False)

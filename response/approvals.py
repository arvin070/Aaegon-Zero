"""Signed approvals. Each one covers an exact action and can be used for a short time."""

import hashlib
import json
from collections.abc import Iterable
from datetime import UTC, datetime, timedelta
from uuid import UUID, uuid4

from backend.models import ResponseActionRecord, ResponseApprovalRecord
from response.enforcer.protocol import canonical, derive_key, sign, verify

_PURPOSE = "approval"


def action_hash(record: ResponseActionRecord) -> str:
    """Hash everything that affects what the device would do.

    This includes the mode, so a dry-run approval can never be used for enforcement.
    """
    text = canonical(
        {
            "id": str(record.id),
            "asset_id": record.asset_id,
            "action": record.action,
            "target": record.target,
            "duration_seconds": record.duration_seconds,
            "mode": record.mode,
        }
    )
    return hashlib.sha256(text.encode()).hexdigest()


class ApprovalSigner:
    def __init__(self, master_key: bytes, lifetime: timedelta) -> None:
        self._key = derive_key(master_key, "approvals")
        self._lifetime = lifetime

    def create(
        self,
        action: ResponseActionRecord,
        credential_id: UUID,
        epoch: int,
        reason: str,
    ) -> ResponseApprovalRecord:
        approval_id = uuid4()
        record = canonical(
            {
                "id": str(approval_id),
                "action_id": str(action.id),
                "action_hash": action_hash(action),
                "credential_id": str(credential_id),
                "epoch": epoch,
                "time": datetime.now(UTC).isoformat(),
                "reason": reason,
            }
        )
        return ResponseApprovalRecord(
            id=approval_id,
            action_id=action.id,
            credential_id=credential_id,
            record=record,
            signature=sign(self._key, _PURPOSE, record),
        )

    def valid(
        self,
        action: ResponseActionRecord,
        approvals: Iterable[ResponseApprovalRecord],
        epoch: int,
        now: datetime,
    ) -> list[UUID]:
        """Return the IDs of valid approvals, counting each operator token only once."""
        expected_hash = action_hash(action)
        found: dict[str, UUID] = {}
        for approval in approvals:
            if not verify(self._key, _PURPOSE, approval.record, approval.signature):
                continue
            # Use only the signed text, because the other columns could be changed.
            data = json.loads(approval.record)
            age = now - datetime.fromisoformat(data["time"])
            if (
                data["action_id"] == str(action.id)
                and data["action_hash"] == expected_hash
                and data["epoch"] == epoch
                and timedelta(seconds=-5) <= age <= self._lifetime
            ):
                found[data["credential_id"]] = UUID(data["id"])
        return list(found.values())

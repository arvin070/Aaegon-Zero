"""Tamper-evident audit log.

Each record is signed together with the previous record's hash, so changing, removing
or reordering any record breaks the chain. The signed position of the latest record is
also saved outside the database, which reveals if the newest records are removed.

This detects tampering but cannot prevent it. Someone with the master key could rewrite
the log, and someone who can restore both the database and the saved position to the
same earlier copy could hide newer records. Keep backups somewhere separate.
"""

import json
import logging
import os
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID

from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from backend.models import ResponseAuditRecord
from response.enforcer.protocol import canonical, derive_key, sign, verify

logger = logging.getLogger(__name__)

FIRST_HASH = "0" * 64
BATCH_SIZE = 1000
ANCHOR_FILE = "latest.json"
_RECORD = "audit-record"
_ANCHOR = "audit-anchor"


@dataclass(frozen=True, slots=True)
class Head:
    seq: int
    hash: str


EMPTY = Head(0, FIRST_HASH)


@dataclass(frozen=True, slots=True)
class AuditCheck:
    valid: bool
    records: int
    detail: str


class AuditLog:
    def __init__(self, master_key: bytes, anchor_dir: Path) -> None:
        self._key = derive_key(master_key, "audit")
        self._anchor = anchor_dir / ANCHOR_FILE

    async def append(
        self,
        session: AsyncSession,
        event: str,
        actor: str,
        action_id: UUID | None = None,
        **details: Any,
    ) -> Head:
        """Add a record. The caller must hold the engine's write lock."""
        previous = await self._head(session)
        seq = previous.seq + 1
        record = canonical(
            {
                "seq": seq,
                "time": datetime.now(UTC).isoformat(),
                "event": event,
                "actor": actor,
                "action_id": str(action_id) if action_id else None,
                "details": details,
            }
        )
        head = Head(seq, self._hash(previous.hash, record))
        session.add(ResponseAuditRecord(seq=seq, record=record, hash=head.hash))
        await session.flush()
        return head

    def save_anchor(self, head: Head) -> None:
        """Save the latest position outside the database, after the commit."""
        text = canonical({"seq": head.seq, "hash": head.hash})
        document = canonical({"text": text, "signature": sign(self._key, _ANCHOR, text)})
        draft = self._anchor.with_name(f".{ANCHOR_FILE}.tmp")
        with draft.open("w", encoding="ascii") as file:
            file.write(document)
            file.flush()
            os.fsync(file.fileno())
        os.replace(draft, self._anchor)

    async def verify(self, session: AsyncSession) -> AuditCheck:
        """Check every record in order, then the saved position."""
        try:
            anchor = self._read_anchor()
        except (OSError, ValueError, KeyError, TypeError):
            return AuditCheck(False, 0, "The saved audit position cannot be verified")

        current = EMPTY
        anchor_found = anchor is None or anchor == EMPTY
        while True:
            records = (
                await session.scalars(
                    select(ResponseAuditRecord)
                    .where(ResponseAuditRecord.seq > current.seq)
                    .order_by(ResponseAuditRecord.seq)
                    .limit(BATCH_SIZE)
                )
            ).all()
            for record in records:
                expected = current.seq + 1
                if not self._is_valid(record, expected, current.hash):
                    return AuditCheck(
                        False,
                        current.seq,
                        f"Record {expected} is missing or has been changed",
                    )
                current = Head(record.seq, record.hash)
                anchor_found = anchor_found or current == anchor
            session.expunge_all()
            if len(records) < BATCH_SIZE:
                break

        if anchor is None and current != EMPTY:
            return AuditCheck(False, current.seq, "The saved audit position is missing")
        if not anchor_found:
            return AuditCheck(
                False, current.seq, "The newest records are missing or were changed"
            )
        return AuditCheck(True, current.seq, "All records are valid")

    def _hash(self, previous_hash: str, record: str) -> str:
        return sign(self._key, _RECORD, f"{previous_hash}\n{record}")

    def _is_valid(
        self, record: ResponseAuditRecord, seq: int, previous_hash: str
    ) -> bool:
        if record.seq != seq or not verify(
            self._key, _RECORD, f"{previous_hash}\n{record.record}", record.hash
        ):
            return False
        return json.loads(record.record)["seq"] == seq

    @staticmethod
    async def _head(session: AsyncSession) -> Head:
        latest = await session.scalar(select(func.max(ResponseAuditRecord.seq)))
        if latest is None:
            return EMPTY
        value = await session.scalar(
            select(ResponseAuditRecord.hash).where(ResponseAuditRecord.seq == latest)
        )
        return Head(latest, value or "")

    def _read_anchor(self) -> Head | None:
        try:
            document = json.loads(self._anchor.read_text(encoding="ascii"))
        except FileNotFoundError:
            return None
        text = document["text"]
        if not verify(self._key, _ANCHOR, text, document["signature"]):
            raise ValueError("invalid anchor signature")
        data = json.loads(text)
        return Head(int(data["seq"]), str(data["hash"]))

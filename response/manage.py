"""Backup recovery and audit reset. Use ./aegis.sh, which stops the response service.

Nothing here can approve or apply an action. Both commands leave the emergency stop on,
so an administrator must review the system before containment can be used again.
"""

import argparse
import asyncio
import hashlib
import sys
from collections.abc import AsyncIterator
from datetime import UTC, datetime

from sqlalchemy import delete, func, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from backend.broker import create_redis
from backend.database import Database
from backend.models import Credential, ResponseAuditRecord, ResponseControlRecord
from prediction.infrastructure import Infrastructure
from response.audit import BATCH_SIZE, AuditLog
from response.config import ResponseSettings
from response.enforcer.protocol import canonical
from response.engine import WRITE_LOCK, ResponseEngine
from shared.logs import configure_logging

ACTOR = "administrator"


async def _export_lines(session: AsyncSession) -> AsyncIterator[bytes]:
    """Return every record with its signature. The text is exactly what was signed."""
    last: int | None = None
    while True:
        query = select(ResponseAuditRecord).order_by(ResponseAuditRecord.seq)
        if last is not None:
            query = query.where(ResponseAuditRecord.seq > last)
        records = (await session.scalars(query.limit(BATCH_SIZE))).all()
        for record in records:
            last = record.seq
            line = canonical(
                {"seq": record.seq, "record": record.record, "hash": record.hash}
            )
            yield f"{line}\n".encode()
        session.expunge_all()
        if len(records) < BATCH_SIZE:
            return


async def _stop(settings: ResponseSettings, database: Database, reason: str) -> bool:
    """Turn on the emergency stop. Returns whether the audit log was valid before."""
    redis = create_redis(settings)
    try:
        # Stopping needs no infrastructure details.
        engine = ResponseEngine(
            settings,
            Infrastructure(version="none", reviewed_on=datetime.now(UTC).date()),
            database,
            redis,
            settings.read_master_key(),
        )
        check = await engine.check_audit()
        await engine.emergency_stop(ACTOR, reason)
    finally:
        await redis.aclose()
    print(f"Emergency stop is on. Audit log: {check.detail}.", file=sys.stderr)
    return check.valid


async def _after_restore(settings: ResponseSettings, database: Database) -> None:
    # Sessions that had ended since the backup must not work again.
    async with database.sessions.begin() as session:
        await session.execute(
            update(Credential)
            .where(Credential.user_id.is_not(None), Credential.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
    if not await _stop(settings, database, "Restored from a backup"):
        raise SystemExit("The restored audit log is NOT valid. Containment is blocked.")


async def _export(database: Database) -> None:
    async with database.sessions() as session:
        async for line in _export_lines(session):
            sys.stdout.buffer.write(line)
    sys.stdout.buffer.flush()


async def _reset(
    settings: ResponseSettings, database: Database, archive: str, reason: str
) -> None:
    """Start a new log, but only if the archive matches the current one exactly."""
    audit = AuditLog(settings.read_master_key(), settings.response_anchor_dir)
    async with database.sessions.begin() as session:
        await session.execute(select(func.pg_advisory_xact_lock(WRITE_LOCK)))
        check = await audit.verify(session)
        digest = hashlib.sha256()
        count = 0
        async for line in _export_lines(session):
            digest.update(line)
            count += 1
        if digest.hexdigest() != archive:
            raise SystemExit("No change: the archive does not match the audit log.")

        control = await session.get(ResponseControlRecord, 1)
        if control is None or not control.emergency_stop:
            raise SystemExit("No change: the emergency stop must be on first.")
        # If anything below fails, the records and triggers are all put back.
        for action in ("DISABLE", "ENABLE"):
            await session.execute(
                text(
                    f"ALTER TABLE response_audit {action} "
                    "TRIGGER response_audit_no_change"
                )
            )
            if action == "DISABLE":
                await session.execute(delete(ResponseAuditRecord))
        head = await audit.append(
            session,
            "audit_reset",
            ACTOR,
            reason=reason,
            archive_sha256=archive,
            archived_records=count,
            previous_valid=check.valid,
            previous_detail=check.detail,
        )
    # If this fails, the log stays invalid, so nothing can be applied.
    audit.save_anchor(head)
    print(f"Archived {count} records and started a new audit log.")


async def _run(arguments: argparse.Namespace) -> None:
    settings = ResponseSettings()
    configure_logging("response-manage", "CRITICAL")
    database = Database(settings)
    try:
        match arguments.command:
            case "after-restore":
                await _after_restore(settings, database)
            case "stop":
                await _stop(settings, database, arguments.reason)
            case "export-audit":
                await _export(database)
            case "reset-audit":
                await _reset(
                    settings, database, arguments.archive_sha256, arguments.reason
                )
    finally:
        await database.close()


def _reason(value: str) -> str:
    if not 1 <= len(value) <= 256:
        raise argparse.ArgumentTypeError("must be 1 to 256 characters")
    return value


def main() -> None:
    parser = argparse.ArgumentParser(prog="response.manage")
    commands = parser.add_subparsers(dest="command", required=True)
    commands.add_parser("after-restore")
    commands.add_parser("stop").add_argument("reason", type=_reason)
    commands.add_parser("export-audit")
    reset = commands.add_parser("reset-audit")
    reset.add_argument("archive_sha256")
    reset.add_argument("reason", type=_reason)
    asyncio.run(_run(parser.parse_args()))


if __name__ == "__main__":
    main()

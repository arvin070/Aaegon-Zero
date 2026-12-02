"""Credential and dead-letter administration. Run with: python -m backend.admin"""

import argparse
import asyncio
import getpass
import re
import secrets
import sys
from datetime import UTC, datetime
from uuid import UUID

from pydantic import TypeAdapter, ValidationError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from backend.auth import MAX_TOKEN_LENGTH, hash_token
from backend.broker import create_redis
from backend.config import BackendSettings
from backend.database import Database
from backend.models import USER_ROLES, Credential, Role, User
from backend.passwords import MAX_LENGTH, MIN_LENGTH, hash_password
from backend.pipeline.replay import replay_dead_letters
from backend.pipeline.streams import QueueFullError
from shared.events import AssetId

MIN_TOKEN_LENGTH = 32
# Keeps device and application IDs separate, so neither can replace the other's token.
APPLICATION_PREFIX = "app-"


def _check_asset_id(asset_id: str) -> None:
    try:
        TypeAdapter(AssetId).validate_python(asset_id)
    except ValidationError:
        raise SystemExit("Invalid asset ID.") from None


async def _replace_credential(
    database: Database, role: Role, asset_id: str, token: str
) -> None:
    async with database.sessions.begin() as session:
        await session.execute(
            update(Credential)
            .where(Credential.asset_id == asset_id, Credential.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
        )
        session.add(
            Credential(
                role=role.value, asset_id=asset_id, token_hash=hash_token(token)
            )
        )


async def _create_application(
    settings: BackendSettings, database: Database, asset_id: str
) -> None:
    _check_asset_id(asset_id)
    if not asset_id.startswith(APPLICATION_PREFIX):
        raise SystemExit(f"Application IDs must start with {APPLICATION_PREFIX}.")
    token = secrets.token_hex(32)
    await _replace_credential(database, Role.APPLICATION, asset_id, token)
    print(
        f"Created a token for {asset_id} and revoked any previous one. "
        "This token is shown only once:",
        file=sys.stderr,
    )
    print(token)
    if not settings.is_authorized(asset_id):
        print(
            "Requests stay blocked until AEGIS_AUTHORIZED_ASSETS lists this ID.",
            file=sys.stderr,
        )


async def _enroll_agent(
    settings: BackendSettings, database: Database, asset_id: str
) -> None:
    _check_asset_id(asset_id)
    if asset_id.startswith(APPLICATION_PREFIX):
        raise SystemExit(f"IDs starting with {APPLICATION_PREFIX} are for applications.")
    # Read from stdin to keep the token out of process lists and shell history.
    token = sys.stdin.readline(MAX_TOKEN_LENGTH + 2).strip()
    if (
        not MIN_TOKEN_LENGTH <= len(token) <= MAX_TOKEN_LENGTH
        or not token.isascii()
        or not token.isalnum()
    ):
        raise SystemExit("Send a token of at least 32 letters and digits on stdin.")

    try:
        await _replace_credential(database, Role.AGENT, asset_id, token)
    except IntegrityError:
        raise SystemExit(
            "No change: this token is already registered or was revoked."
        ) from None
    print(f"Enrolled {asset_id}. Any previous token for it is now revoked.")
    if not settings.is_authorized(asset_id):
        print("Ingestion stays blocked until AEGIS_AUTHORIZED_ASSETS lists this asset.")


async def _create_operator(database: Database) -> None:
    token = secrets.token_hex(32)
    credential = Credential(role=Role.OPERATOR.value, token_hash=hash_token(token))
    async with database.sessions.begin() as session:
        session.add(credential)
    print(
        f"Operator credential {credential.id}. This token is shown only once:",
        file=sys.stderr,
    )
    print(token)


def _read_password() -> str:
    """Ask for a password without showing it, or read one line from stdin."""
    if sys.stdin.isatty():
        password = getpass.getpass("New password: ")
        if getpass.getpass("Repeat it: ") != password:
            raise SystemExit("The passwords do not match.")
    else:
        password = sys.stdin.readline(MAX_LENGTH + 2).rstrip("\n")
    if not MIN_LENGTH <= len(password) <= MAX_LENGTH:
        raise SystemExit(f"Use {MIN_LENGTH} to {MAX_LENGTH} characters.")
    return password


async def _create_user(database: Database, username: str, role: str) -> None:
    if not re.fullmatch(r"[a-z][a-z0-9._-]{1,63}", username):
        raise SystemExit("Use 2 to 64 lowercase letters, digits, dots, - or _.")
    user = User(
        username=username,
        role=role,
        password_hash=hash_password(_read_password()),
        created_at=datetime.now(UTC),
    )
    try:
        async with database.sessions.begin() as session:
            session.add(user)
    except IntegrityError:
        raise SystemExit("That username already exists.") from None
    print(f"Created {role} account {username}.")


async def _update_user(
    database: Database, username: str, **changes: str | bool | int | None
) -> None:
    """Update an account and end all its sessions."""
    async with database.sessions.begin() as session:
        user_id = await session.scalar(
            update(User)
            .where(User.username == username)
            .values(**changes)
            .returning(User.id)
        )
        if user_id is not None:
            await session.execute(
                update(Credential)
                .where(Credential.user_id == user_id, Credential.revoked_at.is_(None))
                .values(revoked_at=datetime.now(UTC))
            )
    if user_id is None:
        raise SystemExit("No account has that username.")
    print(f"Updated {username} and ended its sessions.")


async def _list_users(database: Database) -> None:
    async with database.sessions() as session:
        for user in await session.scalars(select(User).order_by(User.username)):
            print(user.username, user.role, "disabled" if user.disabled else "active")


async def _list_credentials(database: Database) -> None:
    async with database.sessions() as session:
        credentials = await session.scalars(
            select(Credential).order_by(Credential.created_at)
        )
        for item in credentials:
            state = "revoked" if item.revoked_at else "active"
            print(item.id, item.role, item.asset_id or "-", state)


async def _revoke(database: Database, credential_id: UUID) -> None:
    async with database.sessions.begin() as session:
        revoked = await session.scalar(
            update(Credential)
            .where(Credential.id == credential_id, Credential.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC))
            .returning(Credential.id)
        )
    if revoked is None:
        raise SystemExit("No active credential has that ID.")
    print(f"Revoked {revoked}.")


async def _replay(settings: BackendSettings, database: Database, limit: int) -> None:
    redis = create_redis(settings)
    try:
        count = await replay_dead_letters(
            redis, database, settings.pipeline_max_queue, limit
        )
    except QueueFullError:
        raise SystemExit("The queue is too full to replay. Try again later.") from None
    finally:
        await redis.aclose()
    print(f"Requeued {count} events. Any that fail again become new dead letters.")


async def _run(arguments: argparse.Namespace) -> None:
    settings = BackendSettings()
    database = Database(settings)
    try:
        match arguments.command:
            case "enroll-agent":
                await _enroll_agent(settings, database, arguments.asset_id)
            case "create-application":
                await _create_application(settings, database, arguments.asset_id)
            case "create-operator":
                await _create_operator(database)
            case "create-user":
                await _create_user(database, arguments.username, arguments.role)
            case "set-role":
                await _update_user(
                    database, arguments.username, role=arguments.role
                )
            case "reset-password":
                await _update_user(
                    database,
                    arguments.username,
                    password_hash=hash_password(_read_password()),
                    failed_logins=0,
                    locked_until=None,
                )
            case "disable-user":
                await _update_user(database, arguments.username, disabled=True)
            case "enable-user":
                await _update_user(database, arguments.username, disabled=False)
            case "list-users":
                await _list_users(database)
            case "list-credentials":
                await _list_credentials(database)
            case "revoke":
                await _revoke(database, arguments.credential_id)
            case "replay-dead-letters":
                await _replay(settings, database, arguments.limit)
    finally:
        await database.close()


def _limit(value: str) -> int:
    limit = int(value)
    if not 1 <= limit <= 1000:
        raise argparse.ArgumentTypeError("must be between 1 and 1000")
    return limit


def main() -> None:
    parser = argparse.ArgumentParser(prog="backend.admin")
    commands = parser.add_subparsers(dest="command", required=True)
    enroll = commands.add_parser(
        "enroll-agent", help="register or replace an agent token, read from stdin"
    )
    enroll.add_argument("asset_id")
    application = commands.add_parser(
        "create-application", help="create or replace an AI application's token"
    )
    application.add_argument("asset_id", help="must start with app-")
    commands.add_parser("create-operator", help="create and print an operator token")
    for name in ("create-user", "set-role"):
        user = commands.add_parser(name)
        user.add_argument("username")
        user.add_argument("role", choices=[role.value for role in USER_ROLES])
    for name in ("reset-password", "disable-user", "enable-user"):
        commands.add_parser(name).add_argument("username")
    commands.add_parser("list-users")
    commands.add_parser("list-credentials")
    revoke = commands.add_parser("revoke")
    revoke.add_argument("credential_id", type=UUID)
    replay = commands.add_parser("replay-dead-letters")
    replay.add_argument("--limit", type=_limit, default=100)
    asyncio.run(_run(parser.parse_args()))


if __name__ == "__main__":
    main()

import asyncio
import logging
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request
from pydantic import Field, SecretStr, ValidationError
from sqlalchemy import select, update

from backend.api.body import read_body
from backend.auth import (
    Permission,
    ViewerCredential,
    hash_token,
    permissions_for,
)
from backend.database import Database
from backend.models import Credential, User
from backend.passwords import (
    DUMMY_HASH,
    MAX_LENGTH,
    MIN_LENGTH,
    hash_password,
    verify_password,
)
from shared.events import Contract, ShortText

logger = logging.getLogger(__name__)
router = APIRouter(prefix="/auth", tags=["auth"])

SESSION_LIFETIME = timedelta(hours=8)
MAX_FAILURES = 5
LOCKOUT = timedelta(minutes=15)
MAX_BODY_BYTES = 4096
# Each check uses about 32 MB of memory, so only run a few at once.
_hash_slots = asyncio.Semaphore(2)
QUEUE_TIMEOUT_SECONDS = 5


class LoginRequest(Contract):
    username: Annotated[str, Field(min_length=1, max_length=64)]
    password: Annotated[SecretStr, Field(min_length=1, max_length=MAX_LENGTH)]


class PasswordRequest(Contract):
    current_password: Annotated[SecretStr, Field(min_length=1, max_length=MAX_LENGTH)]
    new_password: Annotated[
        SecretStr, Field(min_length=MIN_LENGTH, max_length=MAX_LENGTH)
    ]


class Profile(Contract):
    name: ShortText
    role: ShortText
    permissions: tuple[Permission, ...]
    expires_at: datetime | None


class LoginResult(Contract):
    token: str
    profile: Profile


def _profile(credential: Credential, name: str) -> Profile:
    return Profile(
        name=name,
        role=credential.role,
        permissions=tuple(sorted(permissions_for(credential))),
        expires_at=credential.expires_at,
    )


async def _check(password: SecretStr, stored: str) -> bool:
    try:
        async with asyncio.timeout(QUEUE_TIMEOUT_SECONDS):
            await _hash_slots.acquire()
    except TimeoutError:
        raise HTTPException(503, "Too many sign-in attempts; try again") from None
    try:
        return await asyncio.to_thread(
            verify_password, password.get_secret_value(), stored
        )
    finally:
        _hash_slots.release()


async def _record_failure(database: Database, user_id: UUID) -> None:
    async with database.sessions.begin() as session:
        user = await session.get(User, user_id, with_for_update=True)
        if user is None:
            return
        user.failed_logins += 1
        if user.failed_logins >= MAX_FAILURES:
            user.failed_logins = 0
            user.locked_until = datetime.now(UTC) + LOCKOUT
            logger.warning("account_locked", extra={"user_id": str(user_id)})


@router.post("/login")
async def login(request: Request) -> LoginResult:
    database: Database = request.app.state.database
    try:
        body = LoginRequest.model_validate_json(
            await read_body(request, MAX_BODY_BYTES)
        )
    except ValidationError:
        raise HTTPException(422, "Invalid sign-in request") from None

    now = datetime.now(UTC)
    async with database.sessions() as session:
        user = await session.scalar(select(User).where(User.username == body.username))
    matches = await _check(body.password, user.password_hash if user else DUMMY_HASH)
    locked = (
        user is not None and user.locked_until is not None and user.locked_until > now
    )
    # Every failure gives the same answer, so it does not reveal which accounts exist.
    if user is None or user.disabled or locked or not matches:
        if user is not None and not locked and not matches:
            await _record_failure(database, user.id)
        raise HTTPException(401, "Wrong username or password, or the account is locked")

    token = secrets.token_urlsafe(32)
    credential = Credential(
        role=user.role,
        user_id=user.id,
        token_hash=hash_token(token),
        expires_at=now + SESSION_LIFETIME,
    )
    async with database.sessions.begin() as session:
        await session.execute(
            update(User)
            .where(User.id == user.id)
            .values(failed_logins=0, locked_until=None)
        )
        session.add(credential)
    logger.info("signed_in", extra={"user_id": str(user.id)})
    return LoginResult(token=token, profile=_profile(credential, user.username))


@router.get("/me")
async def me(request: Request, credential: ViewerCredential) -> Profile:
    name = "API token"
    if credential.user_id is not None:
        async with request.app.state.database.sessions() as session:
            user = await session.get(User, credential.user_id)
        if user is not None:
            name = user.username
    return _profile(credential, name)


@router.post("/logout", status_code=204)
async def logout(request: Request, credential: ViewerCredential) -> None:
    # Only end user sessions, so this cannot revoke a script's token by mistake.
    async with request.app.state.database.sessions.begin() as session:
        await session.execute(
            update(Credential)
            .where(Credential.id == credential.id, Credential.user_id.is_not(None))
            .values(revoked_at=datetime.now(UTC))
        )


@router.post("/password", status_code=204)
async def change_password(request: Request, credential: ViewerCredential) -> None:
    """Change your password and end all your sessions."""
    if credential.user_id is None:
        raise HTTPException(403, "Only user accounts have passwords")
    database: Database = request.app.state.database
    try:
        body = PasswordRequest.model_validate_json(
            await read_body(request, MAX_BODY_BYTES)
        )
    except ValidationError:
        raise HTTPException(
            422, f"The new password needs at least {MIN_LENGTH} characters"
        ) from None
    async with database.sessions() as session:
        user = await session.get(User, credential.user_id)
    now = datetime.now(UTC)
    if user is None or (user.locked_until is not None and user.locked_until > now):
        raise HTTPException(401, "The account is locked")
    if not await _check(body.current_password, user.password_hash):
        await _record_failure(database, user.id)
        raise HTTPException(401, "The current password is wrong")
    async with _hash_slots:
        new_hash = await asyncio.to_thread(
            hash_password, body.new_password.get_secret_value()
        )
    async with database.sessions.begin() as session:
        await session.execute(
            update(User).where(User.id == user.id).values(password_hash=new_hash)
        )
        await session.execute(
            update(Credential)
            .where(Credential.user_id == user.id, Credential.revoked_at.is_(None))
            .values(revoked_at=now)
        )

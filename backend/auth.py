"""Token authentication and role-based access control, shared by every service.

Devices and applications use their own roles, which have no access to operator
functions. Users sign in for a short session. Operator tokens are for scripts, and
cannot use admin functions.
"""

import hashlib
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime
from enum import StrEnum
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import or_, select

from backend.database import Database
from backend.models import Credential, Role, User

MAX_TOKEN_LENGTH = 512
_bearer = HTTPBearer(auto_error=False)


class Permission(StrEnum):
    VIEW = "view"
    # Give feedback, run simulations, propose actions and use the emergency stop.
    ANALYZE = "analyze"
    # Approve, reject and undo containment and decoys.
    RESPOND = "respond"
    # Promote models, clear the emergency stop and recover data.
    ADMIN = "admin"


_ANALYST = frozenset({Permission.VIEW, Permission.ANALYZE})
_RESPONDER = _ANALYST | {Permission.RESPOND}
# Roles that are not listed, such as agents, have no permissions.
PERMISSIONS: dict[str, frozenset[Permission]] = {
    Role.VIEWER.value: frozenset({Permission.VIEW}),
    Role.ANALYST.value: _ANALYST,
    Role.RESPONDER.value: _RESPONDER,
    Role.OPERATOR.value: _RESPONDER,
    Role.ADMIN.value: frozenset(Permission),
}


def permissions_for(credential: Credential) -> frozenset[Permission]:
    return PERMISSIONS.get(credential.role, frozenset())


def hash_token(token: str) -> str:
    # A fast hash is safe here because tokens are long and random, unlike passwords.
    return hashlib.sha256(token.encode()).hexdigest()


async def authenticate(database: Database, token: str) -> Credential | None:
    """Return the active credential for a token.

    Uses its own short session, so slow request bodies never hold a database connection.
    """
    if not token or len(token) > MAX_TOKEN_LENGTH or not token.isascii():
        return None
    async with database.sessions() as session:
        return await session.scalar(
            select(Credential)
            .outerjoin(User, User.id == Credential.user_id)
            .where(
                Credential.token_hash == hash_token(token),
                Credential.revoked_at.is_(None),
                or_(
                    Credential.expires_at.is_(None),
                    Credential.expires_at > datetime.now(UTC),
                ),
                # A session ends if its user is disabled or their role changes.
                or_(
                    Credential.user_id.is_(None),
                    User.disabled.is_(False) & (User.role == Credential.role),
                ),
            )
        )


async def _require_credential(
    request: Request,
    bearer: Annotated[HTTPAuthorizationCredentials | None, Depends(_bearer)],
) -> Credential:
    credential = (
        await authenticate(request.app.state.database, bearer.credentials)
        if bearer
        else None
    )
    if credential is None:
        raise HTTPException(
            status.HTTP_401_UNAUTHORIZED,
            "Invalid or missing token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    return credential


AnyCredential = Annotated[Credential, Depends(_require_credential)]


def require_role(role: Role) -> Callable[..., Awaitable[Credential]]:
    async def dependency(credential: AnyCredential) -> Credential:
        if credential.role != role:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient role")
        return credential

    return dependency


def require_permission(
    permission: Permission,
) -> Callable[..., Awaitable[Credential]]:
    async def dependency(credential: AnyCredential) -> Credential:
        if permission not in permissions_for(credential):
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Insufficient permission")
        return credential

    return dependency


AgentCredential = Annotated[Credential, Depends(require_role(Role.AGENT))]
ApplicationCredential = Annotated[
    Credential, Depends(require_role(Role.APPLICATION))
]
ViewerCredential = Annotated[
    Credential, Depends(require_permission(Permission.VIEW))
]
AnalystCredential = Annotated[
    Credential, Depends(require_permission(Permission.ANALYZE))
]
ResponderCredential = Annotated[
    Credential, Depends(require_permission(Permission.RESPOND))
]
AdminCredential = Annotated[
    Credential, Depends(require_permission(Permission.ADMIN))
]

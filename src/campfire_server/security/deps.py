"""FastAPI authentication, database session, and RBAC dependencies."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Final
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import ServerSettings, Session, User, UserIdentityKey
from campfire_server.security.tokens import ensure_utc, verify_access_token

_BEARER_SCHEME = HTTPBearer(auto_error=False)

ROLE_RANK: Final[dict[str, int]] = {
    "member": 0,
    "moderator": 1,
    "admin": 2,
    "owner": 3,
}
STAFF_ROLES: Final[frozenset[str]] = frozenset({"owner", "admin", "moderator"})


def role_rank(role: str) -> int:
    """Return numeric privilege rank (``owner=3 > admin=2 > moderator=1 > member=0``)."""
    return ROLE_RANK.get(role, -1)


def check_moderation_hierarchy(actor_role: str, target_role: str, action: str) -> None:
    """Enforce ``owner > admin > moderator > member`` for moderation actions."""
    if role_rank(actor_role) < role_rank("moderator"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Insufficient permissions for this action",
        )
    if target_role == "owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Cannot {action} the server owner",
        )
    if actor_role == "moderator" and target_role in ("admin", "moderator"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Moderators cannot {action} admins or other moderators",
        )
    if actor_role == "admin" and target_role == "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Admins cannot {action} other admins",
        )


def check_role_assignment_allowed(actor_role: str, target_role: str, new_role: str) -> None:
    """Enforce strict hierarchy rules for role changes and account provisioning."""
    if actor_role not in ("owner", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only owners and admins can assign roles",
        )
    if new_role == "owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot assign the owner role via HTTP API",
        )
    if target_role == "owner" and actor_role != "owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Admins cannot modify the server owner's role",
        )
    if actor_role == "admin":
        if target_role not in ("member", "moderator"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admins can only modify member or moderator roles",
            )
        if new_role not in ("member", "moderator"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Admins can only assign member or moderator roles",
            )


@dataclass(frozen=True, slots=True)
class AuthContext:
    """Verified identity extracted from a Bearer JWT and confirmed against Postgres."""

    user: User
    device_id: UUID
    session_id: UUID
    role: str
    jti: str


async def get_db(request: Request) -> AsyncIterator[AsyncSession]:
    """Yield a scoped async SQLAlchemy session attached to ``app.state``."""
    session_factory = getattr(request.app.state, "db_session_factory", None)
    if session_factory is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database is not configured",
        )
    async with session_factory() as session:
        yield session


async def get_current_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthContext:
    """Validate Bearer JWT, load the user, and reject banned/inactive users or revoked devices."""
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    settings: Settings = request.app.state.settings
    try:
        claims = verify_access_token(
            secret_key_bytes=settings.secret_key_bytes,
            token=credentials.credentials,
        )
        user_id = UUID(str(claims["sub"]))
        device_id = UUID(str(claims["did"]))
        session_id = UUID(str(claims["sid"]))
        jti = str(claims["jti"])
    except (jwt.PyJWTError, ValueError, KeyError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired access token",
            headers={"WWW-Authenticate": "Bearer"},
        ) from exc

    now = datetime.now(UTC)
    row = (
        await db.execute(
            select(
                User,
                Session.id,
                Session.revoked_at,
                Session.expires_at,
                UserIdentityKey.id,
                UserIdentityKey.revoked_at,
            )
            .outerjoin(
                Session,
                (Session.id == session_id)
                & (Session.user_id == User.id)
                & (Session.device_id == device_id),
            )
            .outerjoin(
                UserIdentityKey,
                (UserIdentityKey.user_id == User.id)
                & (UserIdentityKey.device_id == device_id),
            )
            .where(User.id == user_id)
        )
    ).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
            headers={"WWW-Authenticate": "Bearer"},
        )
    user, sess_id, sess_revoked_at, sess_expires_at, key_id, key_revoked_at = row
    if user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Confirm the bound session is still active (not revoked or expired).
    if (
        sess_id is None
        or sess_revoked_at is not None
        or sess_expires_at is None
        or ensure_utc(sess_expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked or expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Fail closed: reject access tokens for unregistered or revoked devices.
    if key_id is None or key_revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device is unregistered or has been revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )

    return AuthContext(
        user=user,
        device_id=device_id,
        session_id=session_id,
        role=user.role,
        jti=jti,
    )


async def get_current_user(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
) -> User:
    """Return the authenticated active ``User`` model."""
    return auth.user


async def ensure_staff_mfa_enrolled(db: AsyncSession, auth: AuthContext) -> None:
    """Raise ``403 mfa_enrollment_required`` when server policy mandates MFA for staff."""
    if auth.role in STAFF_ROLES and not auth.user.mfa_enabled:
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is not None and server_cfg.require_mfa_for_staff:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="mfa_enrollment_required",
            )


def require_role(*roles: str) -> Callable[..., object]:
    """Dependency factory enforcing that the authenticated user holds one of ``roles``."""
    allowed = frozenset(roles)

    async def _checker(
        auth: AuthContext = Depends(get_current_auth),  # noqa: B008
        db: AsyncSession = Depends(get_db),  # noqa: B008
    ) -> AuthContext:
        if auth.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        await ensure_staff_mfa_enrolled(db, auth)
        return auth

    return _checker

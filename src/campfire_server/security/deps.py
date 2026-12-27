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
from sqlalchemy import select, update
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import BotToken, ServerSettings, Session, User, UserIdentityKey
from campfire_server.security.tokens import (
    BOT_TOKEN_PREFIX,
    ensure_utc,
    hash_opaque_token,
    verify_access_token,
)

_BEARER_SCHEME = HTTPBearer(auto_error=False)

ROLE_RANK: Final[dict[str, int]] = {
    "guest": -1,
    "member": 0,
    "moderator": 1,
    "admin": 2,
    "owner": 3,
}
STAFF_ROLES: Final[frozenset[str]] = frozenset({"owner", "admin", "moderator"})


def role_rank(role: str) -> int:
    """Return numeric privilege rank (``owner=3 > admin=2 > moderator=1 > member=0 > guest=-1``)."""
    return ROLE_RANK.get(role, -2)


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
    if target_role == "guest" or new_role == "guest":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot assign or promote federated guest accounts",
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
    """Verified identity extracted from a Bearer JWT or ``cfb_`` bot token."""

    user: User
    device_id: UUID
    session_id: UUID
    role: str
    jti: str
    is_bot_token: bool = False
    bot_token_id: UUID | None = None
    scoped_channel_id: UUID | None = None


def ensure_not_bot(auth: AuthContext, detail: str = "Bots cannot access this endpoint") -> None:
    """Reject bot accounts with ``403 Forbidden`` on human-only endpoints."""
    if auth.user.is_bot or auth.is_bot_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail,
        )


def ensure_not_guest(
    auth: AuthContext,
    detail: str = "Guests cannot access this endpoint",
) -> None:
    """Reject remote/federated guest accounts with ``403 Forbidden``."""
    if auth.role == "guest" or getattr(auth.user, "is_remote", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=detail,
        )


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


_BOT_LAST_USED_THROTTLE_SECONDS = 60.0


async def _authenticate_bot_token(
    db: AsyncSession,
    token: str,
    *,
    allow_unregistered_device: bool,
) -> AuthContext:
    token_hash = hash_opaque_token(token)
    now = datetime.now(UTC)
    row = (
        await db.execute(
            select(
                BotToken,
                User,
                UserIdentityKey.id,
                UserIdentityKey.revoked_at,
            )
            .join(User, User.id == BotToken.bot_user_id)
            .outerjoin(
                UserIdentityKey,
                (UserIdentityKey.user_id == User.id)
                & (UserIdentityKey.device_id == BotToken.device_id),
            )
            .where(BotToken.token_hash == token_hash)
        )
    ).first()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid or expired bot token",
            headers={"WWW-Authenticate": "Bearer"},
        )
    bot_token, user, key_id, key_revoked_at = row
    if not user.is_bot or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if bot_token.revoked_at is not None or (
        bot_token.expires_at is not None and ensure_utc(bot_token.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bot token has been revoked or expired",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if key_revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device has been revoked",
            headers={"WWW-Authenticate": "Bearer"},
        )
    if not allow_unregistered_device and key_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bot device identity key is not registered yet",
            headers={"WWW-Authenticate": "Bearer"},
        )

    if (
        bot_token.last_used_at is None
        or (now - ensure_utc(bot_token.last_used_at)).total_seconds()
        >= _BOT_LAST_USED_THROTTLE_SECONDS
    ):
        await db.execute(
            update(BotToken)
            .where(BotToken.id == bot_token.id)
            .values(last_used_at=now)
        )
        await db.commit()

    return AuthContext(
        user=user,
        device_id=bot_token.device_id,
        session_id=bot_token.id,
        role="member",
        jti=f"bot:{bot_token.id}",
        is_bot_token=True,
        bot_token_id=bot_token.id,
    )


async def _resolve_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None,
    db: AsyncSession,
    *,
    allow_unregistered_bot: bool,
) -> AuthContext:
    if credentials is None or credentials.scheme.lower() != "bearer":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing bearer access token",
            headers={"WWW-Authenticate": "Bearer"},
        )

    raw_token = credentials.credentials
    if raw_token.startswith(BOT_TOKEN_PREFIX):
        return await _authenticate_bot_token(
            db,
            raw_token,
            allow_unregistered_device=allow_unregistered_bot,
        )

    settings: Settings = request.app.state.settings
    try:
        claims = verify_access_token(
            secret_key_bytes=settings.secret_key_bytes,
            token=raw_token,
        )
        user_id = UUID(str(claims["sub"]))
        device_id = UUID(str(claims["did"]))
        session_id = UUID(str(claims["sid"]))
        jti = str(claims["jti"])
        raw_gch = claims.get("gch")
        scoped_channel_id: UUID | None = None
        if raw_gch is not None and str(raw_gch).strip():
            scoped_channel_id = UUID(str(raw_gch))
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
        scoped_channel_id=scoped_channel_id,
    )


async def get_current_auth(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthContext:
    """Validate Bearer JWT or bot token; requires an active registered device key."""
    return await _resolve_auth(
        request,
        credentials,
        db,
        allow_unregistered_bot=False,
    )


async def get_current_auth_allow_unregistered_bot(
    request: Request,
    credentials: HTTPAuthorizationCredentials | None = Depends(_BEARER_SCHEME),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthContext:
    """Like ``get_current_auth`` but allows ``cfb_`` bots to bootstrap device keys and ``/me``."""
    return await _resolve_auth(
        request,
        credentials,
        db,
        allow_unregistered_bot=True,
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

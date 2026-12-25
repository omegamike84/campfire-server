"""FastAPI authentication, database session, and RBAC dependencies."""

from __future__ import annotations

from collections.abc import AsyncIterator, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from uuid import UUID

import jwt
from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import Session, User, UserIdentityKey
from campfire_server.security.tokens import ensure_utc, verify_access_token

_BEARER_SCHEME = HTTPBearer(auto_error=False)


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

    user = await db.get(User, user_id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Confirm the bound session is still active (not revoked or expired).
    now = datetime.now(UTC)
    session_row = (
        await db.execute(
            select(Session.revoked_at, Session.expires_at).where(
                Session.id == session_id,
                Session.user_id == user.id,
                Session.device_id == device_id,
            )
        )
    ).first()
    if (
        session_row is None
        or session_row[0] is not None
        or ensure_utc(session_row[1]) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Session has been revoked or expired",
            headers={"WWW-Authenticate": "Bearer"},
        )

    # Fail closed: reject access tokens for unregistered or revoked devices.
    key_stmt = select(UserIdentityKey.revoked_at).where(
        UserIdentityKey.user_id == user.id,
        UserIdentityKey.device_id == device_id,
    )
    key_row = (await db.execute(key_stmt)).first()
    if key_row is None or key_row[0] is not None:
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


def require_role(*roles: str) -> Callable[..., object]:
    """Dependency factory enforcing that the authenticated user holds one of ``roles``."""
    allowed = frozenset(roles)

    async def _checker(
        auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    ) -> AuthContext:
        if auth.role not in allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        return auth

    return _checker

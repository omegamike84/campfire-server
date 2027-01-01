"""FastAPI authentication, database session, and RBAC dependencies."""

from __future__ import annotations

import time
from collections import OrderedDict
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


_AUTH_CACHE_TTL_SECONDS: Final[float] = 5.0
_AUTH_CACHE_MAX_ENTRIES: Final[int] = 8192


@dataclass(frozen=True, slots=True)
class _CachedAuthSnapshot:
    """Non-secret user/session metadata cached briefly per ``(session_id, device_id)``.

    SECURITY INVARIANT: Never store ``password_hash``, ``totp_secret_enc``,
    ``recovery_auth_hash``, ``recovery_salt``, ``auth_salt``, ``email_ciphertext``,
    or ``email_lookup_hmac`` here.
    """

    user_id: UUID
    username: str
    home_domain: str
    display_name: str
    role: str
    status: str
    is_bot: bool
    is_remote: bool
    is_banned: bool
    mfa_enabled: bool
    avatar_sha256: str | None
    default_avatar_preset_id: UUID | None
    inbound_reachability: str
    federation_discoverability: str
    federation_discoverability_override: bool
    quarantine_unpeered_requests: bool
    created_at: datetime
    session_expires_at: datetime
    cached_at_monotonic: float

    def to_transient_user(self) -> User:
        """Construct a fresh transient ``User`` instance carrying only non-secret fields."""
        return User(
            id=self.user_id,
            username=self.username,
            home_domain=self.home_domain,
            display_name=self.display_name,
            role=self.role,
            status=self.status,
            is_bot=self.is_bot,
            is_remote=self.is_remote,
            is_banned=self.is_banned,
            mfa_enabled=self.mfa_enabled,
            avatar_sha256=self.avatar_sha256,
            default_avatar_preset_id=self.default_avatar_preset_id,
            inbound_reachability=self.inbound_reachability,
            federation_discoverability=self.federation_discoverability,
            federation_discoverability_override=self.federation_discoverability_override,
            quarantine_unpeered_requests=self.quarantine_unpeered_requests,
            created_at=self.created_at,
        )


@dataclass(frozen=True, slots=True)
class _CachedBotAuthSnapshot:
    """Non-secret bot token metadata cached briefly per SHA-384 ``token_hash``."""

    bot_token_id: UUID
    user_id: UUID
    device_id: UUID
    username: str
    home_domain: str
    display_name: str
    status: str
    is_bot: bool
    is_remote: bool
    is_banned: bool
    mfa_enabled: bool
    avatar_sha256: str | None
    default_avatar_preset_id: UUID | None
    inbound_reachability: str
    federation_discoverability: str
    federation_discoverability_override: bool
    quarantine_unpeered_requests: bool
    created_at: datetime
    expires_at: datetime | None
    has_registered_device: bool
    cached_at_monotonic: float

    def to_transient_user(self) -> User:
        return User(
            id=self.user_id,
            username=self.username,
            home_domain=self.home_domain,
            display_name=self.display_name,
            role="member",
            status=self.status,
            is_bot=self.is_bot,
            is_remote=self.is_remote,
            is_banned=self.is_banned,
            mfa_enabled=self.mfa_enabled,
            avatar_sha256=self.avatar_sha256,
            default_avatar_preset_id=self.default_avatar_preset_id,
            inbound_reachability=self.inbound_reachability,
            federation_discoverability=self.federation_discoverability,
            federation_discoverability_override=self.federation_discoverability_override,
            quarantine_unpeered_requests=self.quarantine_unpeered_requests,
            created_at=self.created_at,
        )


class AuthSessionCache:
    """Bounded 5-second LRU cache for verified JWT sessions and ``cfb_`` bot tokens."""

    def __init__(
        self,
        *,
        ttl_seconds: float = _AUTH_CACHE_TTL_SECONDS,
        max_entries: int = _AUTH_CACHE_MAX_ENTRIES,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._entries: OrderedDict[tuple[UUID, UUID], _CachedAuthSnapshot] = OrderedDict()
        self._by_session: dict[UUID, set[tuple[UUID, UUID]]] = {}
        self._by_user: dict[UUID, set[tuple[UUID, UUID]]] = {}
        self._by_device: dict[tuple[UUID, UUID], set[tuple[UUID, UUID]]] = {}
        self._bot_entries: OrderedDict[str, _CachedBotAuthSnapshot] = OrderedDict()
        self._bot_by_user: dict[UUID, set[str]] = {}
        self._bot_by_device: dict[tuple[UUID, UUID], set[str]] = {}
        self._bot_by_token_id: dict[UUID, set[str]] = {}
        self._bot_last_used_write: dict[UUID, float] = {}

    def _unlink(self, key: tuple[UUID, UUID], entry: _CachedAuthSnapshot) -> None:
        sess_id, dev_id = key
        sess_bucket = self._by_session.get(sess_id)
        if sess_bucket is not None:
            sess_bucket.discard(key)
            if not sess_bucket:
                del self._by_session[sess_id]
        user_bucket = self._by_user.get(entry.user_id)
        if user_bucket is not None:
            user_bucket.discard(key)
            if not user_bucket:
                del self._by_user[entry.user_id]
        dev_key = (entry.user_id, dev_id)
        dev_bucket = self._by_device.get(dev_key)
        if dev_bucket is not None:
            dev_bucket.discard(key)
            if not dev_bucket:
                del self._by_device[dev_key]

    def _drop_key(self, key: tuple[UUID, UUID]) -> None:
        entry = self._entries.pop(key, None)
        if entry is not None:
            self._unlink(key, entry)

    def get(
        self,
        session_id: UUID,
        device_id: UUID,
        user_id: UUID,
        now: datetime,
    ) -> _CachedAuthSnapshot | None:
        key = (session_id, device_id)
        entry = self._entries.get(key)
        if entry is None:
            return None
        if (
            entry.user_id != user_id
            or (time.monotonic() - entry.cached_at_monotonic) >= self._ttl_seconds
            or ensure_utc(entry.session_expires_at) <= now
        ):
            self._drop_key(key)
            return None
        self._entries.move_to_end(key)
        return entry

    def set(
        self,
        session_id: UUID,
        device_id: UUID,
        user: User,
        session_expires_at: datetime,
    ) -> None:
        key = (session_id, device_id)
        existing = self._entries.pop(key, None)
        if existing is not None:
            self._unlink(key, existing)
        while len(self._entries) >= self._max_entries:
            oldest_key, oldest_entry = self._entries.popitem(last=False)
            self._unlink(oldest_key, oldest_entry)
        snapshot = _CachedAuthSnapshot(
            user_id=user.id,
            username=user.username,
            home_domain=user.home_domain,
            display_name=user.display_name,
            role=user.role,
            status=user.status,
            is_bot=bool(user.is_bot),
            is_remote=bool(user.is_remote),
            is_banned=bool(user.is_banned),
            mfa_enabled=bool(user.mfa_enabled),
            avatar_sha256=user.avatar_sha256,
            default_avatar_preset_id=user.default_avatar_preset_id,
            inbound_reachability=(
                getattr(user, "inbound_reachability", None) or "peered_servers"
            ),
            federation_discoverability=(
                getattr(user, "federation_discoverability", None) or "leases_only"
            ),
            federation_discoverability_override=bool(
                getattr(user, "federation_discoverability_override", False)
            ),
            quarantine_unpeered_requests=bool(
                getattr(user, "quarantine_unpeered_requests", True)
            ),
            created_at=user.created_at,
            session_expires_at=ensure_utc(session_expires_at),
            cached_at_monotonic=time.monotonic(),
        )
        self._entries[key] = snapshot
        self._by_session.setdefault(session_id, set()).add(key)
        self._by_user.setdefault(user.id, set()).add(key)
        self._by_device.setdefault((user.id, device_id), set()).add(key)

    def _unlink_bot(self, token_hash: str, entry: _CachedBotAuthSnapshot) -> None:
        ub = self._bot_by_user.get(entry.user_id)
        if ub is not None:
            ub.discard(token_hash)
            if not ub:
                del self._bot_by_user[entry.user_id]
        dk = (entry.user_id, entry.device_id)
        db_ = self._bot_by_device.get(dk)
        if db_ is not None:
            db_.discard(token_hash)
            if not db_:
                del self._bot_by_device[dk]
        tb = self._bot_by_token_id.get(entry.bot_token_id)
        if tb is not None:
            tb.discard(token_hash)
            if not tb:
                del self._bot_by_token_id[entry.bot_token_id]

    def _drop_bot_key(self, token_hash: str) -> None:
        entry = self._bot_entries.pop(token_hash, None)
        if entry is not None:
            self._unlink_bot(token_hash, entry)

    def get_bot(self, token_hash: str, now: datetime) -> _CachedBotAuthSnapshot | None:
        entry = self._bot_entries.get(token_hash)
        if entry is None:
            return None
        if (time.monotonic() - entry.cached_at_monotonic) >= self._ttl_seconds or (
            entry.expires_at is not None and ensure_utc(entry.expires_at) <= now
        ):
            self._drop_bot_key(token_hash)
            return None
        self._bot_entries.move_to_end(token_hash)
        return entry

    def set_bot(
        self,
        token_hash: str,
        bot_token: BotToken,
        user: User,
        *,
        has_registered_device: bool,
    ) -> None:
        existing = self._bot_entries.pop(token_hash, None)
        if existing is not None:
            self._unlink_bot(token_hash, existing)
        while len(self._bot_entries) >= self._max_entries:
            oldest_hash, oldest_entry = self._bot_entries.popitem(last=False)
            self._unlink_bot(oldest_hash, oldest_entry)
        snap = _CachedBotAuthSnapshot(
            bot_token_id=bot_token.id,
            user_id=user.id,
            device_id=bot_token.device_id,
            username=user.username,
            home_domain=user.home_domain,
            display_name=user.display_name,
            status=user.status,
            is_bot=bool(user.is_bot),
            is_remote=bool(user.is_remote),
            is_banned=bool(user.is_banned),
            mfa_enabled=bool(user.mfa_enabled),
            avatar_sha256=user.avatar_sha256,
            default_avatar_preset_id=user.default_avatar_preset_id,
            inbound_reachability=(
                getattr(user, "inbound_reachability", None) or "peered_servers"
            ),
            federation_discoverability=(
                getattr(user, "federation_discoverability", None) or "leases_only"
            ),
            federation_discoverability_override=bool(
                getattr(user, "federation_discoverability_override", False)
            ),
            quarantine_unpeered_requests=bool(
                getattr(user, "quarantine_unpeered_requests", True)
            ),
            created_at=user.created_at,
            expires_at=ensure_utc(bot_token.expires_at) if bot_token.expires_at else None,
            has_registered_device=bool(has_registered_device),
            cached_at_monotonic=time.monotonic(),
        )
        self._bot_entries[token_hash] = snap
        self._bot_by_user.setdefault(user.id, set()).add(token_hash)
        self._bot_by_device.setdefault((user.id, bot_token.device_id), set()).add(token_hash)
        self._bot_by_token_id.setdefault(bot_token.id, set()).add(token_hash)

    def should_write_bot_last_used(self, bot_token_id: UUID, now_mono: float) -> bool:
        prev = self._bot_last_used_write.get(bot_token_id)
        if prev is not None and (now_mono - prev) < _BOT_LAST_USED_THROTTLE_SECONDS:
            return False
        if len(self._bot_last_used_write) >= self._max_entries:
            self._bot_last_used_write.clear()
        self._bot_last_used_write[bot_token_id] = now_mono
        return True

    def invalidate_session(self, session_id: UUID) -> None:
        keys = self._by_session.pop(session_id, None)
        if keys:
            for key in list(keys):
                self._drop_key(key)
        bot_hashes = self._bot_by_token_id.pop(session_id, None)
        if bot_hashes:
            for th in list(bot_hashes):
                self._drop_bot_key(th)
        self._bot_last_used_write.pop(session_id, None)

    def invalidate_device(self, user_id: UUID, device_id: UUID) -> None:
        keys = self._by_device.pop((user_id, device_id), None)
        if keys:
            for key in list(keys):
                self._drop_key(key)
        bot_hashes = self._bot_by_device.pop((user_id, device_id), None)
        if bot_hashes:
            for th in list(bot_hashes):
                self._drop_bot_key(th)

    def invalidate_user(self, user_id: UUID) -> None:
        keys = self._by_user.pop(user_id, None)
        if keys:
            for key in list(keys):
                self._drop_key(key)
        bot_hashes = self._bot_by_user.pop(user_id, None)
        if bot_hashes:
            for th in list(bot_hashes):
                self._drop_bot_key(th)

    def clear(self) -> None:
        self._entries.clear()
        self._by_session.clear()
        self._by_user.clear()
        self._by_device.clear()
        self._bot_entries.clear()
        self._bot_by_user.clear()
        self._bot_by_device.clear()
        self._bot_by_token_id.clear()
        self._bot_last_used_write.clear()


def get_auth_cache(app_or_request: object) -> AuthSessionCache | None:
    """Resolve ``AuthSessionCache`` from a ``Request``, ``FastAPI`` app, or ``app.state``."""
    if hasattr(app_or_request, "app"):
        state = getattr(app_or_request.app, "state", None)
    elif hasattr(app_or_request, "state"):
        state = app_or_request.state
    else:
        state = app_or_request
    if state is None:
        return None
    cache = getattr(state, "auth_cache", None)
    return cache if isinstance(cache, AuthSessionCache) else None


def invalidate_auth_cache(
    app_or_request: object,
    *,
    user_id: UUID | None = None,
    device_id: UUID | None = None,
    session_id: UUID | None = None,
) -> None:
    """Immediately evict matching entries locally and fan out invalidation to siblings."""
    if hasattr(app_or_request, "app"):
        state = getattr(app_or_request.app, "state", None)
    elif hasattr(app_or_request, "state"):
        state = app_or_request.state
    else:
        state = app_or_request
    cache = getattr(state, "auth_cache", None) if state is not None else None
    if isinstance(cache, AuthSessionCache):
        if session_id is not None:
            cache.invalidate_session(session_id)
        if user_id is not None and device_id is not None:
            cache.invalidate_device(user_id, device_id)
        elif user_id is not None:
            cache.invalidate_user(user_id)
    ws_hub = getattr(state, "ws_hub", None) if state is not None else None
    sched = (
        getattr(ws_hub, "schedule_auth_cache_invalidation", None)
        if ws_hub is not None
        else None
    )
    if callable(sched):
        sched(user_id=user_id, device_id=device_id, session_id=session_id)


_BOT_LAST_USED_THROTTLE_SECONDS = 60.0


async def _authenticate_bot_token(
    db: AsyncSession,
    token: str,
    *,
    allow_unregistered_device: bool,
    auth_cache: AuthSessionCache | None = None,
) -> AuthContext:
    token_hash = hash_opaque_token(token)
    now = datetime.now(UTC)
    now_mono = time.monotonic()
    if auth_cache is not None:
        cached = auth_cache.get_bot(token_hash, now)
        if cached is not None:
            if not allow_unregistered_device and not cached.has_registered_device:
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Bot device identity key is not registered yet",
                    headers={"WWW-Authenticate": "Bearer"},
                )
            if auth_cache.should_write_bot_last_used(cached.bot_token_id, now_mono):
                await db.execute(
                    update(BotToken)
                    .where(BotToken.id == cached.bot_token_id)
                    .values(last_used_at=now)
                )
                await db.commit()
            return AuthContext(
                user=cached.to_transient_user(),
                device_id=cached.device_id,
                session_id=cached.bot_token_id,
                role="member",
                jti=f"bot:{cached.bot_token_id}",
                is_bot_token=True,
                bot_token_id=cached.bot_token_id,
            )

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
    has_reg_dev = key_id is not None
    if auth_cache is not None and has_reg_dev:
        auth_cache.set_bot(
            token_hash,
            bot_token,
            user,
            has_registered_device=True,
        )
    if not allow_unregistered_device and not has_reg_dev:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Bot device identity key is not registered yet",
            headers={"WWW-Authenticate": "Bearer"},
        )

    should_write = (
        bot_token.last_used_at is None
        or (now - ensure_utc(bot_token.last_used_at)).total_seconds()
        >= _BOT_LAST_USED_THROTTLE_SECONDS
    )
    if should_write and (
        auth_cache is None or auth_cache.should_write_bot_last_used(bot_token.id, now_mono)
    ):
        await db.execute(
            update(BotToken)
            .where(BotToken.id == bot_token.id)
            .values(last_used_at=now)
        )
        await db.commit()
    elif auth_cache is not None and bot_token.last_used_at is not None:
        # Seed throttle watermark from DB row so next cached hit won't immediately write.
        age = max(0.0, (now - ensure_utc(bot_token.last_used_at)).total_seconds())
        auth_cache._bot_last_used_write[bot_token.id] = now_mono - age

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
            auth_cache=get_auth_cache(request),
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
    auth_cache = get_auth_cache(request)
    if auth_cache is not None:
        cached = auth_cache.get(session_id, device_id, user_id, now)
        if cached is not None:
            return AuthContext(
                user=cached.to_transient_user(),
                device_id=device_id,
                session_id=session_id,
                role=cached.role,
                jti=jti,
                scoped_channel_id=scoped_channel_id,
            )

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

    if auth_cache is not None and sess_expires_at is not None:
        auth_cache.set(session_id, device_id, user, sess_expires_at)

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

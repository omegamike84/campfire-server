"""User directory and profile avatar endpoints (Phase 5.1)."""

from __future__ import annotations

from typing import Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import (
    AiAgentConfig,
    Friendship,
    User,
    derive_discoverability_from_reachability,
    effective_user_discoverability,
    effective_username,
    format_user_handle,
)
from campfire_server.routers.schemas import AiAgentBadgePublic, RoleType
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_current_auth_allow_unregistered_bot,
    get_db,
    invalidate_auth_cache,
)
from campfire_server.security.images import validate_image_bytes
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/users", tags=["users"])

_AVATAR_MAX_BYTES = 262_144
_AVATAR_MIN_DIM = 16
_AVATAR_MAX_DIM = 256


class UserDirectoryEntry(BaseModel):
    """Public profile summary returned by ``GET /api/v1/users/me``."""

    id: UUID
    username: str
    home_domain: str
    handle: str
    display_name: str
    role: RoleType
    is_bot: bool = False
    is_remote: bool = False
    has_avatar: bool = False
    avatar_sha256: str | None = None
    ai_agent: AiAgentBadgePublic | None = None
    inbound_reachability: Literal[
        "friends_only",
        "peered_servers",
        "constellation_servers",
        "message_requests",
        "contact_card_only",
    ] = "peered_servers"
    federation_discoverability: Literal["leases_only", "constellation", "anyone"] = "leases_only"
    federation_discoverability_override: bool = False
    quarantine_unpeered_requests: bool = True


class UserDirectoryWithPresence(UserDirectoryEntry):
    """Active user directory entry enriched with live WebSocket presence."""

    presence: str | None = "offline"


class UserDirectoryPageResponse(BaseModel):
    """Cursor-paginated user directory envelope returned when ``?paginated=true``."""

    items: list[UserDirectoryWithPresence]
    has_more: bool
    next_cursor: str | None = None


class UpdateDiscoverabilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    federation_discoverability: Literal["leases_only", "constellation", "anyone"] | None = None
    reset_to_auto: bool = False


class UpdateAvatarRequest(BaseModel):
    """Strict avatar upload body (PNG or WebP, max 256x256, max 256 KiB)."""

    model_config = ConfigDict(extra="forbid")

    image_b64: str


def _user_to_profile(
    user: User,
    *,
    ai_agent: AiAgentBadgePublic | None = None,
) -> UserDirectoryEntry:
    has_avatar = bool(user.avatar_sha256)
    return UserDirectoryEntry(
        id=user.id,
        username=effective_username(user),
        home_domain=user.home_domain,
        handle=format_user_handle(user),
        display_name=user.display_name,
        role=user.role,  # type: ignore[arg-type]
        is_bot=user.is_bot,
        is_remote=bool(user.is_remote),
        has_avatar=has_avatar,
        avatar_sha256=user.avatar_sha256 if has_avatar else None,
        ai_agent=ai_agent,
        inbound_reachability=(
            getattr(user, "inbound_reachability", None) or "peered_servers"
        ),  # type: ignore[arg-type]
        federation_discoverability=effective_user_discoverability(user),  # type: ignore[arg-type]
        federation_discoverability_override=bool(
            getattr(user, "federation_discoverability_override", False)
        ),
        quarantine_unpeered_requests=bool(
            getattr(user, "quarantine_unpeered_requests", True)
        ),
    )


async def _broadcast_avatar_updated(
    ws_hub: AppWsHub | None,
    *,
    user_id: UUID,
    username: str,
    has_avatar: bool,
    avatar_sha256: str | None,
) -> None:
    if ws_hub is None:
        return
    await ws_hub.broadcast_all(
        "user_avatar_updated",
        {
            "user_id": str(user_id),
            "username": username,
            "has_avatar": has_avatar,
            "avatar_sha256": avatar_sha256,
        },
    )


@router.get("/me", response_model=UserDirectoryEntry)
async def get_my_profile(
    auth: AuthContext = Depends(get_current_auth_allow_unregistered_bot),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UserDirectoryEntry:
    """Return the authenticated caller's profile summary."""
    ai_badge: AiAgentBadgePublic | None = None
    if auth.user.is_bot:
        ai_cfg = await db.get(AiAgentConfig, auth.user.id)
        if ai_cfg is not None:
            ai_badge = AiAgentBadgePublic(
                bot_user_id=auth.user.id,
                username=auth.user.username,
                display_name=auth.user.display_name,
                provider_type=ai_cfg.provider_type,  # type: ignore[arg-type]
                provider_label=ai_cfg.provider_label,
            )
    return _user_to_profile(auth.user, ai_agent=ai_badge)


@router.put("/me/federation-discoverability")
async def update_my_federation_discoverability(
    payload: UpdateDiscoverabilityRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, str | bool]:
    """Update the caller's per-user S2S key/avatar discoverability preference."""
    ensure_not_bot(auth)
    ensure_not_guest(auth)
    await acheck_rate_limit(
        request,
        "user_pref_update",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    user = await db.get(User, auth.user.id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    if payload.reset_to_auto:
        user.federation_discoverability_override = False
        user.federation_discoverability = derive_discoverability_from_reachability(
            user.inbound_reachability
        )
    elif payload.federation_discoverability is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Either federation_discoverability or reset_to_auto=true is required",
        )
    else:
        user.federation_discoverability = payload.federation_discoverability
        user.federation_discoverability_override = True
    await db.commit()
    invalidate_auth_cache(request, user_id=user.id)
    return {
        "federation_discoverability": user.federation_discoverability,
        "federation_discoverability_override": bool(user.federation_discoverability_override),
    }


@router.get("", response_model=list[UserDirectoryWithPresence] | UserDirectoryPageResponse)
async def list_users(
    request: Request,
    paginated: bool = Query(default=False),
    limit: int = Query(default=200, ge=1, le=200),
    after_id: UUID | None = Query(default=None),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[UserDirectoryWithPresence] | UserDirectoryPageResponse:
    """List active, non-deleted, non-banned local users on this server with live presence."""
    ensure_not_guest(auth, "Guests cannot list the server user directory")
    ensure_not_bot(auth, "Bots cannot list the server user directory")
    stmt = select(User).where(
        User.status == "active",
        User.is_banned.is_(False),
        User.is_remote.is_(False),
    )
    has_more = False
    next_cursor: str | None = None
    if paginated:
        if after_id is not None:
            stmt = stmt.where(User.id > after_id)
        stmt = stmt.order_by(User.id.asc()).limit(limit + 1)
    else:
        stmt = stmt.order_by(User.username.asc())
    rows = list((await db.execute(stmt)).scalars().all())
    if paginated and len(rows) > limit:
        has_more = True
        rows = rows[:limit]
    if paginated and has_more and rows:
        next_cursor = str(rows[-1].id)
    blocked_rows = (
        await db.execute(
            select(Friendship.user_id, Friendship.peer_user_id).where(
                Friendship.status == "blocked",
                or_(
                    Friendship.user_id == auth.user.id,
                    Friendship.peer_user_id == auth.user.id,
                ),
            )
        )
    ).all()
    blocked_peer_ids: set[UUID] = set()
    for uid, pid in blocked_rows:
        if uid == auth.user.id and pid is not None:
            blocked_peer_ids.add(pid)
        elif pid == auth.user.id:
            blocked_peer_ids.add(uid)
    bot_ids = [u.id for u in rows if u.is_bot]
    ai_badge_map: dict[UUID, AiAgentBadgePublic] = {}
    if bot_ids:
        ai_rows = (
            await db.execute(
                select(
                    AiAgentConfig.bot_user_id,
                    AiAgentConfig.provider_type,
                    AiAgentConfig.provider_label,
                    User.username,
                    User.display_name,
                )
                .join(User, User.id == AiAgentConfig.bot_user_id)
                .where(AiAgentConfig.bot_user_id.in_(bot_ids))
            )
        ).all()
        for b_id, p_type, p_label, b_username, b_display in ai_rows:
            ai_badge_map[b_id] = AiAgentBadgePublic(
                bot_user_id=b_id,
                username=b_username,
                display_name=b_display,
                provider_type=p_type,  # type: ignore[arg-type]
                provider_label=p_label,
            )
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    result: list[UserDirectoryWithPresence] = []
    for user in rows:
        has_avatar = bool(user.avatar_sha256)
        presence: str | None = (
            None
            if user.id in blocked_peer_ids
            else (ws_hub.get_presence(user.id) if ws_hub is not None else "offline")
        )
        result.append(
            UserDirectoryWithPresence(
                id=user.id,
                username=effective_username(user),
                home_domain=user.home_domain,
                handle=format_user_handle(user),
                display_name=user.display_name,
                role=user.role,  # type: ignore[arg-type]
                is_bot=user.is_bot,
                is_remote=bool(user.is_remote),
                has_avatar=has_avatar,
                avatar_sha256=user.avatar_sha256 if has_avatar else None,
                ai_agent=ai_badge_map.get(user.id),
                presence=presence,
            )
        )
    if paginated:
        return UserDirectoryPageResponse(
            items=result,
            has_more=has_more,
            next_cursor=next_cursor,
        )
    return result


@router.put("/me/avatar", response_model=UserDirectoryEntry)
async def upload_my_avatar(
    payload: UpdateAvatarRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UserDirectoryEntry:
    """Upload or replace the caller's profile avatar (PNG/WebP, 16..256 px, <= 256 KiB)."""
    ensure_not_guest(auth, "Guests cannot modify avatars on this server")
    await acheck_rate_limit(
        request,
        "user_avatar_update",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    raw_bytes = decode_b64_bytes(
        payload.image_b64,
        field_name="image_b64",
        min_len=24,
        max_len=_AVATAR_MAX_BYTES,
    )
    mime, sha256_hex = validate_image_bytes(
        raw_bytes,
        min_dim=_AVATAR_MIN_DIM,
        max_dim=_AVATAR_MAX_DIM,
        max_bytes=_AVATAR_MAX_BYTES,
        label="Avatar",
    )

    user = await db.get(User, auth.user.id)
    if user is None or user.status != "active" or user.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active user not found",
        )
    user.avatar_bytes = raw_bytes
    user.avatar_mime = mime
    user.avatar_sha256 = sha256_hex
    await db.commit()
    await db.refresh(user)
    invalidate_auth_cache(request, user_id=user.id)
    profile = _user_to_profile(user)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    await _broadcast_avatar_updated(
        ws_hub,
        user_id=profile.id,
        username=profile.username,
        has_avatar=True,
        avatar_sha256=sha256_hex,
    )
    return profile


@router.delete("/me/avatar", response_model=UserDirectoryEntry)
async def delete_my_avatar(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UserDirectoryEntry:
    """Clear the caller's profile avatar."""
    ensure_not_guest(auth, "Guests cannot modify avatars on this server")
    await acheck_rate_limit(
        request,
        "user_avatar_delete",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    user = await db.get(User, auth.user.id)
    if user is None or user.status != "active" or user.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active user not found",
        )
    user.avatar_bytes = None
    user.avatar_mime = None
    user.avatar_sha256 = None
    await db.commit()
    await db.refresh(user)
    invalidate_auth_cache(request, user_id=user.id)
    profile = _user_to_profile(user)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    await _broadcast_avatar_updated(
        ws_hub,
        user_id=profile.id,
        username=profile.username,
        has_avatar=False,
        avatar_sha256=None,
    )
    return profile


@router.get("/{user_id}/avatar")
async def get_user_avatar(
    user_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Serve a user's avatar with strict CSP/nosniff headers and ETag 304 caching."""
    await acheck_rate_limit(
        request,
        "user_avatar_get",
        limit=120,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    meta_row = (
        await db.execute(
            select(
                User.avatar_sha256,
                User.avatar_mime,
                User.status,
                User.is_banned,
            ).where(User.id == user_id)
        )
    ).first()
    if meta_row is None or meta_row[2] != "active" or meta_row[3] or not meta_row[0]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Avatar not found",
        )
    avatar_sha256, avatar_mime, _, _ = meta_row
    etag = f'"{avatar_sha256}"'
    headers = {
        "ETag": etag,
        "Cache-Control": "private, max-age=300",
        "X-Content-Type-Options": "nosniff",
        "Content-Security-Policy": "default-src 'none'",
    }
    if request.headers.get("if-none-match", "").strip() == etag:
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)

    avatar_bytes = (
        await db.execute(select(User.avatar_bytes).where(User.id == user_id))
    ).scalar_one_or_none()
    if not avatar_bytes:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Avatar not found",
        )
    return Response(
        content=avatar_bytes,
        media_type=avatar_mime or "image/png",
        headers=headers,
    )

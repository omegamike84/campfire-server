"""Campfire room join/leave, authoritative seats, Toast override, and moderation endpoints."""

from __future__ import annotations

import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    ChannelMember,
    ModerationLog,
    Session,
    User,
    UserIdentityKey,
)
from campfire_server.rooms.livekit_service import (
    LIVEKIT_TOKEN_TTL_SECONDS,
    LiveKitNotConfiguredError,
    LiveKitServiceProtocol,
    build_room_name,
)
from campfire_server.rooms.manifests import RoomManifestRegistry
from campfire_server.rooms.state import (
    DEFAULT_RESERVATION_TTL_S,
    RoomStateManager,
    SeatConflictError,
)
from campfire_server.routers.avatars import AvatarRecipe
from campfire_server.routers.channels import ensure_channel_access, require_active_device
from campfire_server.security.deps import AuthContext, get_current_auth, get_db, require_role
from campfire_server.security.rate_limit import check_rate_limit
from campfire_server.security.tokens import decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/channels/{channel_id}", tags=["rooms"])

logger = logging.getLogger("campfire_server.routers.rooms")

_MAX_COMPACT_AVATAR_RECIPE_BYTES = 2048
_MAX_REASON_CIPHERTEXT_BYTES = 4096


class JoinChannelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    avatar_recipe: AvatarRecipe | None = None


class JoinChannelResponse(BaseModel):
    livekit_url: str
    token: str
    room_name: str
    expires_in_seconds: int
    reservation_expires_in_seconds: int
    current_key_epoch: int
    room_snapshot: dict[str, Any]


class LeaveChannelResponse(BaseModel):
    left: bool
    released_seat_id: str | None
    released_toast: bool
    occupant_count: int


class ClaimSeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seat_id: Annotated[str, Field(min_length=1, max_length=64)]


class ClaimSeatResponse(BaseModel):
    channel_id: UUID
    seat_id: str
    user_id: UUID
    previous_seat_id: str | None = None


class ReleaseSeatRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    seat_id: str | None = Field(default=None, max_length=64)


class ReleaseSeatResponse(BaseModel):
    channel_id: UUID
    seat_id: str | None
    released: bool


class ToastRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    active: bool
    duration_seconds: int | None = Field(default=None, ge=1, le=300)


class ToastResponse(BaseModel):
    channel_id: UUID
    active: bool
    actor_id: UUID
    expires_at: str | None = None


class KickRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_user_id: UUID
    ban: bool = False
    reason_ciphertext: str | None = None


class KickResponse(BaseModel):
    channel_id: UUID
    target_user_id: UUID
    banned: bool
    sessions_revoked: int
    keys_revoked: int
    current_key_epoch: int
    next_key_epoch: int


class MuteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_user_id: UUID
    muted: bool
    track_sid: str | None = Field(default=None, max_length=128)


class MuteResponse(BaseModel):
    channel_id: UUID
    target_user_id: UUID
    muted: bool
    muted_track_sids: list[str]


async def get_channel_member_ids(db: AsyncSession, channel: Channel) -> set[str] | None:
    """Return member user ID strings for private channels, or ``None`` for public channels."""
    if not channel.is_private:
        return None
    rows = (
        await db.execute(
            select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
        )
    ).scalars().all()
    return {str(uid).lower() for uid in rows}


def _compact_avatar_recipe_json(recipe: AvatarRecipe | None) -> str:
    if recipe is None:
        return ""
    encoded = json.dumps(recipe.model_dump(), separators=(",", ":"), sort_keys=True)
    if len(encoded.encode("utf-8")) > _MAX_COMPACT_AVATAR_RECIPE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="avatar_recipe exceeds 2 KiB LiveKit attribute limit",
        )
    return encoded


def _check_moderation_hierarchy(actor_role: str, target_role: str, action: str) -> None:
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


@router.post("/join", response_model=JoinChannelResponse)
async def join_channel(
    channel_id: UUID,
    request: Request,
    payload: JoinChannelRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> JoinChannelResponse:
    """Reserve a room slot (30s TTL) and mint a 10-minute LiveKit JWT."""
    check_rate_limit(
        request,
        "room_join",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    room_state: RoomStateManager = request.app.state.room_state
    if room_state.is_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot rejoin yet",
        )
    device_key = await require_active_device(db, auth.user.id, auth.device_id)
    avatar_recipe_str = _compact_avatar_recipe_json(
        payload.avatar_recipe if payload is not None else None
    )
    ch_id = channel.id
    max_occupants = channel.max_occupants
    scene_id = channel.scene_id
    current_key_epoch = channel.current_key_epoch
    ik_fingerprint = device_key.fingerprint_sha384
    user_id = auth.user.id
    device_id = auth.device_id
    display_name = auth.user.display_name
    user_role = auth.user.role
    # Release DB connection before in-memory lock / LiveKit RPCs.
    await db.close()

    cfg: Settings = request.app.state.settings
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service

    reserved = await room_state.reserve_slot(
        ch_id,
        user_id,
        max_occupants,
        ttl_s=DEFAULT_RESERVATION_TTL_S,
    )
    if not reserved:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Campfire Full ({max_occupants}/{max_occupants})",
        )

    room_name = build_room_name(ch_id)
    try:
        await lk_service.ensure_room_max_participants(room_name, max_occupants)
    except Exception as exc:
        logger.warning(
            "failed ensuring LiveKit room max_participants",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )

    try:
        token = lk_service.mint_join_token(
            channel_id=ch_id,
            user_id=user_id,
            device_id=device_id,
            display_name=display_name,
            ik_fingerprint=ik_fingerprint,
            role=user_role,
            avatar_recipe=avatar_recipe_str,
            seat_id="",
            toast_active=False,
            ttl_seconds=LIVEKIT_TOKEN_TTL_SECONDS,
        )
    except LiveKitNotConfiguredError as exc:
        await room_state.release_reservation(ch_id, user_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="LiveKit credentials are not configured",
        ) from exc

    snapshot = await room_state.snapshot(
        ch_id,
        max_occupants,
        scene_id=scene_id,
    )
    return JoinChannelResponse(
        livekit_url=cfg.livekit_public_url,
        token=token,
        room_name=room_name,
        expires_in_seconds=LIVEKIT_TOKEN_TTL_SECONDS,
        reservation_expires_in_seconds=int(DEFAULT_RESERVATION_TTL_S),
        current_key_epoch=current_key_epoch,
        room_snapshot=snapshot,
    )


@router.post("/leave", response_model=LeaveChannelResponse)
async def leave_channel(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> LeaveChannelResponse:
    """Explicitly release reservation, seat, and toast state when leaving a room."""
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    max_occupants = channel.max_occupants
    user_id = auth.user.id
    # Release DB connection before WS fan-out.
    await db.close()

    result = await room_state.mark_left(ch_id, user_id)
    if result.released_seat_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "seat_updated",
            {
                "channel_id": str(ch_id),
                "seat_id": result.released_seat_id,
                "user_id": None,
            },
        )
    if result.released_toast:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "toast_updated",
            {
                "channel_id": str(ch_id),
                "active": False,
                "actor_id": str(user_id),
                "expires_at": None,
            },
        )
    if result.removed:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "occupancy_update",
            {
                "channel_id": str(ch_id),
                "occupant_count": result.occupant_count,
                "max_occupants": max_occupants,
            },
        )

    return LeaveChannelResponse(
        left=True,
        released_seat_id=result.released_seat_id,
        released_toast=result.released_toast,
        occupant_count=result.occupant_count,
    )


@router.post("/seats/claim", response_model=ClaimSeatResponse)
async def claim_seat(
    channel_id: UUID,
    payload: ClaimSeatRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ClaimSeatResponse:
    """Atomically claim a manifest-validated seat inside a channel."""
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    scene_id = channel.scene_id or "forest_camp_v1"
    user_id = auth.user.id
    # Release DB connection before LiveKit RPC / WS fan-out.
    await db.close()

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    valid_seats = manifests.valid_seat_ids(scene_id)
    if not valid_seats:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"No seat manifest available for scene '{scene_id}'",
        )

    try:
        result = await room_state.claim_seat(
            ch_id,
            user_id,
            payload.seat_id,
            valid_seats,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    except SeatConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    room_name = build_room_name(ch_id)
    try:
        await lk_service.update_participant_attributes(
            room_name,
            str(user_id).lower(),
            {"seat_id": result.seat_id},
        )
    except Exception as exc:
        logger.warning(
            "failed updating LiveKit seat_id attribute",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )

    if result.previous_seat_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "seat_updated",
            {
                "channel_id": str(ch_id),
                "seat_id": result.previous_seat_id,
                "user_id": None,
            },
        )
    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "seat_updated",
        {
            "channel_id": str(ch_id),
            "seat_id": result.seat_id,
            "user_id": str(user_id),
        },
    )

    return ClaimSeatResponse(
        channel_id=ch_id,
        seat_id=result.seat_id,
        user_id=user_id,
        previous_seat_id=result.previous_seat_id,
    )


@router.post("/seats/release", response_model=ReleaseSeatResponse)
async def release_seat(
    channel_id: UUID,
    request: Request,
    payload: ReleaseSeatRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ReleaseSeatResponse:
    """Release the caller's currently held seat in a channel."""
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    # Release DB connection before LiveKit RPC / WS fan-out.
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    released = await room_state.release_seat(
        ch_id,
        user_id,
        payload.seat_id if payload is not None else None,
    )
    if released is not None:
        room_name = build_room_name(ch_id)
        try:
            await lk_service.update_participant_attributes(
                room_name,
                str(user_id).lower(),
                {"seat_id": ""},
            )
        except Exception as exc:
            logger.warning(
                "failed clearing LiveKit seat_id attribute",
                extra={"room_name": room_name, "error": type(exc).__name__},
            )
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "seat_updated",
            {
                "channel_id": str(ch_id),
                "seat_id": released,
                "user_id": None,
            },
        )

    return ReleaseSeatResponse(
        channel_id=ch_id,
        seat_id=released,
        released=released is not None,
    )


@router.post("/toast", response_model=ToastResponse)
async def set_toast(
    channel_id: UUID,
    payload: ToastRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ToastResponse:
    """Set or clear the authoritative room-wide Toast/Announce state."""
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    # Release DB connection before LiveKit RPC / WS fan-out.
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    expires_at: datetime | None = None
    if payload.active and payload.duration_seconds is not None:
        expires_at = datetime.now(UTC) + timedelta(seconds=payload.duration_seconds)

    result = await room_state.set_toast(
        ch_id,
        user_id,
        payload.active,
        expires_at=expires_at,
    )

    room_name = build_room_name(ch_id)
    if (
        result.previous_toast_user_id is not None
        and result.previous_toast_user_id != str(user_id).lower()
    ):
        try:
            await lk_service.update_participant_attributes(
                room_name,
                result.previous_toast_user_id,
                {"toast_active": "false"},
            )
        except Exception as exc:
            logger.warning(
                "failed clearing previous LiveKit toast_active attribute",
                extra={"room_name": room_name, "error": type(exc).__name__},
            )
    try:
        await lk_service.update_participant_attributes(
            room_name,
            str(user_id).lower(),
            {"toast_active": "true" if payload.active else "false"},
        )
    except Exception as exc:
        logger.warning(
            "failed updating LiveKit toast_active attribute",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )

    expires_iso = expires_at.isoformat() if expires_at is not None else None
    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "toast_updated",
        {
            "channel_id": str(ch_id),
            "active": payload.active,
            "actor_id": str(user_id),
            "expires_at": expires_iso,
        },
    )

    return ToastResponse(
        channel_id=ch_id,
        active=payload.active,
        actor_id=user_id,
        expires_at=expires_iso,
    )


@router.post("/moderation/kick", response_model=KickResponse)
async def kick_member(
    channel_id: UUID,
    payload: KickRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> KickResponse:
    """Execute the full kick/ban revocation sequence and emit ``cek_rotation_required``."""
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    target = await db.get(User, payload.target_user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found",
        )
    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot kick or ban yourself",
        )
    _check_moderation_hierarchy(auth.role, target.role, "ban" if payload.ban else "kick")

    reason_bytes: bytes | None = None
    if payload.reason_ciphertext is not None:
        reason_bytes = decode_b64_bytes(
            payload.reason_ciphertext,
            field_name="reason_ciphertext",
            min_len=1,
            max_len=_MAX_REASON_CIPHERTEXT_BYTES,
        )

    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    ch_id = channel.id
    ch_is_private = channel.is_private
    ch_current_epoch = channel.current_key_epoch
    ch_max_occupants = channel.max_occupants
    target_id = target.id
    room_name = build_room_name(ch_id)

    # 1. Revoke active sessions (and identity keys + ban flag on ban) & persist audit log first
    #    so DB connections are never held idle across LiveKit RPCs or WS fan-out.
    now = datetime.now(UTC)
    sess_res = await db.execute(
        update(Session)
        .where(Session.user_id == target_id, Session.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    sessions_revoked = int(sess_res.rowcount or 0)

    keys_revoked = 0
    rotation_channels: list[tuple[UUID, bool, int]] = [
        (ch_id, ch_is_private, ch_current_epoch)
    ]
    if payload.ban:
        target.is_banned = True
        target.status = "banned"
        key_res = await db.execute(
            update(UserIdentityKey)
            .where(
                UserIdentityKey.user_id == target_id,
                UserIdentityKey.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        keys_revoked = int(key_res.rowcount or 0)

        # Gather all channels accessible to target (public + private memberships) before removal.
        member_ch_ids_subq = select(ChannelMember.channel_id).where(
            ChannelMember.user_id == target_id
        )
        all_accessible = (
            await db.execute(
                select(Channel.id, Channel.is_private, Channel.current_key_epoch).where(
                    (Channel.is_private.is_(False)) | (Channel.id.in_(member_ch_ids_subq))
                )
            )
        ).all()
        seen_ids = {ch_id}
        for r_id, r_private, r_epoch in all_accessible:
            if r_id not in seen_ids:
                rotation_channels.append((r_id, r_private, r_epoch))
                seen_ids.add(r_id)

        await db.execute(delete(ChannelMember).where(ChannelMember.user_id == target_id))
    elif ch_is_private:
        # Remove kicked user from private channel allowlist so they don't keep access on re-login.
        await db.execute(
            delete(ChannelMember).where(
                ChannelMember.channel_id == ch_id,
                ChannelMember.user_id == target_id,
            )
        )

    # Flush membership deletions before loading post-removal member sets in one bulk query.
    await db.flush()
    private_rot_ids = [r_id for r_id, r_private, _ in rotation_channels if r_private]
    rot_member_map: dict[UUID, set[str]] = {cid: set() for cid in private_rot_ids}
    if private_rot_ids:
        m_rows = (
            await db.execute(
                select(ChannelMember.channel_id, ChannelMember.user_id).where(
                    ChannelMember.channel_id.in_(private_rot_ids)
                )
            )
        ).all()
        for cid, uid in m_rows:
            rot_member_map[cid].add(str(uid).lower())

    action = "ban" if payload.ban else "kick"
    db.add(
        ModerationLog(
            id=uuid4(),
            action=action,
            actor_id=auth.user.id,
            target_user_id=target_id,
            channel_id=ch_id,
            notes_encrypted=reason_bytes,
        )
    )
    await db.commit()
    # Release DB connection before external LiveKit RPCs and WS broadcasts.
    await db.close()

    if not payload.ban and not ch_is_private:
        # Record timed exclusion for non-ban kicks from public channels (default 900s).
        await room_state.record_kick_exclusion(ch_id, target_id)

    # 2. Remove participant from LiveKit SFU (best-effort if unconfigured/unreachable).
    try:
        await lk_service.remove_participant(room_name, str(target_id).lower())
    except Exception as exc:
        logger.warning(
            "failed removing participant from LiveKit",
            extra={
                "room_name": room_name,
                "target_user_id": str(target_id),
                "error": type(exc).__name__,
            },
        )

    # Release any authoritative room state held by the target.
    leave_result = await room_state.mark_left(ch_id, target_id)
    member_ids = rot_member_map[ch_id] if ch_is_private else None
    next_epoch = ch_current_epoch + 1

    # 3. Broadcast member_kicked + cek_rotation_required over App WS.
    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "member_kicked",
        {
            "channel_id": str(ch_id),
            "target_user_id": str(target_id),
            "banned": payload.ban,
        },
    )
    for r_id, r_private, r_epoch in rotation_channels:
        rot_member_ids = rot_member_map[r_id] if r_private else None
        await ws_hub.broadcast_channel(
            r_id,
            rot_member_ids,
            "cek_rotation_required",
            {
                "channel_id": str(r_id),
                "current_epoch": r_epoch,
                "next_epoch": r_epoch + 1,
                "reason": action,
                "excluded_user_id": str(target_id),
                "excluded_device_id": None,
            },
            exclude_user_id=target_id,
        )
    if leave_result.released_seat_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "seat_updated",
            {
                "channel_id": str(ch_id),
                "seat_id": leave_result.released_seat_id,
                "user_id": None,
            },
            exclude_user_id=target_id,
        )
    if leave_result.released_toast:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "toast_updated",
            {
                "channel_id": str(ch_id),
                "active": False,
                "actor_id": str(target_id),
                "expires_at": None,
            },
            exclude_user_id=target_id,
        )
    if leave_result.removed:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "occupancy_update",
            {
                "channel_id": str(ch_id),
                "occupant_count": leave_result.occupant_count,
                "max_occupants": ch_max_occupants,
            },
            exclude_user_id=target_id,
        )

    # 4. Close target's active App WebSocket connections.
    await ws_hub.disconnect_user(
        target_id,
        code=4403,
        reason="banned" if payload.ban else "kicked",
    )

    return KickResponse(
        channel_id=ch_id,
        target_user_id=target_id,
        banned=payload.ban,
        sessions_revoked=sessions_revoked,
        keys_revoked=keys_revoked,
        current_key_epoch=ch_current_epoch,
        next_key_epoch=next_epoch,
    )


@router.post("/moderation/mute", response_model=MuteResponse)
async def mute_member(
    channel_id: UUID,
    payload: MuteRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MuteResponse:
    """Server-arbitrated LiveKit track mute/unmute with moderation audit log."""
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    target = await db.get(User, payload.target_user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found",
        )
    if target.id != auth.user.id:
        _check_moderation_hierarchy(auth.role, target.role, "mute" if payload.muted else "unmute")

    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    ch_id = channel.id
    target_id = target.id
    member_ids = await get_channel_member_ids(db, channel)

    db.add(
        ModerationLog(
            id=uuid4(),
            action="mute" if payload.muted else "unmute",
            actor_id=auth.user.id,
            target_user_id=target_id,
            channel_id=ch_id,
        )
    )
    await db.commit()
    # Release DB connection before LiveKit RPC / WS fan-out.
    await db.close()

    room_name = build_room_name(ch_id)
    muted_track_sids: list[str] = []
    try:
        muted_track_sids = await lk_service.mute_published_track(
            room_name,
            str(target_id).lower(),
            payload.track_sid,
            payload.muted,
        )
    except Exception as exc:
        logger.warning(
            "failed muting LiveKit track",
            extra={
                "room_name": room_name,
                "target_user_id": str(target_id),
                "error": type(exc).__name__,
            },
        )

    await room_state.set_muted(ch_id, target_id, payload.muted)

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "member_muted",
        {
            "channel_id": str(ch_id),
            "target_user_id": str(target_id),
            "muted": payload.muted,
        },
    )

    return MuteResponse(
        channel_id=ch_id,
        target_user_id=target_id,
        muted=payload.muted,
        muted_track_sids=muted_track_sids,
    )

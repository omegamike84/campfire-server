"""Campfire room join/leave, authoritative seats, Toast override, and moderation endpoints."""

from __future__ import annotations

import asyncio
import json
import logging
import math
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    AccountClaimToken,
    Channel,
    ChannelMember,
    CustomJukeboxTrack,
    DmParticipant,
    DmThread,
    FederatedPeer,
    Friendship,
    HearthSpark,
    ModerationLog,
    PushSubscription,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
    format_user_handle,
)
from campfire_server.federation.service import (
    get_active_guest_grant,
    revoke_guest_channel_grant,
    revoke_guest_grants_matching,
)
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    BOOTH_KEY_SIG_DOMAIN,
    HYBRID_KEM_CT_LEN,
    HYBRID_SIG_LEN,
    TABLE_SLICE_SIG_DOMAIN,
    TABLE_STATE_SIG_DOMAIN,
    build_booth_key_aad,
    build_table_slice_aad,
    build_table_state_aad,
    sig_verify_async,
)
from campfire_server.rooms.dm_calls import DmCallManager
from campfire_server.rooms.livekit_service import (
    LIVEKIT_TOKEN_TTL_SECONDS,
    LiveKitNotConfiguredError,
    LiveKitServiceProtocol,
    build_room_name,
)
from campfire_server.rooms.manifests import RoomManifestRegistry
from campfire_server.rooms.state import (
    DEFAULT_RESERVATION_TTL_S,
    MAX_BARD_QUEUE_ITEMS,
    MAX_BOOTH_ENVELOPES_PER_BATCH,
    MAX_TABLE_ENVELOPE_BYTES,
    MAX_TABLE_SEATS,
    MAX_TABLE_WRAPPED_SLICE_BYTES,
    BardItemNotFoundError,
    BardQueueFullError,
    BoothEnvelopeConflictError,
    BoothEpochMismatchError,
    BoothKeyEnvelopeRecord,
    BoothNotInError,
    CoWatchConflictError,
    CoWatchNotActiveError,
    NotBoothLeaderError,
    NotInRoomError,
    NotJoinedError,
    RecipientNotInBoothError,
    RoomStateManager,
    SeatConflictError,
    StreamLimitError,
    StreamNotActiveError,
    SurfaceConflictError,
    TableAlreadyOpenError,
    TableEnvelopeRecord,
    TableEpochMismatchError,
    TableFullError,
    TableNotOpenError,
    TableNotSeatedError,
    TableRecipientNotSeatedError,
    TableSeatConflictError,
    TableSeqConflictError,
    TableSliceConflictError,
    TableSliceRecord,
)
from campfire_server.routers.avatars import AvatarRecipe
from campfire_server.routers.channels import ensure_channel_access, require_active_device
from campfire_server.routers.friends import ensure_dm_not_blocked
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    check_moderation_hierarchy,
    ensure_not_bot,
    ensure_not_guest,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_db,
    invalidate_auth_cache,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/channels/{channel_id}", tags=["rooms"])

logger = logging.getLogger("campfire_server.routers.rooms")

_MAX_COMPACT_AVATAR_RECIPE_BYTES = 2048
_MAX_REASON_CIPHERTEXT_BYTES = 4096
_BOOTH_RANGE_TOLERANCE_M = 1.5
_MIN_WRAPPED_BOOTH_KEY_BYTES = 28
_MAX_WRAPPED_BOOTH_KEY_BYTES = 256
_BOOTH_SIG_VERIFY_CONCURRENCY = 4

PostureType = Literal["open", "listening", "heads_down"]

StreamType = Literal["screen", "webcam"]
StreamPreset = Literal["720p30", "1080p60"]

DEFAULT_MAX_STREAM_BITRATE_KBPS = 6000
DEFAULT_MAX_CONCURRENT_STREAMS = 4
_PRESET_TARGET_BITRATE_KBPS: dict[str, int] = {
    "720p30": 2500,
    "1080p60": 6000,
}
_HD60_MIN_SERVER_BITRATE_KBPS = 4000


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
    relay_only: bool = False
    relay_ice_servers: list[dict[str, Any]] = Field(default_factory=list)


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


class StartStreamRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    stream_type: StreamType = "screen"
    preset: StreamPreset = "720p30"
    has_audio: bool = False
    surface_id: Annotated[str, Field(min_length=1, max_length=64)] | None = None


class StartStreamResponse(BaseModel):
    channel_id: UUID
    user_id: UUID
    stream_type: StreamType
    preset: StreamPreset
    effective_preset: StreamPreset
    max_bitrate_kbps: int
    has_audio: bool
    surface_id: str | None = None
    started_at: str


class StopStreamResponse(BaseModel):
    channel_id: UUID
    stopped: bool
    released_surface_id: str | None = None


class BindSurfaceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    broadcaster_user_id: UUID | None = None


class BindSurfaceResponse(BaseModel):
    channel_id: UUID
    surface_id: str
    user_id: UUID
    previous_user_id: UUID | None = None
    previous_surface_id: str | None = None


class UnbindSurfaceResponse(BaseModel):
    channel_id: UUID
    surface_id: str
    unbound: bool
    previous_user_id: UUID | None = None


class EnterBoothRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    position: list[float] | None = None


class LeaveBoothRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")


class BoothTransitionResponse(BaseModel):
    channel_id: UUID
    booth_id: str
    booth_epoch: int
    occupant_ids: list[str]
    key_leader_user_id: str | None = None
    exited_booth: dict[str, Any] | None = None


class LeaveBoothResponse(BaseModel):
    channel_id: UUID
    left: bool
    booth_id: str | None = None
    booth_epoch: int | None = None


class BoothKeyEnvelopeItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient_device_id: UUID
    kem_ciphertext: str
    wrapped_booth_key: str
    sender_sig: str


class UploadBoothEnvelopesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    booth_epoch: Annotated[int, Field(ge=1)]
    sender_device_id: UUID
    envelopes: Annotated[
        list[BoothKeyEnvelopeItem],
        Field(min_length=1, max_length=MAX_BOOTH_ENVELOPES_PER_BATCH),
    ]


class UploadBoothEnvelopesResponse(BaseModel):
    channel_id: UUID
    booth_id: str
    booth_epoch: int
    stored_count: int


class BoothKeyEnvelopePublic(BaseModel):
    channel_id: UUID
    booth_id: str
    booth_epoch: int
    sender_user_id: UUID
    sender_device_id: UUID
    sender_ik_sig_pub: str
    recipient_device_id: UUID
    kem_ciphertext: str
    wrapped_booth_key: str
    sender_sig: str
    created_at: datetime


class SetPostureRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    posture: PostureType


class PostureResponse(BaseModel):
    channel_id: UUID
    user_id: UUID
    posture: PostureType


_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_SURFACE_ID_RE = re.compile(r"^[A-Za-z0-9._-]+$")
_FORBIDDEN_MEDIA_URL_RE = re.compile(
    r"(?:https?://|rtsp://|rtmp://|file://|youtube|youtu\.be|spotify)",
    re.IGNORECASE,
)

BardSourceKind = Literal["jukebox", "local_stream"]
BardTransportAction = Literal[
    "enable",
    "disable",
    "play",
    "pause",
    "seek",
    "next",
    "prev",
    "clear",
    "claim_aux",
]
CoWatchTransportAction = Literal["start", "stop", "play", "pause", "seek"]
CoWatchHandoffAction = Literal["offer", "accept", "decline", "cancel"]


class MediaSyncResponse(BaseModel):
    channel_id: str
    bard: dict[str, Any]
    cowatch: dict[str, Any]


class BardEnqueueRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    source_kind: BardSourceKind
    jukebox_track_id: UUID | None = None
    title_ciphertext: str | None = Field(default=None, max_length=1024)
    duration_ms: int = Field(default=0, ge=0, le=43200000)

    @field_validator("title_ciphertext")
    @classmethod
    def _reject_control_chars_title(cls, value: str | None) -> str | None:
        if value is not None and _CONTROL_CHARS_RE.search(value):
            raise ValueError("title_ciphertext must not contain control characters")
        return value


class BardStateResponse(BaseModel):
    channel_id: str
    bard: dict[str, Any]


class BardTransportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: BardTransportAction
    position_ms: int | None = Field(default=None, ge=0, le=43200000)
    queue_index: int | None = Field(default=None, ge=0, lt=MAX_BARD_QUEUE_ITEMS)


class CoWatchTransportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: CoWatchTransportAction
    surface_id: str | None = Field(default="Screen_main", min_length=1, max_length=64)
    position_ms: int | None = Field(default=None, ge=0, le=86400000)
    playback_rate: float | None = Field(default=None, ge=0.25, le=2.0)
    requested_bitrate_kbps: int | None = Field(default=None, ge=250, le=20000)

    @field_validator("surface_id")
    @classmethod
    def _validate_surface_id(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if _CONTROL_CHARS_RE.search(value) or not _SURFACE_ID_RE.fullmatch(value):
            raise ValueError("surface_id contains invalid characters")
        return value


class CoWatchHandoffRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: CoWatchHandoffAction
    target_user_id: UUID | None = None


class CoWatchStateResponse(BaseModel):
    channel_id: str
    cowatch: dict[str, Any]


async def _load_server_max_bitrate_kbps(db: AsyncSession) -> int:
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.max_stream_bitrate_kbps:
        return DEFAULT_MAX_STREAM_BITRATE_KBPS
    return max(250, int(server_cfg.max_stream_bitrate_kbps))


async def _hydrate_snapshot_activities(
    db: AsyncSession,
    ws_hub: AppWsHub | None,
    viewer_user_id: UUID,
    snapshot: dict[str, Any],
) -> None:
    """Attach visibility-scoped ephemeral Steam/game activities onto snapshot occupants."""
    occupants = snapshot.get("occupants")
    if not occupants:
        return
    if ws_hub is None or not any(
        ws_hub.get_activity(occ.get("user_id", "")) is not None for occ in occupants
    ):
        for occ in occupants:
            if occ.get("user_id"):
                occ["activity"] = None
        return
    occ_uuids: list[UUID] = []
    for occ in occupants:
        raw_uid = occ.get("user_id")
        if not raw_uid:
            continue
        try:
            occ_uuids.append(UUID(str(raw_uid)))
        except ValueError:
            continue
    friend_ids: set[str] = set()
    blocked_ids: set[str] = set()
    if occ_uuids:
        rel_rows = (
            await db.execute(
                select(
                    Friendship.user_id,
                    Friendship.peer_user_id,
                    Friendship.status,
                ).where(
                    Friendship.status.in_(("accepted", "blocked")),
                    or_(
                        Friendship.user_id == viewer_user_id,
                        Friendship.peer_user_id == viewer_user_id,
                    ),
                )
            )
        ).all()
        for uid, pid, f_status in rel_rows:
            other = pid if uid == viewer_user_id else uid
            if other is None:
                continue
            okey = str(other).lower()
            if f_status == "blocked":
                blocked_ids.add(okey)
            elif f_status == "accepted":
                friend_ids.add(okey)
    for occ in occupants:
        raw_uid = str(occ.get("user_id", "")).lower()
        if not raw_uid:
            continue
        occ["activity"] = ws_hub.get_activity_for_viewer(
            raw_uid,
            viewer_user_id,
            is_friend=(raw_uid in friend_ids),
            is_blocked=(raw_uid in blocked_ids),
        )


async def get_channel_member_ids(db: AsyncSession, channel: Channel) -> set[str] | None:
    """Return member user ID strings for private/DM channels, or ``None`` for public channels."""
    if not channel.is_private and channel.type != "dm":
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


async def _ensure_room_channel_access(
    db: AsyncSession,
    channel_id: UUID,
    auth: AuthContext,
) -> Channel:
    """Resolve room channel, supporting DM remote guests with active grant + DmParticipant."""
    ch = await db.get(Channel, channel_id)
    if ch is not None and ch.type == "dm":
        if auth.user.is_bot:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bots cannot access direct message channels",
            )
        is_guest = bool(auth.role == "guest" or auth.user.is_remote)
        if is_guest and auth.scoped_channel_id is not None and ch.id != auth.scoped_channel_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="passport_channel_scope_mismatch",
            )
        dm_part = await db.get(DmParticipant, (ch.id, auth.user.id))
        if dm_part is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not a participant in this DM thread",
            )
        if is_guest:
            grant = await get_active_guest_grant(db, auth.user.id, ch.id)
            if grant is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Active guest grant required for federated DM call",
                )
        await ensure_dm_not_blocked(db, ch, auth.user.id)
        return ch
    return await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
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
    ensure_not_bot(auth, "Bots cannot join live media rooms")
    await acheck_rate_limit(
        request,
        "room_join",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    is_dm_call = channel.type == "dm"
    dm_max_occupants = channel.max_occupants
    auto_accepted_call = None
    auto_accepted_prev = None
    auto_accept_local_ids: list[UUID] = []
    auto_accept_remote_domain = ""
    auto_accept_remote_to = ""
    auto_accept_caller_handle = ""
    auto_accept_is_remote_hosted = False
    should_auto_accept = False
    if is_dm_call:
        dm_thread = await db.get(DmThread, channel.id)
        if dm_thread is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="DM thread not found",
            )
        dm_calls_mgr: DmCallManager | None = getattr(request.app.state, "dm_calls", None)
        active_call = await dm_calls_mgr.aget_call(channel.id) if dm_calls_mgr is not None else None
        if active_call is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active or ringing call on this DM channel",
            )
        if auth.user.id not in (active_call.accepted_user_ids | active_call.ringing_user_ids):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not invited to this DM call",
            )
        should_auto_accept = (
            auth.user.id in active_call.ringing_user_ids and dm_calls_mgr is not None
        )
        dm_max_occupants = min(int(channel.max_occupants), 16) if dm_thread.is_group else 2
    if channel.type == "text":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Cannot join a text channel",
        )
    room_state: RoomStateManager = request.app.state.room_state
    if await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot rejoin yet",
        )
    device_key = await require_active_device(db, auth.user.id, auth.device_id)
    is_guest = bool(auth.role == "guest" or auth.user.is_remote)
    home_domain = auth.user.home_domain.strip().lower()
    relay_only = False
    relay_ice_servers: list[dict[str, Any]] = []
    if is_dm_call and not is_guest and active_call is not None and active_call.is_federated:
        cfg_dm: Settings = request.app.state.settings
        local_dom = cfg_dm.home_domain.strip().lower()
        if active_call.host_domain and active_call.host_domain != local_dom:
            remote_dom = active_call.host_domain.strip().lower()
        else:
            dm_remote_rows = (
                await db.execute(
                    select(User.home_domain)
                    .join(DmParticipant, DmParticipant.user_id == User.id)
                    .where(
                        DmParticipant.dm_thread_id == channel.id,
                        User.is_remote.is_(True),
                        User.id != auth.user.id,
                    )
                    .limit(1)
                )
            ).scalars().all()
            remote_dom = dm_remote_rows[0].strip().lower() if dm_remote_rows else ""
        if remote_dom:
            peer_dm = await db.get(FederatedPeer, remote_dom)
            if peer_dm is None or peer_dm.status != "peered":
                from campfire_server.routers.dm_calls import _build_turn_only_ice_servers

                turn_entries = _build_turn_only_ice_servers(cfg_dm, auth.user.id)
                if not turn_entries:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="relayed_calls_require_turn_relay",
                    )
                relay_only = True
                relay_ice_servers = [entry.model_dump() for entry in turn_entries]
    guest_allow_stream = False
    peer_max_guests: int | None = None
    peer_guest_uuid_set: set[str] = set()
    if is_guest:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required; call guest/enter first",
            )
        peer = await db.get(FederatedPeer, home_domain)
        if peer is None or peer.status != "peered":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Peer server is no longer trusted",
            )
        if is_dm_call:
            guest_allow_stream = True
        else:
            guest_allow_stream = bool(peer.allow_stream_broadcast)
            peer_max_guests = int(peer.max_concurrent_guests)
            peer_guest_rows = (
                await db.execute(
                    select(User.id).where(
                        User.is_remote.is_(True),
                        User.home_domain == home_domain,
                    )
                )
            ).scalars().all()
            peer_guest_uuid_set = {str(uid).lower() for uid in peer_guest_rows}
    avatar_recipe_str = _compact_avatar_recipe_json(
        payload.avatar_recipe if payload is not None else None
    )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    channel_type = channel.type
    max_occupants = dm_max_occupants if is_dm_call else channel.max_occupants
    scene_id = channel.scene_id
    scene_source = channel.scene_source or "builtin"
    scene_sha384 = channel.scene_sha384
    workshop_id = channel.workshop_id
    current_key_epoch = channel.current_key_epoch
    ik_fingerprint = device_key.fingerprint_sha384
    user_id = auth.user.id
    device_id = auth.device_id
    display_name = auth.user.display_name
    user_role = auth.user.role
    if should_auto_accept and dm_calls_mgr is not None and active_call is not None:
        from campfire_server.db.models import effective_username

        cfg_local: Settings = request.app.state.settings
        local_domain = cfg_local.home_domain.strip().lower()
        dm_members = (
            await db.execute(
                select(User)
                .join(DmParticipant, DmParticipant.user_id == User.id)
                .where(DmParticipant.dm_thread_id == ch_id)
            )
        ).scalars().all()
        auto_accept_local_ids = [m.id for m in dm_members if not m.is_remote]
        auto_accept_caller_handle = format_user_handle(auth.user)
        other_remote = next((m for m in dm_members if m.is_remote and m.id != user_id), None)
        if active_call.is_federated and not auth.user.is_remote:
            auto_accept_is_remote_hosted = active_call.host_domain != local_domain
            if auto_accept_is_remote_hosted:
                auto_accept_remote_domain = active_call.host_domain
            elif other_remote is not None:
                auto_accept_remote_domain = other_remote.home_domain.strip().lower()
            if other_remote is not None:
                auto_accept_remote_to = effective_username(other_remote).lower()
        auto_accepted_call, auto_accepted_prev = await dm_calls_mgr.accept_call_with_prev(
            ch_id, user_id, call_id=active_call.call_id
        )
    # Release DB connection before in-memory lock / LiveKit RPCs.
    await db.close()

    cfg: Settings = request.app.state.settings
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    if auto_accepted_call is not None and auto_accepted_prev is not None:
        from campfire_server.rooms.dm_calls import DmCallManager as _DmCallMgr
        from campfire_server.routers.dm_calls import send_federated_dm_call_signal

        if auto_accept_remote_domain:
            session_factory = getattr(request.app.state, "db_session_factory", None)
            s2s_err_status: int | None = None
            s2s_err_detail = "Failed relaying federated DM call accept"
            if session_factory is None:
                if auto_accept_is_remote_hosted:
                    s2s_err_status = status.HTTP_503_SERVICE_UNAVAILABLE
                    s2s_err_detail = "Database session factory unavailable"
            else:
                try:
                    async with session_factory() as s2s_db:
                        resp = await send_federated_dm_call_signal(
                            request.app.state,
                            s2s_db,
                            target_domain=auto_accept_remote_domain,
                            payload={
                                "action": "accept",
                                "dm_id": str(ch_id),
                                "call_id": str(auto_accepted_call.call_id),
                                "call_type": auto_accepted_call.call_type,
                                "from_handle": auto_accept_caller_handle,
                                "to_username": auto_accept_remote_to,
                                "host_domain": auto_accepted_call.host_domain,
                                "host_api_base_url": auto_accepted_call.host_api_base_url,
                            },
                        )
                    if not (200 <= resp.status_code < 300):
                        s2s_err_status = (
                            resp.status_code
                            if resp.status_code in (404, 409)
                            else status.HTTP_502_BAD_GATEWAY
                        )
                        s2s_err_detail = (
                            f"Remote host rejected call accept (HTTP {resp.status_code})"
                        )
                except Exception as exc:
                    logger.warning(
                        "failed relaying auto-accepted federated DM call",
                        extra={"dm_id": str(ch_id), "error": type(exc).__name__},
                    )
                    if auto_accept_is_remote_hosted:
                        s2s_err_status = status.HTTP_502_BAD_GATEWAY
                        s2s_err_detail = (
                            f"Failed contacting remote call host: {type(exc).__name__}"
                        )
            if auto_accept_is_remote_hosted and s2s_err_status is not None:
                dm_calls_rb: DmCallManager | None = getattr(request.app.state, "dm_calls", None)
                if dm_calls_rb is not None:
                    await dm_calls_rb.revert_accept(ch_id, user_id, prev=auto_accepted_prev)
                raise HTTPException(status_code=s2s_err_status, detail=s2s_err_detail)

        if auto_accept_local_ids:
            await ws_hub.send_to_users(
                auto_accept_local_ids,
                "dm_call_accept",
                {
                    **_DmCallMgr.to_public_dict(auto_accepted_call),
                    "actor_id": str(user_id),
                },
            )

    if is_guest and peer_max_guests is not None:
        import asyncio as _asyncio

        guest_cap_lock = getattr(request.app.state, "peer_guest_join_lock", None)
        if guest_cap_lock is None:
            guest_cap_lock = _asyncio.Lock()
            request.app.state.peer_guest_join_lock = guest_cap_lock
        async with guest_cap_lock:
            active_across_all = await room_state.aall_active_occupant_ids()
            user_key = str(user_id).lower()
            if user_key not in active_across_all:
                active_peer_guests = active_across_all & peer_guest_uuid_set
                if len(active_peer_guests) >= peer_max_guests:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="peer_guest_limit_reached",
                    )
            reserved = await room_state.reserve_slot(
                ch_id,
                user_id,
                max_occupants,
                ttl_s=DEFAULT_RESERVATION_TTL_S,
                display_name=display_name,
            )
    else:
        reserved = await room_state.reserve_slot(
            ch_id,
            user_id,
            max_occupants,
            ttl_s=DEFAULT_RESERVATION_TTL_S,
            display_name=display_name,
        )
    await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)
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
            home_domain=home_domain,
            is_guest=is_guest,
            allow_stream_broadcast=guest_allow_stream if is_guest else True,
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
    snapshot["scene_source"] = scene_source
    snapshot["scene_sha384"] = scene_sha384
    snapshot["workshop_id"] = workshop_id
    from campfire_server.routers.portals_party import load_channel_portals_with_warmth

    snapshot["portals"] = await load_channel_portals_with_warmth(db, request.app.state, channel)
    await _hydrate_snapshot_activities(db, ws_hub, user_id, snapshot)
    if channel_type in ("campfire", "video"):
        session_factory = getattr(request.app.state, "db_session_factory", None)
        if session_factory is not None:
            from campfire_server.routers.hearth import evaluate_campfire_lit_trigger
            from campfire_server.routers.traces import (
                EMBER_DELTA_ROOM_JOIN,
                apply_channel_ember_bump,
                emit_ember_warmth_updated,
            )

            await db.close()
            ember_res: tuple[float, str, bool] | None = None
            async with session_factory() as ember_db:
                ember_res = await apply_channel_ember_bump(
                    ember_db, ch_id, EMBER_DELTA_ROOM_JOIN
                )
                if ember_res is not None:
                    await ember_db.commit()
            if ember_res is not None and ember_res[2]:
                await emit_ember_warmth_updated(
                    ws_hub,
                    ch_id,
                    member_ids,
                    ember_res[0],
                    ember_res[1],
                )

            effective_count = len(await room_state.aoccupant_ids(ch_id))
            if effective_count >= 2:
                await evaluate_campfire_lit_trigger(
                    request.app.state,
                    session_factory,
                    channel_id=ch_id,
                    occupant_count=effective_count,
                    actor_user_id=user_id,
                )
    return JoinChannelResponse(
        livekit_url=cfg.livekit_public_url,
        token=token,
        room_name=room_name,
        expires_in_seconds=LIVEKIT_TOKEN_TTL_SECONDS,
        reservation_expires_in_seconds=int(DEFAULT_RESERVATION_TTL_S),
        current_key_epoch=current_key_epoch,
        room_snapshot=snapshot,
        relay_only=relay_only,
        relay_ice_servers=relay_ice_servers,
    )


@router.post("/leave", response_model=LeaveChannelResponse)
async def leave_channel(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> LeaveChannelResponse:
    """Explicitly release reservation, seat, toast, stream, and surface state on leave."""
    ensure_not_bot(auth, "Bots cannot access live media room controls")
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    ch_type = channel.type
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    max_occupants = channel.max_occupants
    user_id = auth.user.id
    is_guest = bool(auth.role == "guest" or auth.user.is_remote)
    guest_had_grant = False
    guest_epoch = int(channel.current_key_epoch)
    guest_handle = format_user_handle(auth.user) if is_guest else ""
    guest_domain = auth.user.home_domain.lower() if is_guest else ""
    if is_guest:
        guest_had_grant, guest_epoch = await revoke_guest_channel_grant(
            db, user_id=user_id, channel=channel, reason="guest_left"
        )
        await db.commit()
    # Release DB connection before WS fan-out.
    await db.close()

    if is_guest:
        ws_hub.revoke_guest_channel(user_id, ch_id)
        if guest_had_grant:
            await ws_hub.broadcast_channel(
                ch_id,
                member_ids,
                "guest_left",
                {
                    "channel_id": str(ch_id),
                    "user_id": str(user_id),
                    "handle": guest_handle,
                    "home_domain": guest_domain,
                },
            )
            await ws_hub.broadcast_channel(
                ch_id,
                member_ids,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": guest_epoch,
                    "next_epoch": guest_epoch + 1,
                    "reason": "guest_left",
                    "excluded_user_id": str(user_id),
                    "excluded_device_id": None,
                },
                exclude_user_id=user_id,
            )

    result = await room_state.mark_left(ch_id, user_id)
    if result.released_surface_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_unbound",
            {
                "channel_id": str(ch_id),
                "surface_id": result.released_surface_id,
                "user_id": str(user_id),
            },
        )
    if result.stopped_stream:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_stopped",
            {
                "channel_id": str(ch_id),
                "user_id": str(user_id),
                "released_surface_id": result.released_surface_id,
            },
        )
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
    if result.exited_booth is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "booth_state_changed",
            result.exited_booth,
        )
    for table_summary in result.tables_updated:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "table_session_updated",
            {
                "channel_id": str(ch_id),
                "table": table_summary,
                "actor_user_id": str(user_id),
            },
        )
    if result.bard_updated is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "bard_state_updated",
            {
                "channel_id": str(ch_id),
                "bard": result.bard_updated,
                "actor_user_id": str(user_id),
            },
        )
    if result.cowatch_updated is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "cowatch_state_updated",
            {
                "channel_id": str(ch_id),
                "cowatch": result.cowatch_updated,
                "actor_user_id": str(user_id),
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
                "occupants": await room_state.aoccupant_summaries(ch_id),
            },
        )
    if ch_type == "dm" and result.occupant_count == 0:
        dm_calls_mgr: DmCallManager | None = getattr(request.app.state, "dm_calls", None)
        if dm_calls_mgr is not None:
            active_call = await dm_calls_mgr.aget_call(ch_id)
            if active_call is not None and active_call.status != "ringing":
                ended_call = await dm_calls_mgr.force_end_call(ch_id)
                if ended_call is not None:
                    from campfire_server.routers.dm_calls import cleanup_ended_dm_call

                    session_factory = getattr(request.app.state, "db_session_factory", None)
                    local_ids = (
                        [UUID(uid) for uid in member_ids] if member_ids is not None else [user_id]
                    )
                    await cleanup_ended_dm_call(
                        request.app.state,
                        session_factory,
                        ended_call,
                        local_user_ids=local_ids,
                        reason="empty",
                        notify_remote=False,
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
    ensure_not_bot(auth, "Bots cannot claim room seats")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Seats are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to claim a seat",
        )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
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
    if await room_state.ais_kicked_excluded(ch_id, user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot claim a seat yet",
        )

    try:
        result = await room_state.claim_seat(
            ch_id,
            user_id,
            payload.seat_id,
            valid_seats,
        )
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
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
    ensure_not_bot(auth, "Bots cannot release room seats")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Seats are only supported in campfire channels",
        )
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
    ensure_not_bot(auth, "Bots cannot trigger room toast announcements")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Toast is only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required for toast",
        )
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
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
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
    check_moderation_hierarchy(auth.role, target.role, "ban" if payload.ban else "kick")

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
    ch_type = channel.type
    ch_is_private = channel.is_private
    ch_current_epoch = channel.current_key_epoch
    ch_max_occupants = channel.max_occupants
    target_id = target.id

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
    rotation_channels: list[tuple[UUID, bool, int, str, int]] = [
        (ch_id, ch_is_private, ch_current_epoch, ch_type, ch_max_occupants)
    ]
    if payload.ban:
        target.is_banned = True
        # Preserve status='pending_claim' when credentials are not yet set to satisfy
        # the users CHECK constraints (password_hash/recovery_* required unless pending_claim).
        has_credentials = (
            target.password_hash is not None
            and target.recovery_salt is not None
            and target.recovery_auth_hash is not None
        )
        if has_credentials or target.is_remote or target.is_bot:
            target.status = "banned"
        else:
            await db.execute(
                update(AccountClaimToken)
                .where(
                    AccountClaimToken.user_id == target_id,
                    AccountClaimToken.used_at.is_(None),
                )
                .values(used_at=now)
            )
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
                select(
                    Channel.id,
                    Channel.is_private,
                    Channel.current_key_epoch,
                    Channel.type,
                    Channel.max_occupants,
                ).where(
                    (Channel.is_private.is_(False)) | (Channel.id.in_(member_ch_ids_subq))
                )
            )
        ).all()
        seen_ids = {ch_id}
        for r_id, r_private, r_epoch, r_type, r_max_occ in all_accessible:
            if r_id not in seen_ids:
                rotation_channels.append((r_id, r_private, r_epoch, r_type, r_max_occ))
                seen_ids.add(r_id)

        await db.execute(delete(ChannelMember).where(ChannelMember.user_id == target_id))
        await db.execute(delete(HearthSpark).where(HearthSpark.user_id == target_id))
        await db.execute(delete(PushSubscription).where(PushSubscription.user_id == target_id))
    elif ch_is_private:
        # Remove kicked user from private channel allowlist so they don't keep access on re-login.
        await db.execute(
            delete(ChannelMember).where(
                ChannelMember.channel_id == ch_id,
                ChannelMember.user_id == target_id,
            )
        )
    target_is_guest = bool(target.is_remote or target.role == "guest")
    if target_is_guest:
        if payload.ban:
            guest_plan = await revoke_guest_grants_matching(
                db,
                user_id=target_id,
                revoke_sessions=True,
                revoke_identity_keys=True,
            )
            seen_rot = {r_id for r_id, *_ in rotation_channels}
            for g_ch_id, _ in guest_plan.affected_channels:
                if g_ch_id not in seen_rot:
                    g_ch = await db.get(Channel, g_ch_id)
                    if g_ch is not None:
                        rotation_channels.append(
                            (
                                g_ch.id,
                                g_ch.is_private,
                                g_ch.current_key_epoch,
                                g_ch.type,
                                g_ch.max_occupants,
                            )
                        )
                        seen_rot.add(g_ch.id)
        else:
            await revoke_guest_channel_grant(
                db,
                user_id=target_id,
                channel=channel,
                reason="guest_kicked",
            )

    await db.execute(
        update(Channel)
        .where(Channel.id.in_([r_id for r_id, *_ in rotation_channels]))
        .values(cek_rotation_pending=True)
    )

    # Flush membership deletions before loading post-removal member sets in one bulk query.
    await db.flush()
    private_rot_ids = [r_id for r_id, r_private, *_ in rotation_channels if r_private]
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

    member_ids = rot_member_map[ch_id] if ch_is_private else None
    next_epoch = ch_current_epoch + 1

    # 2. Remove participant from LiveKit SFU & release room state.
    #    On global ban, evict across ALL video/campfire channels (mirroring admin.py:ban_user).
    eviction_channels = (
        [
            (r_id, r_private, r_max_occ)
            for r_id, r_private, _, r_type, r_max_occ in rotation_channels
            if r_id == ch_id or r_type in ("video", "campfire")
        ]
        if payload.ban
        else [(ch_id, ch_is_private, ch_max_occupants)]
    )
    leave_results: dict[UUID, tuple[bool, set[str] | None, int, Any]] = {}
    for ev_id, ev_private, ev_max_occ in eviction_channels:
        ev_room_name = build_room_name(ev_id)
        try:
            await lk_service.remove_participant(ev_room_name, str(target_id).lower())
        except Exception as exc:
            logger.warning(
                "failed removing participant from LiveKit",
                extra={
                    "room_name": ev_room_name,
                    "target_user_id": str(target_id),
                    "error": type(exc).__name__,
                },
            )
        ev_leave = await room_state.mark_left(ev_id, target_id)
        ev_members = rot_member_map[ev_id] if ev_private else None
        leave_results[ev_id] = (ev_private, ev_members, ev_max_occ, ev_leave)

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
    for r_id, r_private, r_epoch, _, _ in rotation_channels:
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
    for ev_id, (_, ev_members, ev_max_occ, ev_leave) in leave_results.items():
        if ev_leave.released_surface_id is not None:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "stream_surface_unbound",
                {
                    "channel_id": str(ev_id),
                    "surface_id": ev_leave.released_surface_id,
                    "user_id": str(target_id),
                },
                exclude_user_id=target_id,
            )
        if ev_leave.stopped_stream:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "stream_stopped",
                {
                    "channel_id": str(ev_id),
                    "user_id": str(target_id),
                    "released_surface_id": ev_leave.released_surface_id,
                },
                exclude_user_id=target_id,
            )
        if ev_leave.released_seat_id is not None:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "seat_updated",
                {
                    "channel_id": str(ev_id),
                    "seat_id": ev_leave.released_seat_id,
                    "user_id": None,
                },
                exclude_user_id=target_id,
            )
        if ev_leave.exited_booth is not None:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "booth_state_changed",
                ev_leave.exited_booth,
                exclude_user_id=target_id,
            )
        for table_summary in ev_leave.tables_updated:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "table_session_updated",
                {
                    "channel_id": str(ev_id),
                    "table": table_summary,
                    "actor_user_id": str(target_id),
                },
                exclude_user_id=target_id,
            )
        if ev_leave.bard_updated is not None:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "bard_state_updated",
                {
                    "channel_id": str(ev_id),
                    "bard": ev_leave.bard_updated,
                    "actor_user_id": str(target_id),
                },
                exclude_user_id=target_id,
            )
        if ev_leave.cowatch_updated is not None:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "cowatch_state_updated",
                {
                    "channel_id": str(ev_id),
                    "cowatch": ev_leave.cowatch_updated,
                    "actor_user_id": str(target_id),
                },
                exclude_user_id=target_id,
            )
        if ev_leave.released_toast:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "toast_updated",
                {
                    "channel_id": str(ev_id),
                    "active": False,
                    "actor_id": str(target_id),
                    "expires_at": None,
                },
                exclude_user_id=target_id,
            )
        if ev_leave.removed:
            await ws_hub.broadcast_channel(
                ev_id,
                ev_members,
                "occupancy_update",
                {
                    "channel_id": str(ev_id),
                    "occupant_count": ev_leave.occupant_count,
                    "max_occupants": ev_max_occ,
                    "occupants": await room_state.aoccupant_summaries(ev_id),
                },
                exclude_user_id=target_id,
            )

    # 4. Invalidate auth cache, close target's active App WS connections & revoke guest WS grants.
    invalidate_auth_cache(request, user_id=target_id)
    if target_is_guest:
        if payload.ban:
            if hasattr(ws_hub, "aclear_guest_channels"):
                await ws_hub.aclear_guest_channels(target_id)
            else:
                ws_hub.clear_guest_channels(target_id)
        else:
            if hasattr(ws_hub, "arevoke_guest_channel"):
                await ws_hub.arevoke_guest_channel(target_id, ch_id)
            else:
                ws_hub.revoke_guest_channel(target_id, ch_id)
    elif ch_is_private:
        ws_hub.clear_channel_subscription(target_id, ch_id)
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
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    target = await db.get(User, payload.target_user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found",
        )
    if target.id != auth.user.id:
        check_moderation_hierarchy(auth.role, target.role, "mute" if payload.muted else "unmute")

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


def _resolve_stream_preset_and_bitrate(
    requested_preset: StreamPreset,
    max_server_bitrate_kbps: int,
) -> tuple[StreamPreset, int]:
    effective_preset: StreamPreset = requested_preset
    if (
        requested_preset == "1080p60"
        and max_server_bitrate_kbps < _HD60_MIN_SERVER_BITRATE_KBPS
    ):
        effective_preset = "720p30"
    target_kbps = _PRESET_TARGET_BITRATE_KBPS[effective_preset]
    return effective_preset, min(target_kbps, max_server_bitrate_kbps)


async def _can_use_staff_override(db: AsyncSession, auth: AuthContext) -> tuple[bool, bool]:
    """Return ``(can_override, mfa_blocked)`` before releasing the DB session."""
    if auth.role not in STAFF_ROLES:
        return False, False
    try:
        await ensure_staff_mfa_enrolled(db, auth)
    except HTTPException:
        return False, True
    return True, False


async def _broadcast_pruned_streams(
    room_state: RoomStateManager,
    ws_hub: AppWsHub,
    channel_id: UUID,
    member_ids: set[str] | None,
) -> None:
    """Broadcast WS cleanup events for any ghost streams pruned by ``room_state``."""
    pruned = await room_state.drain_pruned_streams(channel_id)
    for pruned_uid, released_surface_id in pruned:
        if released_surface_id is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "stream_surface_unbound",
                {
                    "channel_id": str(channel_id),
                    "surface_id": released_surface_id,
                    "user_id": pruned_uid,
                },
            )
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "stream_stopped",
            {
                "channel_id": str(channel_id),
                "user_id": pruned_uid,
                "released_surface_id": released_surface_id,
            },
        )
    pruned_booth_exits = await room_state.drain_pruned_booth_exits(channel_id)
    for exited_booth in pruned_booth_exits:
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "booth_state_changed",
            exited_booth,
        )
    pruned_table_updates = await room_state.drain_pruned_table_updates(channel_id)
    for table_summary in pruned_table_updates:
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "table_session_updated",
            {
                "channel_id": str(channel_id),
                "table": table_summary,
                "actor_user_id": None,
            },
        )


@router.post("/streams/start", response_model=StartStreamResponse)
async def start_stream(
    channel_id: UUID,
    request: Request,
    payload: StartStreamRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StartStreamResponse:
    """Start or update the caller's screen/webcam stream and optional campfire surface binding."""
    ensure_not_bot(auth, "Bots cannot start media streams")
    await acheck_rate_limit(
        request,
        "stream_start",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    req = payload or StartStreamRequest()
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    if auth.role == "guest" or auth.user.is_remote:
        peer = await db.get(FederatedPeer, auth.user.home_domain.strip().lower())
        if peer is None or peer.status != "peered":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="guest_stream_broadcast_forbidden",
            )
        if channel.type != "dm" and not peer.allow_stream_broadcast:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="guest_stream_broadcast_forbidden",
            )
    if channel.type not in ("video", "campfire", "dm"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Streaming is only supported in video, campfire, and DM call channels",
        )
    if channel.type == "dm":
        dm_calls_mgr: DmCallManager | None = getattr(request.app.state, "dm_calls", None)
        active_call = await dm_calls_mgr.aget_call(channel.id) if dm_calls_mgr is not None else None
        if active_call is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active or ringing call on this DM channel",
            )
    member_ids = await get_channel_member_ids(db, channel)
    server_cfg = await db.get(ServerSettings, 1)
    max_server_bitrate_kbps = (
        server_cfg.max_stream_bitrate_kbps
        if server_cfg is not None
        else DEFAULT_MAX_STREAM_BITRATE_KBPS
    )
    max_concurrent_streams = (
        server_cfg.max_concurrent_streams
        if server_cfg is not None
        else DEFAULT_MAX_CONCURRENT_STREAMS
    )
    can_override, mfa_blocked = await _can_use_staff_override(db, auth)
    ch_id = channel.id
    ch_type = channel.type
    scene_id = channel.scene_id
    user_id = auth.user.id
    # Release DB connection before in-memory locks, LiveKit RPCs, and WS fan-out.
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    manifests: RoomManifestRegistry = request.app.state.room_manifests
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    if req.surface_id is not None:
        if ch_type != "campfire":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Stream surfaces are only supported in campfire channels",
            )
        valid_screens = manifests.valid_screen_ids(scene_id or "")
        if req.surface_id not in valid_screens:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown surface_id '{req.surface_id}'",
            )

    effective_preset, effective_bitrate_kbps = _resolve_stream_preset_and_bitrate(
        req.preset,
        max_server_bitrate_kbps,
    )

    try:
        result = await room_state.start_stream(
            ch_id,
            user_id,
            stream_type=req.stream_type,
            preset=effective_preset,
            max_bitrate_kbps=effective_bitrate_kbps,
            has_audio=req.has_audio,
            max_concurrent_streams=max_concurrent_streams,
            surface_id=req.surface_id,
            force_surface_override=can_override,
            require_active_or_reserved=True,
        )
    except NotJoinedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except StreamLimitError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except SurfaceConflictError as exc:
        if mfa_blocked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="mfa_enrollment_required",
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    room_name = build_room_name(ch_id)
    if result.replaced_user_id is not None:
        try:
            await lk_service.update_participant_attributes(
                room_name,
                result.replaced_user_id,
                {"stream_surface_id": ""},
            )
        except Exception as exc:
            logger.warning(
                "failed clearing displaced LiveKit stream_surface_id attribute",
                extra={"room_name": room_name, "error": type(exc).__name__},
            )
    try:
        await lk_service.update_participant_attributes(
            room_name,
            str(user_id).lower(),
            {
                "stream_active": "true",
                "stream_preset": effective_preset,
                "stream_surface_id": result.stream.surface_id or "",
            },
        )
    except Exception as exc:
        logger.warning(
            "failed updating LiveKit stream attributes",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )

    if result.previous_surface_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_unbound",
            {
                "channel_id": str(ch_id),
                "surface_id": result.previous_surface_id,
                "user_id": str(user_id),
            },
        )
    if result.replaced_user_id is not None and result.bound_surface_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_unbound",
            {
                "channel_id": str(ch_id),
                "surface_id": result.bound_surface_id,
                "user_id": result.replaced_user_id,
            },
        )

    started_at_iso = result.stream.started_at.isoformat()
    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "stream_started",
        {
            "channel_id": str(ch_id),
            "user_id": str(user_id),
            "stream_type": result.stream.stream_type,
            "preset": req.preset,
            "effective_preset": effective_preset,
            "max_bitrate_kbps": effective_bitrate_kbps,
            "has_audio": result.stream.has_audio,
            "surface_id": result.stream.surface_id,
            "started_at": started_at_iso,
        },
    )
    if result.bound_surface_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_bound",
            {
                "channel_id": str(ch_id),
                "surface_id": result.bound_surface_id,
                "user_id": str(user_id),
                "previous_user_id": result.replaced_user_id,
            },
        )

    return StartStreamResponse(
        channel_id=ch_id,
        user_id=user_id,
        stream_type=req.stream_type,
        preset=req.preset,
        effective_preset=effective_preset,
        max_bitrate_kbps=effective_bitrate_kbps,
        has_audio=result.stream.has_audio,
        surface_id=result.stream.surface_id,
        started_at=started_at_iso,
    )


@router.post("/streams/stop", response_model=StopStreamResponse)
async def stop_stream(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StopStreamResponse:
    """Stop the caller's active stream and release any surface binding."""
    ensure_not_bot(auth, "Bots cannot stop media streams")
    await acheck_rate_limit(
        request,
        "stream_stop",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    if auth.role == "guest" or auth.user.is_remote:
        peer = await db.get(FederatedPeer, auth.user.home_domain.strip().lower())
        if peer is None or peer.status != "peered":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="guest_stream_broadcast_forbidden",
            )
        if channel.type != "dm" and not peer.allow_stream_broadcast:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="guest_stream_broadcast_forbidden",
            )
    if channel.type not in ("video", "campfire", "dm"):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Streaming is only supported in video, campfire, and DM call channels",
        )
    if channel.type == "dm":
        dm_calls_mgr: DmCallManager | None = getattr(request.app.state, "dm_calls", None)
        active_call = await dm_calls_mgr.aget_call(channel.id) if dm_calls_mgr is not None else None
        if active_call is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="No active or ringing call on this DM channel",
            )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    # Release DB connection before locks, LiveKit RPCs, and WS fan-out.
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    result = await room_state.stop_stream(ch_id, user_id)
    await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)
    if result.stopped or result.released_surface_id is not None:
        room_name = build_room_name(ch_id)
        try:
            await lk_service.update_participant_attributes(
                room_name,
                str(user_id).lower(),
                {
                    "stream_active": "false",
                    "stream_surface_id": "",
                    "stream_preset": "",
                },
            )
        except Exception as exc:
            logger.warning(
                "failed clearing LiveKit stream attributes",
                extra={"room_name": room_name, "error": type(exc).__name__},
            )

    if result.released_surface_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_unbound",
            {
                "channel_id": str(ch_id),
                "surface_id": result.released_surface_id,
                "user_id": str(user_id),
            },
        )
    if result.stopped:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_stopped",
            {
                "channel_id": str(ch_id),
                "user_id": str(user_id),
                "released_surface_id": result.released_surface_id,
            },
        )

    return StopStreamResponse(
        channel_id=ch_id,
        stopped=result.stopped,
        released_surface_id=result.released_surface_id,
    )


@router.put("/surfaces/{surface_id}", response_model=BindSurfaceResponse)
async def bind_surface(
    channel_id: UUID,
    surface_id: str,
    request: Request,
    payload: BindSurfaceRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BindSurfaceResponse:
    """Bind an active broadcaster's stream to a manifest-validated campfire surface."""
    ensure_not_bot(auth, "Bots cannot bind stream surfaces")
    await acheck_rate_limit(
        request,
        "surface_bind",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to bind surfaces",
        )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Stream surfaces are only supported in campfire channels",
        )
    member_ids = await get_channel_member_ids(db, channel)
    can_override, mfa_blocked = await _can_use_staff_override(db, auth)
    ch_id = channel.id
    scene_id = channel.scene_id
    caller_id = auth.user.id
    # Release DB connection before locks, LiveKit RPCs, and WS fan-out.
    await db.close()

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    valid_screens = manifests.valid_screen_ids(scene_id or "")
    if surface_id not in valid_screens:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown surface_id '{surface_id}'",
        )

    target_user_id = (
        payload.broadcaster_user_id
        if payload is not None and payload.broadcaster_user_id is not None
        else caller_id
    )
    if target_user_id != caller_id and not can_override:
        if mfa_blocked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="mfa_enrollment_required",
            )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only staff may bind another user's stream to a surface",
        )

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    try:
        result = await room_state.bind_surface(
            ch_id,
            surface_id,
            target_user_id,
            force_override=can_override,
        )
    except StreamNotActiveError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except SurfaceConflictError as exc:
        if mfa_blocked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="mfa_enrollment_required",
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    room_name = build_room_name(ch_id)
    if result.previous_user_id is not None:
        try:
            await lk_service.update_participant_attributes(
                room_name,
                result.previous_user_id,
                {"stream_surface_id": ""},
            )
        except Exception as exc:
            logger.warning(
                "failed clearing displaced LiveKit stream_surface_id attribute",
                extra={"room_name": room_name, "error": type(exc).__name__},
            )
    try:
        await lk_service.update_participant_attributes(
            room_name,
            str(target_user_id).lower(),
            {"stream_surface_id": surface_id},
        )
    except Exception as exc:
        logger.warning(
            "failed updating LiveKit stream_surface_id attribute",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )

    if result.previous_surface_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_unbound",
            {
                "channel_id": str(ch_id),
                "surface_id": result.previous_surface_id,
                "user_id": str(target_user_id),
            },
        )
    if result.previous_user_id is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_unbound",
            {
                "channel_id": str(ch_id),
                "surface_id": surface_id,
                "user_id": result.previous_user_id,
            },
        )
    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "stream_surface_bound",
        {
            "channel_id": str(ch_id),
            "surface_id": surface_id,
            "user_id": str(target_user_id),
            "previous_user_id": result.previous_user_id,
        },
    )

    return BindSurfaceResponse(
        channel_id=ch_id,
        surface_id=surface_id,
        user_id=target_user_id,
        previous_user_id=UUID(result.previous_user_id) if result.previous_user_id else None,
        previous_surface_id=result.previous_surface_id,
    )


@router.delete("/surfaces/{surface_id}", response_model=UnbindSurfaceResponse)
async def unbind_surface(
    channel_id: UUID,
    surface_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UnbindSurfaceResponse:
    """Unbind a campfire screen surface (holder or staff only)."""
    ensure_not_bot(auth, "Bots cannot unbind stream surfaces")
    await acheck_rate_limit(
        request,
        "surface_unbind",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to unbind surfaces",
        )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Stream surfaces are only supported in campfire channels",
        )
    member_ids = await get_channel_member_ids(db, channel)
    can_override, mfa_blocked = await _can_use_staff_override(db, auth)
    ch_id = channel.id
    scene_id = channel.scene_id
    caller_id = auth.user.id
    # Release DB connection before locks, LiveKit RPCs, and WS fan-out.
    await db.close()

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    valid_screens = manifests.valid_screen_ids(scene_id or "")
    if surface_id not in valid_screens:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown surface_id '{surface_id}'",
        )

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    try:
        result = await room_state.unbind_surface(
            ch_id,
            surface_id,
            caller_id,
            is_staff=can_override,
        )
    except PermissionError as exc:
        if mfa_blocked:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="mfa_enrollment_required",
            ) from exc
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    if result.unbound:
        if result.previous_user_id is not None:
            room_name = build_room_name(ch_id)
            try:
                await lk_service.update_participant_attributes(
                    room_name,
                    result.previous_user_id,
                    {"stream_surface_id": ""},
                )
            except Exception as exc:
                logger.warning(
                    "failed clearing LiveKit stream_surface_id attribute",
                    extra={"room_name": room_name, "error": type(exc).__name__},
                )
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "stream_surface_unbound",
            {
                "channel_id": str(ch_id),
                "surface_id": surface_id,
                "user_id": result.previous_user_id,
            },
        )

    return UnbindSurfaceResponse(
        channel_id=ch_id,
        surface_id=surface_id,
        unbound=result.unbound,
        previous_user_id=UUID(result.previous_user_id) if result.previous_user_id else None,
    )


def _booth_envelope_record_to_dict(rec: BoothKeyEnvelopeRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "booth_id": rec.booth_id,
        "booth_epoch": rec.booth_epoch,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub": b64_encode(rec.sender_ik_sig_pub),
        "recipient_device_id": rec.recipient_device_id,
        "kem_ciphertext": b64_encode(rec.kem_ciphertext),
        "wrapped_booth_key": b64_encode(rec.wrapped_booth_key),
        "sender_sig": b64_encode(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


@router.post("/booths/leave", response_model=LeaveBoothResponse)
async def leave_booth(
    channel_id: UUID,
    request: Request,
    _payload: LeaveBoothRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> LeaveBoothResponse:
    """Exit the caller's current crypto-isolated spatial booth and rotate its epoch."""
    ensure_not_bot(auth, "Bots cannot enter or leave spatial booths")
    await acheck_rate_limit(
        request,
        "booth_transition",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Spatial booths are only supported in campfire channels",
        )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    result = await room_state.leave_booth(ch_id, user_id)
    await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)
    if result.exited_booth is None:
        return LeaveBoothResponse(channel_id=ch_id, left=False)

    room_name = build_room_name(ch_id)
    try:
        await lk_service.update_participant_attributes(
            room_name,
            str(user_id).lower(),
            {"booth_id": ""},
        )
    except Exception as exc:
        logger.warning(
            "failed clearing LiveKit booth_id attribute",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )
    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "booth_state_changed",
        result.exited_booth,
    )
    return LeaveBoothResponse(
        channel_id=ch_id,
        left=True,
        booth_id=str(result.exited_booth["booth_id"]),
        booth_epoch=int(result.exited_booth["booth_epoch"]),
    )


@router.post("/booths/{booth_id}/enter", response_model=BoothTransitionResponse)
async def enter_booth(
    channel_id: UUID,
    booth_id: str,
    request: Request,
    payload: EnterBoothRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BoothTransitionResponse:
    """Enter (or switch into) a crypto-isolated spatial booth defined in the scene manifest."""
    ensure_not_bot(auth, "Bots cannot enter spatial booths")
    await acheck_rate_limit(
        request,
        "booth_transition",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Spatial booths are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to enter a spatial booth",
        )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
    user_id = auth.user.id
    await db.close()

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    if await room_state.ais_kicked_excluded(ch_id, user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot enter a booth yet",
        )

    zone = manifests.get_audio_zone(scene_id, booth_id)
    if zone is None or not zone.crypto_isolated or zone.acoustic_only:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Audio zone '{booth_id}' is not a crypto-isolated booth in scene '{scene_id}'",
        )

    if payload is not None and payload.position is not None:
        pos = payload.position
        if len(pos) != 3 or not all(
            not isinstance(coord, bool) and math.isfinite(coord) for coord in pos
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="position must be a 3-element array of finite numbers",
            )
        dist_xz = math.hypot(pos[0] - zone.position[0], pos[2] - zone.position[2])
        if dist_xz > zone.radius + _BOOTH_RANGE_TOLERANCE_M:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="booth_position_out_of_range",
            )

    try:
        result = await room_state.enter_booth(ch_id, user_id, booth_id)
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    room_name = build_room_name(ch_id)
    try:
        await lk_service.update_participant_attributes(
            room_name,
            str(user_id).lower(),
            {"booth_id": booth_id},
        )
    except Exception as exc:
        logger.warning(
            "failed updating LiveKit booth_id attribute",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )

    if result.exited_booth is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "booth_state_changed",
            result.exited_booth,
        )
    if result.entered_booth is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "booth_state_changed",
            result.entered_booth,
        )
        return BoothTransitionResponse(
            channel_id=ch_id,
            booth_id=booth_id,
            booth_epoch=int(result.entered_booth["booth_epoch"]),
            occupant_ids=list(result.entered_booth["occupant_ids"]),
            key_leader_user_id=result.entered_booth["key_leader_user_id"],
            exited_booth=result.exited_booth,
        )

    summary = await room_state.get_booth_summary(ch_id, booth_id)
    if summary is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Booth state unavailable",
        )
    return BoothTransitionResponse(
        channel_id=ch_id,
        booth_id=booth_id,
        booth_epoch=int(summary["epoch"]),
        occupant_ids=list(summary["occupant_ids"]),
        key_leader_user_id=summary["key_leader_user_id"],
        exited_booth=None,
    )


@router.post(
    "/booths/{booth_id}/envelopes",
    response_model=UploadBoothEnvelopesResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_booth_envelopes(
    channel_id: UUID,
    booth_id: str,
    payload: UploadBoothEnvelopesRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UploadBoothEnvelopesResponse:
    """Verify and relay ephemeral PQ booth key envelopes strictly to booth members."""
    ensure_not_bot(auth, "Bots cannot upload booth key envelopes")
    await acheck_rate_limit(
        request,
        "booth_envelopes_upload",
        limit=120,
        window_seconds=60,
        extra_key=f"{auth.user.id}:{channel_id}",
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Spatial booths are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to upload booth key envelopes",
        )
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub

    if await room_state.ais_kicked_excluded(ch_id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot upload booth envelopes",
        )
    zone = manifests.get_audio_zone(scene_id, booth_id)
    if zone is None or not zone.crypto_isolated or zone.acoustic_only:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Audio zone '{booth_id}' is not a crypto-isolated booth in scene '{scene_id}'",
        )

    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)
    sender_ik_sig_pub = bytes(sender_key.ik_sig_pub)

    summary = await room_state.get_booth_summary(ch_id, booth_id)
    if summary is None or str(auth.user.id).lower() not in summary["occupant_ids"]:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_in_booth",
        )
    if summary["key_leader_user_id"] != str(auth.user.id).lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_booth_leader",
        )
    current_epoch = int(summary["epoch"])
    if payload.booth_epoch != current_epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Booth envelopes may only be uploaded for current booth epoch "
                f"{current_epoch} (got {payload.booth_epoch})"
            ),
        )

    seen_recipients: set[UUID] = set()
    decoded_items: list[tuple[UUID, bytes, bytes, bytes, bytes]] = []
    for item in payload.envelopes:
        if item.recipient_device_id in seen_recipients:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Duplicate recipient_device_id in batch: {item.recipient_device_id}",
            )
        seen_recipients.add(item.recipient_device_id)
        kem_ct = decode_b64_bytes(
            item.kem_ciphertext,
            field_name="kem_ciphertext",
            exact_len=HYBRID_KEM_CT_LEN,
        )
        wrapped_booth_key = decode_b64_bytes(
            item.wrapped_booth_key,
            field_name="wrapped_booth_key",
            min_len=_MIN_WRAPPED_BOOTH_KEY_BYTES,
            max_len=_MAX_WRAPPED_BOOTH_KEY_BYTES,
        )
        sender_sig = decode_b64_bytes(
            item.sender_sig,
            field_name="sender_sig",
            exact_len=HYBRID_SIG_LEN,
        )
        aad = build_booth_key_aad(
            str(ch_id),
            booth_id,
            payload.booth_epoch,
            str(payload.sender_device_id),
            str(item.recipient_device_id),
        )
        sig_payload = aad + b"|" + kem_ct + wrapped_booth_key
        decoded_items.append(
            (item.recipient_device_id, kem_ct, wrapped_booth_key, sender_sig, sig_payload)
        )

    recipient_device_ids = [rec_id for rec_id, *_ in decoded_items]
    recipient_key_rows = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.device_id.in_(recipient_device_ids),
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalars().all()
    recipient_keys_by_device = {row.device_id: row for row in recipient_key_rows}
    for rec_id in recipient_device_ids:
        if rec_id not in recipient_keys_by_device:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Active recipient device not found: {rec_id}",
            )
    recipient_user_ids_by_device = {
        str(dev_id).lower(): str(key_row.user_id).lower()
        for dev_id, key_row in recipient_keys_by_device.items()
    }
    sender_user_id = auth.user.id
    sender_device_id = payload.sender_device_id
    # Release DB connection before PQ signature verification and WS delivery.
    await db.close()

    for rec_id in recipient_device_ids:
        rec_uid = recipient_user_ids_by_device[str(rec_id).lower()]
        if not await room_state.is_user_in_booth(ch_id, rec_uid, booth_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="recipient_not_in_booth",
            )

    sem = asyncio.Semaphore(_BOOTH_SIG_VERIFY_CONCURRENCY)

    async def _verify_one(sig_payload: bytes, sender_sig: bytes) -> bool:
        async with sem:
            return await sig_verify_async(
                sender_ik_sig_pub,
                sig_payload,
                sender_sig,
                domain_prefix=BOOTH_KEY_SIG_DOMAIN,
            )

    verify_results = await asyncio.gather(
        *(
            _verify_one(sig_payload, sender_sig)
            for _, _, _, sender_sig, sig_payload in decoded_items
        )
    )
    for (rec_id, _, _, _, _), is_valid in zip(decoded_items, verify_results, strict=True):
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid sender_sig for recipient device {rec_id}",
            )

    now = datetime.now(UTC)
    records = [
        BoothKeyEnvelopeRecord(
            channel_id=str(ch_id).lower(),
            booth_id=booth_id,
            booth_epoch=payload.booth_epoch,
            sender_user_id=str(sender_user_id).lower(),
            sender_device_id=str(sender_device_id).lower(),
            sender_ik_sig_pub=sender_ik_sig_pub,
            recipient_device_id=str(rec_id).lower(),
            kem_ciphertext=kem_ct,
            wrapped_booth_key=wrapped_booth_key,
            sender_sig=sender_sig,
            created_at=now,
        )
        for rec_id, kem_ct, wrapped_booth_key, sender_sig, _ in decoded_items
    ]

    try:
        deliveries = await room_state.store_booth_envelopes(
            ch_id,
            booth_id,
            payload.booth_epoch,
            sender_user_id,
            records,
            recipient_user_ids_by_device,
        )
    except BoothNotInError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_in_booth",
        ) from exc
    except NotBoothLeaderError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_booth_leader",
        ) from exc
    except BoothEnvelopeConflictError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="booth_envelope_already_exists",
        ) from exc
    except BoothEpochMismatchError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except RecipientNotInBoothError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="recipient_not_in_booth",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    # Deliver strictly to targeted booth recipient user/device; NEVER broadcast to room.
    for rec_uid, rec in deliveries:
        await ws_hub.send_to_user(
            rec_uid,
            "booth_key_envelope",
            _booth_envelope_record_to_dict(rec),
            device_id=rec.recipient_device_id,
        )

    return UploadBoothEnvelopesResponse(
        channel_id=ch_id,
        booth_id=booth_id,
        booth_epoch=payload.booth_epoch,
        stored_count=len(records),
    )


@router.get("/booths/{booth_id}/envelopes", response_model=list[BoothKeyEnvelopePublic])
async def get_booth_envelopes(
    channel_id: UUID,
    booth_id: str,
    request: Request,
    epoch: int | None = Query(default=None, ge=1),
    device_id: UUID | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[BoothKeyEnvelopePublic]:
    """Fetch ephemeral PQ-wrapped ``MEK_booth`` envelopes for the caller's own device."""
    ensure_not_bot(auth, "Bots cannot fetch booth key envelopes")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Spatial booths are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to fetch booth key envelopes",
        )
    target_device_id = device_id or auth.device_id
    own_device = (
        await db.execute(
            select(UserIdentityKey.id).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == target_device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if own_device is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot fetch booth key envelopes for another user's device",
        )
    ch_id = channel.id
    user_id = auth.user.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    try:
        records = await room_state.get_booth_envelopes(
            ch_id,
            booth_id,
            user_id,
            target_device_id,
            epoch=epoch,
        )
    except BoothNotInError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_in_booth",
        ) from exc

    return [
        BoothKeyEnvelopePublic(
            channel_id=UUID(rec.channel_id),
            booth_id=rec.booth_id,
            booth_epoch=rec.booth_epoch,
            sender_user_id=UUID(rec.sender_user_id),
            sender_device_id=UUID(rec.sender_device_id),
            sender_ik_sig_pub=b64_encode(rec.sender_ik_sig_pub),
            recipient_device_id=UUID(rec.recipient_device_id),
            kem_ciphertext=b64_encode(rec.kem_ciphertext),
            wrapped_booth_key=b64_encode(rec.wrapped_booth_key),
            sender_sig=b64_encode(rec.sender_sig),
            created_at=rec.created_at,
        )
        for rec in records
    ]


@router.put("/posture", response_model=PostureResponse)
async def set_posture(
    channel_id: UUID,
    payload: SetPostureRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PostureResponse:
    """Update the caller's graduated presence posture inside a campfire channel."""
    ensure_not_bot(auth, "Bots cannot set room postures")
    await acheck_rate_limit(
        request,
        "room_posture",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Presence postures are only supported in campfire channels",
        )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    ws_hub: AppWsHub = request.app.state.ws_hub

    try:
        updated = await room_state.set_posture(ch_id, user_id, payload.posture)
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    room_name = build_room_name(ch_id)
    try:
        await lk_service.update_participant_attributes(
            room_name,
            str(user_id).lower(),
            {"posture": updated},
        )
    except Exception as exc:
        logger.warning(
            "failed updating LiveKit posture attribute",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "posture_updated",
        {
            "channel_id": str(ch_id),
            "user_id": str(user_id),
            "posture": updated,
        },
    )
    return PostureResponse(channel_id=ch_id, user_id=user_id, posture=updated)  # type: ignore[arg-type]


@router.get("/media-sync", response_model=MediaSyncResponse)
async def get_media_sync(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MediaSyncResponse:
    """Return ephemeral in-memory Bard & Co-Watch sync state for a channel."""
    ensure_not_bot(auth, "Bots cannot access live media sync controls")
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    ch_id = channel.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    snap = await room_state.get_media_sync_snapshot(ch_id)
    return MediaSyncResponse(
        channel_id=str(ch_id),
        bard=snap["bard"],
        cowatch=snap["cowatch"],
    )


@router.post("/bard/queue", response_model=BardStateResponse)
async def bard_enqueue(
    channel_id: UUID,
    payload: BardEnqueueRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BardStateResponse:
    """Enqueue an opaque jukebox or local-stream reference into room Bard mode."""
    ensure_not_bot(auth, "Bots cannot control room Bard mode")
    await acheck_rate_limit(
        request,
        "bard_queue",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.title_ciphertext is not None and _FORBIDDEN_MEDIA_URL_RE.search(
        payload.title_ciphertext
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="External media URLs are not permitted in Bard mode",
        )
    if payload.source_kind == "jukebox":
        if payload.jukebox_track_id is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="jukebox_track_id is required when source_kind is 'jukebox'",
            )
    elif payload.jukebox_track_id is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="jukebox_track_id must be null when source_kind is 'local_stream'",
        )

    channel = await _ensure_room_channel_access(db, channel_id, auth)
    is_guest = bool(auth.role == "guest" or auth.user.is_remote)
    if payload.source_kind == "jukebox" and payload.jukebox_track_id is not None:
        track_stmt = select(CustomJukeboxTrack.id).where(
            CustomJukeboxTrack.id == payload.jukebox_track_id
        )
        if is_guest:
            track_stmt = track_stmt.where(CustomJukeboxTrack.channel_id == channel.id)
        else:
            track_stmt = track_stmt.where(
                or_(
                    CustomJukeboxTrack.channel_id.is_(None),
                    CustomJukeboxTrack.channel_id == channel.id,
                )
            )
        track_exists = (await db.execute(track_stmt)).scalar_one_or_none()
        if track_exists is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Jukebox track not found for this channel",
            )

    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    try:
        bard_state = await room_state.bard_enqueue(
            ch_id,
            user_id,
            source_kind=payload.source_kind,
            jukebox_track_id=payload.jukebox_track_id,
            title_ciphertext=payload.title_ciphertext,
            duration_ms=payload.duration_ms,
        )
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except BardQueueFullError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "bard_state_updated",
        {
            "channel_id": str(ch_id),
            "bard": bard_state,
            "actor_user_id": str(user_id),
        },
    )
    return BardStateResponse(channel_id=str(ch_id), bard=bard_state)


@router.delete("/bard/queue/{item_id}", response_model=BardStateResponse)
async def bard_remove_item(
    channel_id: UUID,
    item_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BardStateResponse:
    """Remove an item from the Bard queue (queued-by, controller, or staff)."""
    ensure_not_bot(auth, "Bots cannot control room Bard mode")
    await acheck_rate_limit(
        request,
        "bard_queue_delete",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    is_staff = auth.role in STAFF_ROLES
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    try:
        bard_state = await room_state.bard_remove(
            ch_id,
            user_id,
            item_id,
            allow_mod_override=is_staff,
        )
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except BardItemNotFoundError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "bard_state_updated",
        {
            "channel_id": str(ch_id),
            "bard": bard_state,
            "actor_user_id": str(user_id),
        },
    )
    return BardStateResponse(channel_id=str(ch_id), bard=bard_state)


@router.put("/bard/transport", response_model=BardStateResponse)
async def bard_transport(
    channel_id: UUID,
    payload: BardTransportRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BardStateResponse:
    """Control room Bard playback, enable/disable, or claim aux."""
    ensure_not_bot(auth, "Bots cannot control room Bard mode")
    if payload.action in ("claim_aux", "disable", "clear"):
        ensure_not_guest(auth, "Guests cannot perform this Bard action")
    await acheck_rate_limit(
        request,
        "bard_transport",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    user_id = auth.user.id
    is_staff = auth.role in STAFF_ROLES
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    try:
        bard_state = await room_state.bard_transport(
            ch_id,
            user_id,
            payload.action,
            position_ms=payload.position_ms,
            queue_index=payload.queue_index,
            allow_mod_override=is_staff,
        )
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "bard_state_updated",
        {
            "channel_id": str(ch_id),
            "bard": bard_state,
            "actor_user_id": str(user_id),
        },
    )
    return BardStateResponse(channel_id=str(ch_id), bard=bard_state)


@router.put("/cowatch/transport", response_model=CoWatchStateResponse)
async def cowatch_transport(
    channel_id: UUID,
    payload: CoWatchTransportRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> CoWatchStateResponse:
    """Start, stop, or control synchronized Co-Watch playback in a room."""
    ensure_not_bot(auth, "Bots cannot control room Co-Watch")
    await acheck_rate_limit(
        request,
        "cowatch_transport",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    member_ids = await get_channel_member_ids(db, channel)
    server_max_bitrate_kbps = await _load_server_max_bitrate_kbps(db)
    ch_id = channel.id
    user_id = auth.user.id
    is_staff = auth.role in STAFF_ROLES
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    try:
        cowatch_state = await room_state.cowatch_transport(
            ch_id,
            user_id,
            payload.action,
            surface_id=payload.surface_id,
            position_ms=payload.position_ms,
            playback_rate=payload.playback_rate,
            requested_bitrate_kbps=payload.requested_bitrate_kbps,
            server_max_bitrate_kbps=server_max_bitrate_kbps,
            allow_mod_override=is_staff,
        )
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except (CoWatchConflictError, CoWatchNotActiveError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "cowatch_state_updated",
        {
            "channel_id": str(ch_id),
            "cowatch": cowatch_state,
            "actor_user_id": str(user_id),
        },
    )
    return CoWatchStateResponse(channel_id=str(ch_id), cowatch=cowatch_state)


@router.post("/cowatch/handoff", response_model=CoWatchStateResponse)
async def cowatch_handoff(
    channel_id: UUID,
    payload: CoWatchHandoffRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> CoWatchStateResponse:
    """Coordinate Co-Watch 'Pass the Remote' presenter handoff."""
    ensure_not_bot(auth, "Bots cannot control room Co-Watch")
    await acheck_rate_limit(
        request,
        "cowatch_handoff",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await _ensure_room_channel_access(db, channel_id, auth)
    if payload.action == "offer":
        if payload.target_user_id is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="target_user_id is required for handoff offer",
            )
        target_user = await db.get(User, payload.target_user_id)
        if target_user is None or target_user.status != "active" or target_user.is_banned:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Target user not found",
            )
        if target_user.is_bot:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Cannot hand off Co-Watch presenter role to a bot",
            )

    member_ids = await get_channel_member_ids(db, channel)
    server_max_bitrate_kbps = await _load_server_max_bitrate_kbps(db)
    ch_id = channel.id
    user_id = auth.user.id
    is_staff = auth.role in STAFF_ROLES
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    try:
        cowatch_state = await room_state.cowatch_handoff(
            ch_id,
            user_id,
            payload.action,
            target_user_id=payload.target_user_id,
            server_max_bitrate_kbps=server_max_bitrate_kbps,
            allow_mod_override=is_staff,
        )
    except (NotInRoomError, CoWatchNotActiveError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "cowatch_state_updated",
        {
            "channel_id": str(ch_id),
            "cowatch": cowatch_state,
            "actor_user_id": str(user_id),
        },
    )
    return CoWatchStateResponse(channel_id=str(ch_id), cowatch=cowatch_state)


# ---------------------------------------------------------------------------
# Ephemeral Tabletop WASM Sessions, Envelopes & Private Seat Slices (Phase 13)
# ---------------------------------------------------------------------------

_CARTRIDGE_ID_RE = re.compile(r"^[a-z0-9_]{1,48}$")
_TABLE_HEX_SHA384_RE = re.compile(r"^[0-9a-fA-F]{96}$")
_TABLE_SIG_VERIFY_CONCURRENCY = 4
_MAX_TABLE_SLICES_PER_BATCH = 64

TableSeatAction = Literal["join", "leave"]
TableEnvelopeKind = Literal["state", "rng_commit", "rng_reveal"]


class TablesListResponse(BaseModel):
    channel_id: str
    tables: list[dict[str, Any]]


class TableSessionResponse(BaseModel):
    channel_id: str
    table: dict[str, Any]


class OpenTableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    cartridge_id: str
    cartridge_sha384: str
    max_seats: Annotated[int, Field(ge=1, le=MAX_TABLE_SEATS)]

    @field_validator("cartridge_id")
    @classmethod
    def _validate_cartridge_id(cls, value: str) -> str:
        if not _CARTRIDGE_ID_RE.fullmatch(value):
            raise ValueError("cartridge_id must match ^[a-z0-9_]{1,48}$")
        return value

    @field_validator("cartridge_sha384")
    @classmethod
    def _validate_cartridge_sha384(cls, value: str) -> str:
        if not _TABLE_HEX_SHA384_RE.fullmatch(value):
            raise ValueError("cartridge_sha384 must be a 96-character hex SHA-384 digest")
        return value.lower()


class SeatTableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    action: TableSeatAction
    seat_index: Annotated[int, Field(ge=0, le=MAX_TABLE_SEATS - 1)] | None = None


class TableEnvelopeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    table_epoch: Annotated[int, Field(ge=1)]
    seq: Annotated[int, Field(ge=0)]
    envelope_kind: TableEnvelopeKind
    nonce_b64: str
    ciphertext_b64: str
    sender_device_id: UUID
    sender_sig_b64: str


class TableEnvelopeResponse(BaseModel):
    channel_id: str
    table_id: str
    table_epoch: int
    seq: int
    envelope_kind: TableEnvelopeKind
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub_b64: str
    nonce_b64: str
    ciphertext_b64: str
    sender_sig_b64: str
    created_at: str


class TableSliceEnvelopeItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient_user_id: UUID
    recipient_device_id: UUID
    kem_ciphertext_b64: str
    wrapped_slice_b64: str
    sender_sig_b64: str


class UploadTableSlicesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    table_epoch: Annotated[int, Field(ge=1)]
    seat_index: Annotated[int, Field(ge=0, le=MAX_TABLE_SEATS - 1)]
    sender_device_id: UUID
    envelopes: Annotated[
        list[TableSliceEnvelopeItem],
        Field(min_length=1, max_length=_MAX_TABLE_SLICES_PER_BATCH),
    ]


class UploadTableSlicesResponse(BaseModel):
    channel_id: str
    table_id: str
    table_epoch: int
    seat_index: int
    stored_count: int


class TableSlicePublic(BaseModel):
    channel_id: str
    table_id: str
    table_epoch: int
    seat_index: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub_b64: str
    recipient_user_id: str
    recipient_device_id: str
    kem_ciphertext_b64: str
    wrapped_slice_b64: str
    sender_sig_b64: str
    created_at: str


def _validate_table_id(
    manifests: RoomManifestRegistry,
    scene_id: str | None,
    table_id: str,
) -> None:
    valid_tables = manifests.valid_table_ids(scene_id)
    if valid_tables:
        if table_id not in valid_tables:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown table_id '{table_id}' for scene '{scene_id}'",
            )
    elif table_id != "Table_hearth_01":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Unknown table_id '{table_id}' for scene '{scene_id}'",
        )


def _table_slice_record_to_dict(rec: TableSliceRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "table_id": rec.table_id,
        "table_epoch": rec.table_epoch,
        "seat_index": rec.seat_index,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub_b64": b64_encode(rec.sender_ik_sig_pub),
        "recipient_user_id": rec.recipient_user_id,
        "recipient_device_id": rec.recipient_device_id,
        "kem_ciphertext_b64": b64_encode(rec.kem_ciphertext),
        "wrapped_slice_b64": b64_encode(rec.wrapped_slice),
        "sender_sig_b64": b64_encode(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


def _table_envelope_record_to_dict(rec: TableEnvelopeRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "table_id": rec.table_id,
        "table_epoch": rec.table_epoch,
        "seq": rec.seq,
        "envelope_kind": rec.envelope_kind,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub_b64": b64_encode(rec.sender_ik_sig_pub),
        "nonce_b64": b64_encode(rec.nonce),
        "ciphertext_b64": b64_encode(rec.ciphertext),
        "sender_sig_b64": b64_encode(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


@router.get("/tables", response_model=TablesListResponse)
async def list_tables(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TablesListResponse:
    """List open ephemeral tabletop WASM sessions in a campfire channel."""
    ensure_not_bot(auth, "Bots cannot access tabletop sessions")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Tabletop sessions are only supported in campfire channels",
        )
    ch_id = channel.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    tables = await room_state.list_tables(ch_id)
    return TablesListResponse(channel_id=str(ch_id), tables=tables)


@router.post("/tables/{table_id}/open", response_model=TableSessionResponse)
async def open_table(
    channel_id: UUID,
    table_id: str,
    payload: OpenTableRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TableSessionResponse:
    """Open an ephemeral tabletop WASM session with a monotonic ``table_epoch``."""
    ensure_not_bot(auth, "Bots cannot open tabletop sessions")
    await acheck_rate_limit(
        request,
        "table_open",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Tabletop sessions are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to open a tabletop session",
        )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
    user_id = auth.user.id
    await db.close()

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub

    if await room_state.ais_kicked_excluded(ch_id, user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot open a table yet",
        )
    _validate_table_id(manifests, scene_id, table_id)

    try:
        table_summary = await room_state.open_table(
            ch_id,
            table_id,
            user_id,
            cartridge_id=payload.cartridge_id,
            cartridge_sha384=payload.cartridge_sha384,
            max_seats=payload.max_seats,
        )
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except TableAlreadyOpenError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "table_session_updated",
        {
            "channel_id": str(ch_id),
            "table": table_summary,
            "actor_user_id": str(user_id),
        },
    )
    return TableSessionResponse(channel_id=str(ch_id), table=table_summary)


@router.post("/tables/{table_id}/seat", response_model=TableSessionResponse)
async def seat_table(
    channel_id: UUID,
    table_id: str,
    payload: SeatTableRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TableSessionResponse:
    """Join or leave a seat at an open ephemeral tabletop session."""
    ensure_not_bot(auth, "Bots cannot sit at tabletop sessions")
    await acheck_rate_limit(
        request,
        "table_seat",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Tabletop sessions are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to sit at a tabletop session",
        )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
    user_id = auth.user.id
    await db.close()

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub

    if await room_state.ais_kicked_excluded(ch_id, user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot join a table yet",
        )
    _validate_table_id(manifests, scene_id, table_id)

    try:
        table_summary = await room_state.seat_table(
            ch_id,
            table_id,
            user_id,
            payload.action,
            seat_index=payload.seat_index,
        )
    except NotInRoomError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    except TableNotOpenError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except (TableFullError, TableSeatConflictError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "table_session_updated",
        {
            "channel_id": str(ch_id),
            "table": table_summary,
            "actor_user_id": str(user_id),
        },
    )
    return TableSessionResponse(channel_id=str(ch_id), table=table_summary)


@router.post("/tables/{table_id}/close", response_model=TableSessionResponse)
async def close_table(
    channel_id: UUID,
    table_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TableSessionResponse:
    """Close an ephemeral tabletop session and purge its RAM envelopes & slices."""
    ensure_not_bot(auth, "Bots cannot close tabletop sessions")
    await acheck_rate_limit(
        request,
        "table_close",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Tabletop sessions are only supported in campfire channels",
        )
    member_ids = await get_channel_member_ids(db, channel)
    is_staff = auth.role in STAFF_ROLES
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
    user_id = auth.user.id
    await db.close()

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    _validate_table_id(manifests, scene_id, table_id)

    try:
        table_summary = await room_state.close_table(
            ch_id,
            table_id,
            user_id,
            is_staff=is_staff,
        )
    except TableNotOpenError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except PermissionError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "table_session_updated",
        {
            "channel_id": str(ch_id),
            "table": table_summary,
            "actor_user_id": str(user_id),
        },
    )
    return TableSessionResponse(channel_id=str(ch_id), table=table_summary)


@router.post("/tables/{table_id}/envelope", response_model=TableEnvelopeResponse)
async def upload_table_envelope(
    channel_id: UUID,
    table_id: str,
    payload: TableEnvelopeRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TableEnvelopeResponse:
    """Verify and relay an ephemeral signed tabletop state/RNG envelope strictly in RAM."""
    ensure_not_bot(auth, "Bots cannot upload tabletop envelopes")
    await acheck_rate_limit(
        request,
        "table_envelope",
        limit=180,
        window_seconds=60,
        extra_key=f"{auth.user.id}:{channel_id}",
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Tabletop sessions are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to upload tabletop envelopes",
        )
    member_ids = await get_channel_member_ids(db, channel)
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub

    if await room_state.ais_kicked_excluded(ch_id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot send table envelopes",
        )
    _validate_table_id(manifests, scene_id, table_id)

    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)
    sender_ik_sig_pub = bytes(sender_key.ik_sig_pub)
    sender_user_id = auth.user.id
    sender_device_id = payload.sender_device_id
    await db.close()

    summary = await room_state.get_table_summary(ch_id, table_id)
    if summary is None or not summary["open"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Table '{table_id}' is not open",
        )
    if str(sender_user_id).lower() not in summary["seats"].values():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_seated_at_table",
        )
    current_epoch = int(summary["table_epoch"])
    if payload.table_epoch != current_epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Table epoch mismatch: current is {current_epoch}, "
                f"got {payload.table_epoch}"
            ),
        )
    current_seq = int(summary["seq"])
    if payload.seq <= current_seq:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Table seq must be strictly greater than {current_seq}, got {payload.seq}",
        )

    nonce = decode_b64_bytes(
        payload.nonce_b64,
        field_name="nonce_b64",
        exact_len=AES256GCM_NONCE_LEN,
    )
    ciphertext = decode_b64_bytes(
        payload.ciphertext_b64,
        field_name="ciphertext_b64",
        min_len=1,
        max_len=MAX_TABLE_ENVELOPE_BYTES,
    )
    sender_sig = decode_b64_bytes(
        payload.sender_sig_b64,
        field_name="sender_sig_b64",
        exact_len=HYBRID_SIG_LEN,
    )
    aad = build_table_state_aad(
        ch_id,
        table_id,
        summary["cartridge_id"],
        payload.table_epoch,
        payload.seq,
        sender_device_id,
    )
    sig_payload = aad + b"|" + nonce + ciphertext
    is_valid = await sig_verify_async(
        sender_ik_sig_pub,
        sig_payload,
        sender_sig,
        domain_prefix=TABLE_STATE_SIG_DOMAIN,
    )
    if not is_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid sender_sig for table envelope",
        )

    now = datetime.now(UTC)
    record = TableEnvelopeRecord(
        channel_id=str(ch_id).lower(),
        table_id=table_id,
        table_epoch=payload.table_epoch,
        seq=payload.seq,
        envelope_kind=payload.envelope_kind,
        sender_user_id=str(sender_user_id).lower(),
        sender_device_id=str(sender_device_id).lower(),
        sender_ik_sig_pub=sender_ik_sig_pub,
        nonce=nonce,
        ciphertext=ciphertext,
        sender_sig=sender_sig,
        created_at=now,
    )

    try:
        await room_state.store_table_envelope(
            ch_id,
            table_id,
            payload.table_epoch,
            payload.seq,
            payload.envelope_kind,
            sender_user_id,
            record,
        )
    except TableNotOpenError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except TableNotSeatedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_seated_at_table",
        ) from exc
    except (TableEpochMismatchError, TableSeqConflictError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc
    finally:
        await _broadcast_pruned_streams(room_state, ws_hub, ch_id, member_ids)

    event_payload = _table_envelope_record_to_dict(record)
    await ws_hub.broadcast_channel(
        ch_id,
        member_ids,
        "table_state_updated",
        event_payload,
    )
    return TableEnvelopeResponse(**event_payload)


@router.post(
    "/tables/{table_id}/slices",
    response_model=UploadTableSlicesResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_table_slices(
    channel_id: UUID,
    table_id: str,
    payload: UploadTableSlicesRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UploadTableSlicesResponse:
    """Verify and relay PQ-wrapped private seat slices strictly to target devices."""
    ensure_not_bot(auth, "Bots cannot upload tabletop private slices")
    await acheck_rate_limit(
        request,
        "table_slices_upload",
        limit=120,
        window_seconds=60,
        extra_key=f"{auth.user.id}:{channel_id}",
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Tabletop sessions are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to upload tabletop private slices",
        )
    ch_id = channel.id
    scene_id = channel.scene_id or "retro_forest_camp_2d_v1"
    manifests: RoomManifestRegistry = request.app.state.room_manifests
    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub

    if await room_state.ais_kicked_excluded(ch_id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot send table slices",
        )
    _validate_table_id(manifests, scene_id, table_id)

    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)
    sender_ik_sig_pub = bytes(sender_key.ik_sig_pub)

    summary = await room_state.get_table_summary(ch_id, table_id)
    if summary is None or not summary["open"]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Table '{table_id}' is not open",
        )
    if str(auth.user.id).lower() not in summary["seats"].values():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_seated_at_table",
        )
    current_epoch = int(summary["table_epoch"])
    if payload.table_epoch != current_epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Table epoch mismatch: current is {current_epoch}, "
                f"got {payload.table_epoch}"
            ),
        )
    seat_holder = summary["seats"].get(str(payload.seat_index))
    if seat_holder is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="recipient_not_in_table_seat",
        )

    seen_recipients: set[UUID] = set()
    decoded_items: list[tuple[UUID, UUID, bytes, bytes, bytes, bytes]] = []
    for item in payload.envelopes:
        if item.recipient_device_id in seen_recipients:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Duplicate recipient_device_id in batch: {item.recipient_device_id}",
            )
        seen_recipients.add(item.recipient_device_id)
        if str(item.recipient_user_id).lower() != seat_holder:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="recipient_not_in_table_seat",
            )
        kem_ct = decode_b64_bytes(
            item.kem_ciphertext_b64,
            field_name="kem_ciphertext_b64",
            exact_len=HYBRID_KEM_CT_LEN,
        )
        wrapped_slice = decode_b64_bytes(
            item.wrapped_slice_b64,
            field_name="wrapped_slice_b64",
            min_len=1,
            max_len=MAX_TABLE_WRAPPED_SLICE_BYTES,
        )
        sender_sig = decode_b64_bytes(
            item.sender_sig_b64,
            field_name="sender_sig_b64",
            exact_len=HYBRID_SIG_LEN,
        )
        aad = build_table_slice_aad(
            ch_id,
            table_id,
            payload.table_epoch,
            payload.seat_index,
            payload.sender_device_id,
            item.recipient_device_id,
        )
        sig_payload = aad + b"|" + kem_ct + wrapped_slice
        decoded_items.append(
            (
                item.recipient_user_id,
                item.recipient_device_id,
                kem_ct,
                wrapped_slice,
                sender_sig,
                sig_payload,
            )
        )

    recipient_device_ids = [rec_dev for _, rec_dev, *_ in decoded_items]
    recipient_key_rows = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.device_id.in_(recipient_device_ids),
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalars().all()
    recipient_keys_by_device = {row.device_id: row for row in recipient_key_rows}
    for rec_uid, rec_dev, *_ in decoded_items:
        key_row = recipient_keys_by_device.get(rec_dev)
        if key_row is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Active recipient device not found: {rec_dev}",
            )
        if key_row.user_id != rec_uid:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Device {rec_dev} does not belong to recipient_user_id {rec_uid}",
            )

    sender_user_id = auth.user.id
    sender_device_id = payload.sender_device_id
    await db.close()

    sem = asyncio.Semaphore(_TABLE_SIG_VERIFY_CONCURRENCY)

    async def _verify_one(sig_payload: bytes, sender_sig: bytes) -> bool:
        async with sem:
            return await sig_verify_async(
                sender_ik_sig_pub,
                sig_payload,
                sender_sig,
                domain_prefix=TABLE_SLICE_SIG_DOMAIN,
            )

    verify_results = await asyncio.gather(
        *(
            _verify_one(sig_payload, sender_sig)
            for _, _, _, _, sender_sig, sig_payload in decoded_items
        )
    )
    for (_, rec_dev, _, _, _, _), is_valid in zip(decoded_items, verify_results, strict=True):
        if not is_valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid sender_sig for recipient device {rec_dev}",
            )

    now = datetime.now(UTC)
    records = [
        TableSliceRecord(
            channel_id=str(ch_id).lower(),
            table_id=table_id,
            table_epoch=payload.table_epoch,
            seat_index=payload.seat_index,
            sender_user_id=str(sender_user_id).lower(),
            sender_device_id=str(sender_device_id).lower(),
            sender_ik_sig_pub=sender_ik_sig_pub,
            recipient_user_id=str(rec_uid).lower(),
            recipient_device_id=str(rec_dev).lower(),
            kem_ciphertext=kem_ct,
            wrapped_slice=wrapped_slice,
            sender_sig=sender_sig,
            created_at=now,
        )
        for rec_uid, rec_dev, kem_ct, wrapped_slice, sender_sig, _ in decoded_items
    ]

    try:
        stored_records = await room_state.store_table_slices(
            ch_id,
            table_id,
            payload.table_epoch,
            payload.seat_index,
            sender_user_id,
            records,
        )
    except TableNotOpenError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=str(exc),
        ) from exc
    except TableNotSeatedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_seated_at_table",
        ) from exc
    except TableRecipientNotSeatedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="recipient_not_in_table_seat",
        ) from exc
    except (TableEpochMismatchError, TableSliceConflictError) as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=str(exc),
        ) from exc

    for rec in stored_records:
        await ws_hub.send_to_user(
            rec.recipient_user_id,
            "table_private_slice",
            _table_slice_record_to_dict(rec),
            device_id=rec.recipient_device_id,
        )

    return UploadTableSlicesResponse(
        channel_id=str(ch_id),
        table_id=table_id,
        table_epoch=payload.table_epoch,
        seat_index=payload.seat_index,
        stored_count=len(stored_records),
    )


@router.get("/tables/{table_id}/slices", response_model=list[TableSlicePublic])
async def get_table_slices(
    channel_id: UUID,
    table_id: str,
    request: Request,
    epoch: int | None = Query(default=None, ge=1),
    device_id: UUID | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[TableSlicePublic]:
    """Fetch ephemeral PQ-wrapped private seat slices for the caller's device & seat."""
    ensure_not_bot(auth, "Bots cannot fetch tabletop private slices")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Tabletop sessions are only supported in campfire channels",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to fetch tabletop private slices",
        )
    target_device_id = device_id or auth.device_id
    own_device = (
        await db.execute(
            select(UserIdentityKey.id).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == target_device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if own_device is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot fetch tabletop private slices for another user's or revoked device",
        )
    ch_id = channel.id
    user_id = auth.user.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    try:
        records = await room_state.get_table_slices(
            ch_id,
            table_id,
            user_id,
            target_device_id,
            epoch=epoch,
        )
    except TableNotSeatedError as exc:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="not_seated_at_table",
        ) from exc

    return [TableSlicePublic(**_table_slice_record_to_dict(rec)) for rec in records]

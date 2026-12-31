"""Channels, cryptographic key epochs, and PQ-wrapped CEK envelope endpoints."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import UTC, datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    AiAgentConfig,
    Attachment,
    BotChannelGrant,
    BridgeBotConfig,
    Channel,
    ChannelFederationPeer,
    ChannelKeyEnvelope,
    ChannelKeyEpoch,
    ChannelMember,
    ChannelReadState,
    ChannelTreeKemCommit,
    ChannelTreeKemNode,
    CustomJukeboxTrack,
    DmParticipant,
    DmThread,
    FederatedGuestGrant,
    FederatedPeer,
    HearthTrace,
    ServerSettings,
    User,
    UserIdentityKey,
    effective_username,
)
from campfire_server.federation.service import (
    GuestEvictionPlan,
    can_guest_access_channel,
    enqueue_federation_outbox,
    execute_guest_eviction_post_commit,
    flush_federation_outbox,
    get_active_guest_grant,
    list_guest_accessible_channels,
    revoke_guest_grants_matching,
)
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    CEK_ENVELOPE_SIG_DOMAIN,
    HYBRID_KEM_CT_LEN,
    HYBRID_KEM_PUB_LEN,
    HYBRID_SIG_LEN,
    MAX_MERKLE_PROOF_DEPTH,
    MERKLE_HASH_LEN,
    PQC_TREEKEM_SUITE_VERSION,
    build_cek_envelope_sig_payload,
    compute_merkle_leaf_hash,
    sig_verify_async,
    treekem_dirty_nodes_for_removals,
    treekem_leaf_node_index,
    treekem_max_node_index,
    verify_merkle_batch_sig_async,
    verify_merkle_proof,
    verify_treekem_commit_sig_async,
)
from campfire_server.rooms.livekit_service import LiveKitServiceProtocol, build_room_name
from campfire_server.rooms.manifests import RoomManifestRegistry
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.friends import ensure_dm_not_blocked
from campfire_server.routers.schemas import (
    AiAgentBadgePublic,
    BridgeBadgePublic,
    ChannelType,
    FederationAccessType,
    RoleType,
)
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    check_moderation_hierarchy,
    ensure_not_guest,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.channels")

router = APIRouter(prefix="/api/v1/channels", tags=["channels"])

_TAG_RE = re.compile(r"^[a-z0-9_-]{1,64}$")

_MIN_WRAPPED_CEK_BYTES = AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN  # 28 B minimum
_MAX_WRAPPED_CEK_BYTES = 256
_MAX_ENVELOPE_BATCH = 256
_MAX_NAME_CIPHERTEXT_BYTES = 4096
_ENVELOPE_SIG_VERIFY_CONCURRENCY = 4


class ChannelOccupantPublic(BaseModel):
    user_id: str
    display_name: str = ""


class ChannelPublic(BaseModel):
    id: UUID
    name: str
    name_ciphertext: str | None = None
    type: ChannelType
    position: int
    is_private: bool
    is_archived: bool = False
    is_listed: bool = False
    federation_access: FederationAccessType
    current_key_epoch: int
    cek_rotation_pending: bool = False
    disappearing_ttl_seconds: int | None = None
    theme_tag: str | None = None
    scene_id: str | None = None
    scene_source: str = "builtin"
    scene_sha384: str | None = None
    workshop_id: str | None = None
    max_occupants: int
    occupant_count: int = 0
    occupants: list[ChannelOccupantPublic] = Field(default_factory=list)
    has_bots: bool = False
    bot_count: int = 0
    bot_names: list[str] = Field(default_factory=list)
    ai_agents: list[AiAgentBadgePublic] = Field(default_factory=list)
    active_bridges: list[BridgeBadgePublic] = Field(default_factory=list)
    ember_warmth: float = 0.0
    ember_tier: str = "cold"
    created_at: datetime


class CreateChannelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=100)]
    name_ciphertext: str | None = None
    type: ChannelType
    position: int = Field(default=0, ge=0, le=10_000)
    is_private: bool = False
    is_archived: bool = False
    is_listed: bool = False
    federation_access: FederationAccessType = "local_only"
    theme_tag: str | None = Field(default=None, max_length=64)
    scene_id: str | None = Field(default=None, max_length=64)
    max_occupants: int = Field(default=16, ge=2, le=16)
    member_ids: list[UUID] = Field(default_factory=list, max_length=512)
    creator_device_id: UUID | None = None

    @field_validator("theme_tag")
    @classmethod
    def _validate_theme_tag(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _TAG_RE.fullmatch(value):
            raise ValueError("theme_tag must match ^[a-z0-9_-]{1,64}$")
        return value


class UpdateChannelRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=100)] | None = None
    name_ciphertext: str | None = None
    position: int | None = Field(default=None, ge=0, le=10_000)
    is_private: bool | None = None
    is_archived: bool | None = None
    is_listed: bool | None = None
    federation_access: FederationAccessType | None = None
    theme_tag: str | None = Field(default=None, max_length=64)
    scene_id: str | None = Field(default=None, max_length=64)
    max_occupants: int | None = Field(default=None, ge=2, le=16)

    @field_validator("theme_tag")
    @classmethod
    def _validate_theme_tag(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _TAG_RE.fullmatch(value):
            raise ValueError("theme_tag must match ^[a-z0-9_-]{1,64}$")
        return value


class ChannelMemberPublic(BaseModel):
    user_id: UUID
    username: str
    display_name: str
    role: RoleType
    is_bot: bool
    added_at: datetime


class ChannelMemberPageResponse(BaseModel):
    """Cursor-paginated channel member envelope returned when ``?paginated=true``."""

    items: list[ChannelMemberPublic]
    has_more: bool
    next_cursor: str | None = None


class AddChannelMemberRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    user_id: UUID


class EpochPublic(BaseModel):
    epoch: int
    created_by_device_id: UUID
    rotation_reason: str
    created_at: datetime


class ChannelEpochsResponse(BaseModel):
    channel_id: UUID
    current_key_epoch: int
    epochs: list[EpochPublic]


class CreateEpochRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    epoch: Annotated[int, Field(ge=1)]
    sender_device_id: UUID
    rotation_reason: Annotated[str, Field(min_length=1, max_length=64)] = "manual"


class MerkleProofStep(BaseModel):
    model_config = ConfigDict(extra="forbid")

    hash: Annotated[str, Field(pattern=r"^[0-9a-f]{96}$")]
    side: Literal["L", "R"]


class EnvelopeItemInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient_device_id: UUID
    kem_ciphertext: str
    wrapped_cek: str
    sender_sig: str | None = None
    merkle_proof: list[MerkleProofStep] | None = Field(
        default=None, max_length=MAX_MERKLE_PROOF_DEPTH
    )


class UploadEnvelopesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    epoch: Annotated[int, Field(ge=1)]
    sender_device_id: UUID
    envelopes: Annotated[
        list[EnvelopeItemInput], Field(min_length=1, max_length=_MAX_ENVELOPE_BATCH)
    ]
    mode: Literal["legacy", "merkle_batch"] = "legacy"
    merkle_root: str | None = None
    batch_sig: str | None = None
    leaf_count: Annotated[int, Field(ge=1)] | None = None


class UploadEnvelopesResponse(BaseModel):
    channel_id: UUID
    epoch: int
    stored_count: int
    mode: Literal["legacy", "merkle_batch"] = "legacy"
    merkle_root: str | None = None


class EnvelopePublic(BaseModel):
    channel_id: UUID
    epoch: int
    sender_user_id: UUID
    sender_device_id: UUID
    sender_ik_sig_pub: str
    recipient_device_id: UUID
    kem_ciphertext: str
    wrapped_cek: str
    sender_sig: str
    merkle_root: str | None = None
    merkle_proof: list[MerkleProofStep] | None = None
    merkle_leaf_count: int | None = None
    created_at: datetime


class TreeKemNodeInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_idx: Annotated[int, Field(ge=0)]
    node_pub_b64: str
    encrypted_node_priv_b64: str
    device_id: UUID | None = None


class TreeKemCopathCiphertextInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    node_idx: Annotated[int, Field(ge=0)]
    target_node_idx: Annotated[int, Field(ge=0)]
    kem_ciphertext_b64: str
    wrapped_path_secret_b64: str


class TreeKemCommitRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    epoch: Annotated[int, Field(ge=1)]
    sender_device_id: UUID
    leaf_count: Annotated[int, Field(ge=1)]
    updated_nodes: list[TreeKemNodeInput] = Field(default_factory=list, max_length=256)
    copath_ciphertexts: list[TreeKemCopathCiphertextInput] = Field(
        default_factory=list, max_length=512
    )
    removed_leaf_indices: list[Annotated[int, Field(ge=0)]] = Field(
        default_factory=list, max_length=256
    )
    sender_sig_b64: str
    rotation_reason: Annotated[str, Field(min_length=1, max_length=64)] = "treekem_commit"


class TreeKemNodePublic(BaseModel):
    node_index: int
    device_id: UUID | None = None
    kem_pub: str
    generation_epoch: int
    updated_at: datetime


class TreeKemStateResponse(BaseModel):
    channel_id: UUID
    suite_version: str = PQC_TREEKEM_SUITE_VERSION
    key_distribution_mode: str
    current_key_epoch: int
    leaf_count: int
    nodes: list[TreeKemNodePublic]


class TreeKemCommitPublic(BaseModel):
    channel_id: UUID
    epoch: int
    sender_device_id: UUID
    leaf_count: int
    commit_json: dict[str, Any]
    commit_sig: str
    created_at: datetime


class TreeKemCommitsResponse(BaseModel):
    channel_id: UUID
    suite_version: str = PQC_TREEKEM_SUITE_VERSION
    commits: list[TreeKemCommitPublic]


async def _load_channel_bots_map(
    db: AsyncSession,
    channel_ids: list[UUID],
) -> dict[UUID, list[str]]:
    """Return active, non-banned bot display names granted to each channel."""
    if not channel_ids:
        return {}
    rows = (
        await db.execute(
            select(BotChannelGrant.channel_id, User.display_name)
            .join(User, User.id == BotChannelGrant.bot_user_id)
            .where(
                BotChannelGrant.channel_id.in_(channel_ids),
                User.is_bot.is_(True),
                User.status == "active",
                User.is_banned.is_(False),
            )
            .order_by(User.display_name.asc(), User.username.asc())
        )
    ).all()
    mapping: dict[UUID, list[str]] = {}
    for ch_id, display_name in rows:
        mapping.setdefault(ch_id, []).append(display_name)
    return mapping


async def _load_channel_ai_agents_map(
    db: AsyncSession,
    channel_ids: list[UUID],
) -> dict[UUID, list[AiAgentBadgePublic]]:
    """Return active, non-banned AI agent badge metadata granted to each channel."""
    if not channel_ids:
        return {}
    rows = (
        await db.execute(
            select(
                BotChannelGrant.channel_id,
                User.id,
                User.username,
                User.display_name,
                AiAgentConfig.provider_type,
                AiAgentConfig.provider_label,
            )
            .join(User, User.id == BotChannelGrant.bot_user_id)
            .join(AiAgentConfig, AiAgentConfig.bot_user_id == User.id)
            .where(
                BotChannelGrant.channel_id.in_(channel_ids),
                User.is_bot.is_(True),
                User.status == "active",
                User.is_banned.is_(False),
            )
            .order_by(User.display_name.asc(), User.username.asc())
        )
    ).all()
    mapping: dict[UUID, list[AiAgentBadgePublic]] = {}
    for ch_id, bot_uid, username, display_name, provider_type, provider_label in rows:
        mapping.setdefault(ch_id, []).append(
            AiAgentBadgePublic(
                bot_user_id=bot_uid,
                username=username,
                display_name=display_name,
                provider_type=provider_type,  # type: ignore[arg-type]
                provider_label=provider_label,
            )
        )
    return mapping


async def _load_channel_bridges_map(
    db: AsyncSession,
    channel_ids: list[UUID],
) -> dict[UUID, list[BridgeBadgePublic]]:
    """Return active, non-banned bridge bot badge metadata granted to each channel."""
    if not channel_ids:
        return {}
    rows = (
        await db.execute(
            select(
                BotChannelGrant.channel_id,
                User.id,
                User.username,
                User.display_name,
                BridgeBotConfig.network,
                BridgeBotConfig.network_label,
            )
            .join(User, User.id == BotChannelGrant.bot_user_id)
            .join(BridgeBotConfig, BridgeBotConfig.bot_user_id == User.id)
            .where(
                BotChannelGrant.channel_id.in_(channel_ids),
                User.is_bot.is_(True),
                User.status == "active",
                User.is_banned.is_(False),
            )
            .order_by(User.display_name.asc(), User.username.asc())
        )
    ).all()
    mapping: dict[UUID, list[BridgeBadgePublic]] = {}
    for ch_id, bot_uid, username, display_name, network, network_label in rows:
        mapping.setdefault(ch_id, []).append(
            BridgeBadgePublic(
                bot_user_id=bot_uid,
                username=username,
                display_name=display_name,
                network=network,  # type: ignore[arg-type]
                network_label=network_label,
            )
        )
    return mapping


def _channel_to_public(
    row: Channel,
    *,
    occupant_count: int = 0,
    occupants: list[ChannelOccupantPublic] | list[dict[str, str]] | None = None,
    bot_names: list[str] | None = None,
    ai_agents: list[AiAgentBadgePublic] | None = None,
    active_bridges: list[BridgeBadgePublic] | None = None,
) -> ChannelPublic:
    names = list(bot_names) if bot_names else []
    badges = list(ai_agents) if ai_agents else []
    bridges = list(active_bridges) if active_bridges else []
    occ_list = [
        ChannelOccupantPublic(**item) if isinstance(item, dict) else item
        for item in (occupants or [])
    ]
    from campfire_server.routers.traces import compute_decayed_ember_warmth

    warmth, tier = compute_decayed_ember_warmth(
        float(row.ember_score or 0.0),
        row.ember_updated_at,
        datetime.now(UTC),
    )
    return ChannelPublic(
        id=row.id,
        name=row.name,
        name_ciphertext=b64_encode(row.name_ciphertext) if row.name_ciphertext else None,
        type=row.type,  # type: ignore[arg-type]
        position=row.position,
        is_private=row.is_private,
        is_archived=bool(row.is_archived),
        is_listed=bool(row.is_listed),
        federation_access=row.federation_access,  # type: ignore[arg-type]
        current_key_epoch=row.current_key_epoch,
        cek_rotation_pending=row.cek_rotation_pending,
        disappearing_ttl_seconds=row.disappearing_ttl_seconds,
        theme_tag=row.theme_tag,
        scene_id=row.scene_id,
        scene_source=row.scene_source or "builtin",
        scene_sha384=row.scene_sha384,
        workshop_id=row.workshop_id,
        max_occupants=row.max_occupants,
        occupant_count=occupant_count,
        occupants=occ_list,
        has_bots=bool(names),
        bot_count=len(names),
        bot_names=names,
        ai_agents=badges,
        active_bridges=bridges,
        ember_warmth=warmth,
        ember_tier=tier,
        created_at=row.created_at,
    )


async def ensure_channel_access(
    db: AsyncSession,
    channel_id: UUID,
    user_id: UUID,
    *,
    is_bot: bool | None = None,
    scoped_channel_id: UUID | None = None,
) -> Channel:
    """Load a channel and enforce bot default-deny + membership for private/DM channels."""
    channel = await db.get(Channel, channel_id)
    if channel is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    if is_bot is None:
        user = await db.get(User, user_id)
        is_bot = bool(user is not None and user.is_bot)
    else:
        user = None
    if is_bot:
        if channel.type == "dm":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bots cannot access direct message channels",
            )
        grant = await db.get(BotChannelGrant, (user_id, channel.id))
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bot is not granted access to this channel",
            )
        return channel
    if user is None:
        user = await db.get(User, user_id)
    if user is not None and (user.is_remote or user.role == "guest"):
        if scoped_channel_id is not None and channel.id != scoped_channel_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="passport_channel_scope_mismatch",
            )
        if not await can_guest_access_channel(db, user, channel):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Guest access to this channel is not permitted",
            )
        return channel
    if channel.is_private or channel.type == "dm":
        membership = await db.get(ChannelMember, (channel.id, user_id))
        if membership is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not a member of this private channel",
            )
    return channel


async def require_active_device(
    db: AsyncSession, user_id: UUID, device_id: UUID
) -> UserIdentityKey:
    """Verify that ``device_id`` belongs to ``user_id`` and has not been revoked."""
    key_row = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == user_id,
                UserIdentityKey.device_id == device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if key_row is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active registered identity key not found for device",
        )
    return key_row


@router.get("", response_model=list[ChannelPublic])
async def list_channels(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ChannelPublic]:
    if auth.user.is_bot:
        granted_channel_ids = select(BotChannelGrant.channel_id).where(
            BotChannelGrant.bot_user_id == auth.user.id
        )
        stmt = (
            select(Channel)
            .where(
                Channel.type != "dm",
                Channel.id.in_(granted_channel_ids),
            )
            .order_by(Channel.position.asc(), Channel.created_at.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
    elif auth.role == "guest" or auth.user.is_remote:
        rows = await list_guest_accessible_channels(db, auth.user)
        if auth.scoped_channel_id is not None:
            rows = [ch for ch in rows if ch.id == auth.scoped_channel_id]
    else:
        member_channel_ids = select(ChannelMember.channel_id).where(
            ChannelMember.user_id == auth.user.id
        )
        stmt = (
            select(Channel)
            .where(
                Channel.type != "dm",
                (Channel.is_private.is_(False)) | (Channel.id.in_(member_channel_ids)),
            )
            .order_by(Channel.position.asc(), Channel.created_at.asc())
        )
        rows = (await db.execute(stmt)).scalars().all()
    row_ids = [row.id for row in rows]
    bots_by_channel = await _load_channel_bots_map(db, row_ids)
    ai_agents_by_channel = await _load_channel_ai_agents_map(db, row_ids)
    bridges_by_channel = await _load_channel_bridges_map(db, row_ids)
    room_state = getattr(request.app.state, "room_state", None)
    return [
        _channel_to_public(
            row,
            occupant_count=(
                await room_state.aoccupancy_count(row.id) if room_state is not None else 0
            ),
            occupants=(
                await room_state.aoccupant_summaries(row.id)
                if room_state is not None and row.type == "video"
                else None
            ),
            bot_names=bots_by_channel.get(row.id),
            ai_agents=ai_agents_by_channel.get(row.id),
            active_bridges=bridges_by_channel.get(row.id),
        )
        for row in rows
    ]


@router.get("/{channel_id}", response_model=ChannelPublic)
async def get_channel(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelPublic:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and auth.scoped_channel_id is not None
        and channel_id != auth.scoped_channel_id
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="passport_channel_scope_mismatch",
        )
    channel = await ensure_channel_access(
        db,
        channel_id,
        auth.user.id,
        is_bot=auth.user.is_bot,
        scoped_channel_id=auth.scoped_channel_id,
    )
    bots_by_channel = await _load_channel_bots_map(db, [channel.id])
    ai_agents_by_channel = await _load_channel_ai_agents_map(db, [channel.id])
    bridges_by_channel = await _load_channel_bridges_map(db, [channel.id])
    room_state = getattr(request.app.state, "room_state", None)
    return _channel_to_public(
        channel,
        occupant_count=(
            await room_state.aoccupancy_count(channel.id) if room_state is not None else 0
        ),
        occupants=(
            await room_state.aoccupant_summaries(channel.id)
            if room_state is not None and channel.type == "video"
            else None
        ),
        bot_names=bots_by_channel.get(channel.id),
        ai_agents=ai_agents_by_channel.get(channel.id),
        active_bridges=bridges_by_channel.get(channel.id),
    )


@router.post("", response_model=ChannelPublic, status_code=status.HTTP_201_CREATED)
async def create_channel(
    payload: CreateChannelRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelPublic:
    cfg: Settings = request.app.state.settings
    name_ct: bytes | None = None
    if payload.name_ciphertext is not None:
        name_ct = decode_b64_bytes(
            payload.name_ciphertext,
            field_name="name_ciphertext",
            min_len=1,
            max_len=_MAX_NAME_CIPHERTEXT_BYTES,
        )

    if payload.creator_device_id is not None:
        await require_active_device(db, auth.user.id, payload.creator_device_id)

    member_set = set(payload.member_ids)
    if member_set:
        valid_member_rows = (
            await db.execute(
                select(User.id).where(
                    User.id.in_(member_set),
                    User.is_banned.is_(False),
                    User.is_remote.is_(False),
                    User.status == "active",
                )
            )
        ).scalars().all()
        if set(valid_member_rows) != member_set:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="One or more member_ids are unknown, inactive, or banned",
            )

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    scene_id = payload.scene_id
    scene_source = "builtin"
    scene_sha384: str | None = None
    workshop_id: str | None = None
    theme_tag = payload.theme_tag
    if payload.type == "campfire":
        if scene_id is None:
            server_cfg = await db.get(ServerSettings, 1)
            scene_id = (
                server_cfg.default_campfire_scene_id
                if server_cfg is not None and server_cfg.default_campfire_scene_id
                else (cfg.default_campfire_scene_id or "retro_forest_camp_2d_v1")
            )
        manifest = manifests.get(scene_id)
        if manifest is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown campfire scene_id '{scene_id}'",
            )
        scene_source = manifest.scene_source
        scene_sha384 = manifest.scene_sha384
        workshop_id = manifest.workshop_id
        if "theme_tag" not in payload.model_fields_set and manifest.theme_tag:
            theme_tag = manifest.theme_tag
    elif scene_id is not None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="scene_id is only allowed on campfire channels",
        )

    if payload.is_listed and (
        payload.is_private or payload.type == "dm" or payload.federation_access == "local_only"
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "is_listed may only be enabled on public, non-DM channels with "
                "federation_access set to federated_public or federated_allowlist"
            ),
        )

    if payload.is_archived and payload.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="DM channels cannot be archived",
        )

    channel = Channel(
        name=payload.name.strip(),
        name_ciphertext=name_ct,
        type=payload.type,
        position=payload.position,
        is_private=payload.is_private,
        is_archived=payload.is_archived,
        is_listed=payload.is_listed,
        federation_access=payload.federation_access,
        current_key_epoch=1,
        theme_tag=theme_tag,
        scene_id=scene_id,
        scene_source=scene_source,
        scene_sha384=scene_sha384,
        workshop_id=workshop_id,
        max_occupants=payload.max_occupants,
    )
    db.add(channel)
    await db.flush()

    if payload.is_private:
        member_set.add(auth.user.id)
    for member_id in member_set:
        db.add(ChannelMember(channel_id=channel.id, user_id=member_id))

    if payload.creator_device_id is not None:
        db.add(
            ChannelKeyEpoch(
                channel_id=channel.id,
                epoch=1,
                created_by_device_id=payload.creator_device_id,
                rotation_reason="initial",
            )
        )

    await db.commit()
    await db.refresh(channel)
    from campfire_server.federation.discovery import invalidate_local_server_card_cache

    invalidate_local_server_card_cache(request.app.state)

    ch_public = _channel_to_public(channel)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        target_members = {str(uid).lower() for uid in member_set} if channel.is_private else None
        await ws_hub.broadcast_channel(
            channel.id,
            target_members,
            "channel_created",
            {"channel": ch_public.model_dump(mode="json")},
        )
    return ch_public


@router.patch("/{channel_id}", response_model=ChannelPublic)
async def update_channel(
    channel_id: UUID,
    payload: UpdateChannelRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelPublic:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    fields = payload.model_fields_set

    if "name" in fields and payload.name is not None:
        stripped = payload.name.strip()
        if not stripped:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Channel name cannot be empty",
            )
        channel.name = stripped
    if "name_ciphertext" in fields:
        if payload.name_ciphertext is None:
            channel.name_ciphertext = None
        else:
            channel.name_ciphertext = decode_b64_bytes(
                payload.name_ciphertext,
                field_name="name_ciphertext",
                min_len=1,
                max_len=_MAX_NAME_CIPHERTEXT_BYTES,
            )
    if "position" in fields and payload.position is not None:
        channel.position = payload.position
    was_fed_access = channel.federation_access
    if "federation_access" in fields and payload.federation_access is not None:
        channel.federation_access = payload.federation_access
    fed_access_narrowed = (
        "federation_access" in fields
        and payload.federation_access is not None
        and (
            (payload.federation_access == "local_only" and was_fed_access != "local_only")
            or (
                payload.federation_access == "federated_allowlist"
                and was_fed_access in ("federated_public", "open_guests", "peered_only")
            )
            or (
                payload.federation_access == "peered_only"
                and was_fed_access == "open_guests"
            )
        )
    )
    if "theme_tag" in fields:
        channel.theme_tag = payload.theme_tag
    if "max_occupants" in fields and payload.max_occupants is not None:
        channel.max_occupants = payload.max_occupants
    if "scene_id" in fields:
        if channel.type == "campfire":
            if payload.scene_id is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Campfire channel requires a valid scene_id",
                )
            manifest = manifests.get(payload.scene_id)
            if manifest is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Unknown campfire scene_id '{payload.scene_id}'",
                )
            if payload.scene_id != channel.scene_id and "theme_tag" not in fields:
                channel.theme_tag = manifest.theme_tag or None
            channel.scene_source = manifest.scene_source
            channel.scene_sha384 = manifest.scene_sha384
            channel.workshop_id = manifest.workshop_id
        elif payload.scene_id is not None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="scene_id is only allowed on campfire channels",
            )
        else:
            channel.scene_source = "builtin"
            channel.scene_sha384 = None
            channel.workshop_id = None
        channel.scene_id = payload.scene_id

    if "is_archived" in fields and payload.is_archived is not None:
        channel.is_archived = payload.is_archived

    was_private = channel.is_private
    flipped_to_private = False
    if "is_private" in fields and payload.is_private is not None:
        channel.is_private = payload.is_private
        if not was_private and channel.is_private:
            flipped_to_private = True
            channel.cek_rotation_pending = True

    if "is_listed" in fields and payload.is_listed is not None:
        if payload.is_listed and (
            channel.is_private
            or channel.type == "dm"
            or channel.federation_access == "local_only"
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    "is_listed may only be enabled on public, non-DM channels with "
                    "federation_access set to federated_public or federated_allowlist"
                ),
            )
        channel.is_listed = payload.is_listed
    elif (
        channel.is_private
        or channel.type == "dm"
        or channel.federation_access == "local_only"
    ):
        channel.is_listed = False

    if flipped_to_private:
        existing_member = await db.get(ChannelMember, (channel.id, auth.user.id))
        if existing_member is None:
            db.add(ChannelMember(channel_id=channel.id, user_id=auth.user.id))

    guest_eviction_plan: GuestEvictionPlan | None = None
    if flipped_to_private or (
        fed_access_narrowed and channel.federation_access == "local_only"
    ):
        guest_eviction_plan = await revoke_guest_grants_matching(db, channel=channel)
    elif fed_access_narrowed and channel.federation_access == "peered_only":
        peered_stmt = select(FederatedPeer.domain).where(FederatedPeer.status == "peered")
        if channel.type == "text":
            peered_stmt = peered_stmt.where(FederatedPeer.allow_text_channels.is_(True))
        elif channel.type in ("campfire", "video"):
            peered_stmt = peered_stmt.where(FederatedPeer.allow_campfires.is_(True))
        allowed_doms = set((await db.execute(peered_stmt)).scalars().all())
        guest_eviction_plan = await revoke_guest_grants_matching(
            db,
            channel=channel,
            exclude_peer_domains=allowed_doms,
        )
    elif fed_access_narrowed and channel.federation_access == "federated_allowlist":
        allowed_doms = set(
            (
                await db.execute(
                    select(ChannelFederationPeer.peer_domain).where(
                        ChannelFederationPeer.channel_id == channel.id
                    )
                )
            ).scalars().all()
        )
        guest_eviction_plan = await revoke_guest_grants_matching(
            db,
            channel=channel,
            exclude_peer_domains=allowed_doms,
        )

    await db.commit()
    await db.refresh(channel)
    from campfire_server.federation.discovery import invalidate_local_server_card_cache

    invalidate_local_server_card_cache(request.app.state)

    ch_id = channel.id
    ch_type = channel.type
    ch_is_private = channel.is_private
    ch_current_epoch = channel.current_key_epoch
    ch_max_occupants = channel.max_occupants
    target_members: set[str] | None = None
    if ch_is_private:
        m_rows = (
            await db.execute(
                select(ChannelMember.user_id).where(ChannelMember.channel_id == ch_id)
            )
        ).scalars().all()
        target_members = {str(uid).lower() for uid in m_rows}

    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    lk_service: LiveKitServiceProtocol | None = getattr(request.app.state, "livekit_service", None)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    bots_by_channel = await _load_channel_bots_map(db, [ch_id])
    ai_agents_by_channel = await _load_channel_ai_agents_map(db, [ch_id])
    bridges_by_channel = await _load_channel_bridges_map(db, [ch_id])
    ch_public = _channel_to_public(
        channel,
        occupant_count=await room_state.aoccupancy_count(ch_id) if room_state is not None else 0,
        bot_names=bots_by_channel.get(ch_id),
        ai_agents=ai_agents_by_channel.get(ch_id),
        active_bridges=bridges_by_channel.get(ch_id),
    )
    # Release DB connection before LiveKit RPCs and WS broadcasts.
    await db.close()

    if guest_eviction_plan is not None and (
        guest_eviction_plan.affected_channels or guest_eviction_plan.revoked_user_ids
    ):
        await execute_guest_eviction_post_commit(
            request.app.state,
            guest_eviction_plan,
            reason="visibility_changed" if flipped_to_private else "federation_access_changed",
        )

    if flipped_to_private and ch_type in ("campfire", "video") and room_state is not None:
        allowed_members = target_members or set()
        evicted_ids = [
            occ_uid
            for occ_uid in sorted(await room_state.aoccupant_ids(ch_id))
            if occ_uid not in allowed_members
        ]
        room_name = build_room_name(ch_id)
        for occ_uid in evicted_ids:
            if lk_service is not None:
                try:
                    await lk_service.remove_participant(room_name, occ_uid)
                except Exception as exc:
                    logger.warning(
                        "failed removing non-member from channel flipped to private",
                        extra={
                            "room_name": room_name,
                            "target_user_id": occ_uid,
                            "error": type(exc).__name__,
                        },
                    )
            leave_result = await room_state.mark_left(ch_id, occ_uid)
            if ws_hub is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    target_members,
                    "member_kicked",
                    {
                        "channel_id": str(ch_id),
                        "target_user_id": occ_uid,
                        "banned": False,
                    },
                )
                if leave_result.released_surface_id is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "stream_surface_unbound",
                        {
                            "channel_id": str(ch_id),
                            "surface_id": leave_result.released_surface_id,
                            "user_id": occ_uid,
                        },
                        exclude_user_id=occ_uid,
                    )
                if leave_result.stopped_stream:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "stream_stopped",
                        {
                            "channel_id": str(ch_id),
                            "user_id": occ_uid,
                            "released_surface_id": leave_result.released_surface_id,
                        },
                        exclude_user_id=occ_uid,
                    )
                if leave_result.released_seat_id is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "seat_updated",
                        {
                            "channel_id": str(ch_id),
                            "seat_id": leave_result.released_seat_id,
                            "user_id": None,
                        },
                        exclude_user_id=occ_uid,
                    )
                if leave_result.exited_booth is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "booth_state_changed",
                        leave_result.exited_booth,
                        exclude_user_id=occ_uid,
                    )
                for table_summary in leave_result.tables_updated:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "table_session_updated",
                        {
                            "channel_id": str(ch_id),
                            "table": table_summary,
                            "actor_user_id": occ_uid,
                        },
                        exclude_user_id=occ_uid,
                    )
                if leave_result.bard_updated is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "bard_state_updated",
                        {
                            "channel_id": str(ch_id),
                            "bard": leave_result.bard_updated,
                            "actor_user_id": occ_uid,
                        },
                        exclude_user_id=occ_uid,
                    )
                if leave_result.cowatch_updated is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "cowatch_state_updated",
                        {
                            "channel_id": str(ch_id),
                            "cowatch": leave_result.cowatch_updated,
                            "actor_user_id": occ_uid,
                        },
                        exclude_user_id=occ_uid,
                    )
                if leave_result.released_toast:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "toast_updated",
                        {
                            "channel_id": str(ch_id),
                            "active": False,
                            "actor_id": occ_uid,
                            "expires_at": None,
                        },
                        exclude_user_id=occ_uid,
                    )
                if leave_result.removed:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        target_members,
                        "occupancy_update",
                        {
                            "channel_id": str(ch_id),
                            "occupant_count": leave_result.occupant_count,
                            "max_occupants": ch_max_occupants,
                            "occupants": await room_state.aoccupant_summaries(ch_id),
                        },
                        exclude_user_id=occ_uid,
                    )
        ch_public.occupant_count = await room_state.aoccupancy_count(ch_id)

    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            target_members,
            "channel_updated",
            {"channel": ch_public.model_dump(mode="json")},
        )
        if flipped_to_private:
            await ws_hub.broadcast_channel(
                ch_id,
                target_members,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": ch_current_epoch,
                    "next_epoch": ch_current_epoch + 1,
                    "reason": "visibility_changed",
                    "excluded_user_id": None,
                    "excluded_device_id": None,
                },
            )
    return ch_public


@router.delete("/{channel_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_channel(
    channel_id: UUID,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )

    target_members: set[str] | None = None
    if channel.is_private:
        m_rows = (
            await db.execute(
                select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
            )
        ).scalars().all()
        target_members = {str(uid).lower() for uid in m_rows}

    att_paths = (
        await db.execute(
            select(Attachment.storage_uuid_path, Attachment.preview_uuid_path).where(
                Attachment.channel_id == channel.id
            )
        )
    ).all()
    files_to_unlink: list[str] = []
    for storage_path, preview_path in att_paths:
        if storage_path:
            files_to_unlink.append(storage_path)
        if preview_path:
            files_to_unlink.append(preview_path)

    jukebox_paths = (
        await db.execute(
            select(CustomJukeboxTrack.storage_uuid_path).where(
                CustomJukeboxTrack.channel_id == channel.id,
                CustomJukeboxTrack.storage_uuid_path.is_not(None),
            )
        )
    ).scalars().all()
    for jb_path in jukebox_paths:
        if jb_path:
            files_to_unlink.append(jb_path)

    trace_paths = (
        await db.execute(
            select(HearthTrace.storage_uuid_path).where(
                HearthTrace.channel_id == channel.id,
                HearthTrace.storage_uuid_path.is_not(None),
            )
        )
    ).scalars().all()
    for tr_path in trace_paths:
        if tr_path:
            files_to_unlink.append(tr_path)

    cfg: Settings = request.app.state.settings
    await db.delete(channel)
    await db.commit()
    from campfire_server.federation.discovery import invalidate_local_server_card_cache

    invalidate_local_server_card_cache(request.app.state)
    # Release DB connection before disk cleanup, room cleanup, LiveKit RPCs, and WS broadcasts.
    await db.close()

    if files_to_unlink:
        from campfire_server.routers.attachments import safe_unlink_upload

        for stored_path in files_to_unlink:
            await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)

    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    lk_service: LiveKitServiceProtocol | None = getattr(request.app.state, "livekit_service", None)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)

    if room_state is not None:
        finished = await room_state.mark_room_finished(channel_id)
        if hasattr(room_state, "delete_channel_state"):
            await room_state.delete_channel_state(channel_id)
        if lk_service is not None and finished.removed_occupant_ids:
            room_name = build_room_name(channel_id)
            for occ_uid in finished.removed_occupant_ids:
                try:
                    await lk_service.remove_participant(room_name, occ_uid)
                except Exception as exc:
                    logger.warning(
                        "failed removing participant from deleted channel",
                        extra={
                            "room_name": room_name,
                            "target_user_id": occ_uid,
                            "error": type(exc).__name__,
                        },
                    )
        if ws_hub is not None:
            for surface_id in finished.released_surface_ids:
                await ws_hub.broadcast_channel(
                    channel_id,
                    target_members,
                    "stream_surface_unbound",
                    {
                        "channel_id": str(channel_id),
                        "surface_id": surface_id,
                        "user_id": finished.released_surface_holders.get(surface_id),
                    },
                )
            for stream_user_id in finished.stopped_stream_user_ids:
                await ws_hub.broadcast_channel(
                    channel_id,
                    target_members,
                    "stream_stopped",
                    {
                        "channel_id": str(channel_id),
                        "user_id": stream_user_id,
                        "released_surface_id": finished.stopped_stream_releases.get(
                            stream_user_id
                        ),
                    },
                )
            if finished.bard_updated is not None:
                await ws_hub.broadcast_channel(
                    channel_id,
                    target_members,
                    "bard_state_updated",
                    {
                        "channel_id": str(channel_id),
                        "bard": finished.bard_updated,
                        "actor_user_id": None,
                    },
                )
            if finished.cowatch_updated is not None:
                await ws_hub.broadcast_channel(
                    channel_id,
                    target_members,
                    "cowatch_state_updated",
                    {
                        "channel_id": str(channel_id),
                        "cowatch": finished.cowatch_updated,
                        "actor_user_id": None,
                    },
                )
            for table_summary in finished.tables_updated:
                await ws_hub.broadcast_channel(
                    channel_id,
                    target_members,
                    "table_session_updated",
                    {
                        "channel_id": str(channel_id),
                        "table": table_summary,
                        "actor_user_id": None,
                    },
                )

    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            channel_id,
            target_members,
            "channel_deleted",
            {"channel_id": str(channel_id)},
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/{channel_id}/members",
    response_model=list[ChannelMemberPublic] | ChannelMemberPageResponse,
)
async def list_channel_members(
    channel_id: UUID,
    paginated: bool = Query(default=False),
    limit: int = Query(default=200, ge=1, le=200),
    after_id: UUID | None = Query(default=None),  # noqa: B008
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ChannelMemberPublic] | ChannelMemberPageResponse:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    has_more = False
    next_cursor: str | None = None
    if channel.is_private:
        stmt = (
            select(User, ChannelMember.added_at)
            .join(ChannelMember, ChannelMember.user_id == User.id)
            .where(
                ChannelMember.channel_id == channel.id,
                User.is_remote.is_(False),
            )
        )
        if paginated:
            if after_id is not None:
                stmt = stmt.where(User.id > after_id)
            stmt = stmt.order_by(User.id.asc()).limit(limit + 1)
        else:
            stmt = stmt.order_by(ChannelMember.added_at.asc())
        rows = list((await db.execute(stmt)).all())
        if paginated and len(rows) > limit:
            has_more = True
            rows = rows[:limit]
        if paginated and has_more and rows:
            next_cursor = str(rows[-1][0].id)
        items = [
            ChannelMemberPublic(
                user_id=user.id,
                username=effective_username(user),
                display_name=user.display_name,
                role=user.role,  # type: ignore[arg-type]
                is_bot=user.is_bot,
                added_at=added_at,
            )
            for user, added_at in rows
        ]
        if paginated:
            return ChannelMemberPageResponse(
                items=items,
                has_more=has_more,
                next_cursor=next_cursor,
            )
        return items

    stmt_pub = select(User).where(
        User.is_banned.is_(False),
        User.is_remote.is_(False),
        User.status == "active",
    )
    if paginated:
        if after_id is not None:
            stmt_pub = stmt_pub.where(User.id > after_id)
        stmt_pub = stmt_pub.order_by(User.id.asc()).limit(limit + 1)
    else:
        stmt_pub = stmt_pub.order_by(User.created_at.asc())
    users = list((await db.execute(stmt_pub)).scalars().all())
    if paginated and len(users) > limit:
        has_more = True
        users = users[:limit]
    if paginated and has_more and users:
        next_cursor = str(users[-1].id)
    items = [
        ChannelMemberPublic(
            user_id=user.id,
            username=effective_username(user),
            display_name=user.display_name,
            role=user.role,  # type: ignore[arg-type]
            is_bot=user.is_bot,
            added_at=user.created_at,
        )
        for user in users
    ]
    if paginated:
        return ChannelMemberPageResponse(
            items=items,
            has_more=has_more,
            next_cursor=next_cursor,
        )
    return items


@router.post(
    "/{channel_id}/members",
    response_model=ChannelMemberPublic,
    status_code=status.HTTP_201_CREATED,
)
async def add_channel_member(
    channel_id: UUID,
    payload: AddChannelMemberRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelMemberPublic:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if not channel.is_private:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit member management only applies to private channels",
        )
    target = await db.get(User, payload.user_id)
    if target is None or target.is_banned or target.status != "active":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active user not found",
        )
    if target.is_remote:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Remote federated shadow users cannot be added as channel members",
        )
    existing = await db.get(ChannelMember, (channel.id, target.id))
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this channel",
        )

    membership = ChannelMember(channel_id=channel.id, user_id=target.id)
    db.add(membership)
    if int(channel.last_message_seq) > 0 and not target.is_bot:
        bind = db.get_bind()
        if bind.dialect.name == "sqlite":
            from sqlalchemy.dialects.sqlite import insert as dialect_insert
        else:
            from sqlalchemy.dialects.postgresql import insert as dialect_insert
        rs_stmt = (
            dialect_insert(ChannelReadState)
            .values(
                user_id=target.id,
                channel_id=channel.id,
                last_read_message_id=None,
                unread_count=0,
                last_read_seq=int(channel.last_message_seq),
                muted=False,
                updated_at=datetime.now(UTC),
            )
            .on_conflict_do_nothing(
                index_elements=[ChannelReadState.user_id, ChannelReadState.channel_id]
            )
        )
        await db.execute(rs_stmt)
    await db.commit()
    await db.refresh(membership)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        m_rows = (
            await db.execute(
                select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
            )
        ).scalars().all()
        target_members = {str(uid).lower() for uid in m_rows}
        await ws_hub.broadcast_channel(
            channel.id,
            target_members,
            "member_updated",
            {
                "user_id": str(target.id),
                "role": target.role,
                "status": target.status,
                "is_banned": target.is_banned,
                "channel_id": str(channel.id),
                "action": "added",
            },
        )

    return ChannelMemberPublic(
        user_id=target.id,
        username=target.username,
        display_name=target.display_name,
        role=target.role,  # type: ignore[arg-type]
        is_bot=target.is_bot,
        added_at=membership.added_at,
    )


@router.delete("/{channel_id}/members/{user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_channel_member(
    channel_id: UUID,
    user_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if not channel.is_private:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Explicit member management only applies to private channels",
        )
    target = await db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.id != auth.user.id:
        check_moderation_hierarchy(auth.role, target.role, "remove")

    del_res = await db.execute(
        delete(ChannelMember).where(
            ChannelMember.channel_id == channel.id,
            ChannelMember.user_id == user_id,
        )
    )
    if (del_res.rowcount or 0) == 0:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User is not a member of this channel",
        )

    ch_id = channel.id
    ch_type = channel.type
    ch_max_occupants = channel.max_occupants
    current_epoch = channel.current_key_epoch
    target_role = target.role
    target_status = target.status
    target_is_banned = target.is_banned
    channel.cek_rotation_pending = True

    remaining_rows = (
        await db.execute(
            select(ChannelMember.user_id).where(ChannelMember.channel_id == ch_id)
        )
    ).scalars().all()
    remaining_members = {str(uid).lower() for uid in remaining_rows}
    await db.commit()
    # Release DB connection before LiveKit RPCs and WS broadcasts.
    await db.close()

    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    lk_service: LiveKitServiceProtocol | None = getattr(request.app.state, "livekit_service", None)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)

    if ch_type in ("campfire", "video"):
        if lk_service is not None:
            room_name = build_room_name(ch_id)
            try:
                await lk_service.remove_participant(room_name, str(user_id).lower())
            except Exception as exc:
                logger.warning(
                    "failed removing participant after private channel removal",
                    extra={
                        "room_name": room_name,
                        "target_user_id": str(user_id),
                        "error": type(exc).__name__,
                    },
                )
        leave_result = (
            await room_state.mark_left(ch_id, user_id) if room_state is not None else None
        )
        if ws_hub is not None:
            await ws_hub.broadcast_channel(
                ch_id,
                remaining_members,
                "member_kicked",
                {
                    "channel_id": str(ch_id),
                    "target_user_id": str(user_id),
                    "banned": False,
                },
            )
            if leave_result is not None and leave_result.released_surface_id is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "stream_surface_unbound",
                    {
                        "channel_id": str(ch_id),
                        "surface_id": leave_result.released_surface_id,
                        "user_id": str(user_id),
                    },
                    exclude_user_id=user_id,
                )
            if leave_result is not None and leave_result.stopped_stream:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "stream_stopped",
                    {
                        "channel_id": str(ch_id),
                        "user_id": str(user_id),
                        "released_surface_id": leave_result.released_surface_id,
                    },
                    exclude_user_id=user_id,
                )
            if leave_result is not None and leave_result.released_seat_id is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "seat_updated",
                    {
                        "channel_id": str(ch_id),
                        "seat_id": leave_result.released_seat_id,
                        "user_id": None,
                    },
                    exclude_user_id=user_id,
                )
            if leave_result is not None and leave_result.exited_booth is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "booth_state_changed",
                    leave_result.exited_booth,
                    exclude_user_id=user_id,
                )
            if leave_result is not None:
                for table_summary in leave_result.tables_updated:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        remaining_members,
                        "table_session_updated",
                        {
                            "channel_id": str(ch_id),
                            "table": table_summary,
                            "actor_user_id": str(user_id),
                        },
                        exclude_user_id=user_id,
                    )
            if leave_result is not None and leave_result.bard_updated is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "bard_state_updated",
                    {
                        "channel_id": str(ch_id),
                        "bard": leave_result.bard_updated,
                        "actor_user_id": str(user_id),
                    },
                    exclude_user_id=user_id,
                )
            if leave_result is not None and leave_result.cowatch_updated is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "cowatch_state_updated",
                    {
                        "channel_id": str(ch_id),
                        "cowatch": leave_result.cowatch_updated,
                        "actor_user_id": str(user_id),
                    },
                    exclude_user_id=user_id,
                )
            if leave_result is not None and leave_result.released_toast:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "toast_updated",
                    {
                        "channel_id": str(ch_id),
                        "active": False,
                        "actor_id": str(user_id),
                        "expires_at": None,
                    },
                    exclude_user_id=user_id,
                )
            if leave_result is not None and leave_result.removed:
                await ws_hub.broadcast_channel(
                    ch_id,
                    remaining_members,
                    "occupancy_update",
                    {
                        "channel_id": str(ch_id),
                        "occupant_count": leave_result.occupant_count,
                        "max_occupants": ch_max_occupants,
                        "occupants": await room_state.aoccupant_summaries(ch_id),
                    },
                    exclude_user_id=user_id,
                )

    if ws_hub is not None:
        ws_hub.clear_channel_subscription(user_id, ch_id)
        await ws_hub.broadcast_channel(
            ch_id,
            remaining_members,
            "cek_rotation_required",
            {
                "channel_id": str(ch_id),
                "current_epoch": current_epoch,
                "next_epoch": current_epoch + 1,
                "reason": "member_removed",
                "excluded_user_id": str(user_id),
                "excluded_device_id": None,
            },
            exclude_user_id=user_id,
        )
        await ws_hub.broadcast_channel(
            ch_id,
            remaining_members | {str(user_id).lower()},
            "member_updated",
            {
                "user_id": str(user_id),
                "role": target_role,
                "status": target_status,
                "is_banned": target_is_banned,
                "channel_id": str(ch_id),
                "action": "removed",
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/{channel_id}/epochs", response_model=ChannelEpochsResponse)
async def list_channel_epochs(
    channel_id: UUID,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelEpochsResponse:
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    rows = (
        await db.execute(
            select(ChannelKeyEpoch)
            .where(ChannelKeyEpoch.channel_id == channel.id)
            .order_by(ChannelKeyEpoch.epoch.asc())
        )
    ).scalars().all()
    return ChannelEpochsResponse(
        channel_id=channel.id,
        current_key_epoch=channel.current_key_epoch,
        epochs=[
            EpochPublic(
                epoch=row.epoch,
                created_by_device_id=row.created_by_device_id,
                rotation_reason=row.rotation_reason,
                created_at=row.created_at,
            )
            for row in rows
        ],
    )


@router.post(
    "/{channel_id}/epochs",
    response_model=EpochPublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_channel_epoch(
    channel_id: UUID,
    payload: CreateEpochRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> EpochPublic:
    await acheck_rate_limit(
        request,
        "channel_epoch",
        limit=10,
        window_seconds=60,
        extra_key=f"{auth.user.id}:{channel_id}",
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    ensure_not_guest(auth, "Guests cannot create channel key epochs")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type == "dm":
        await ensure_dm_not_blocked(db, channel, auth.user.id)
    else:
        if auth.role not in STAFF_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        await ensure_staff_mfa_enrolled(db, auth)
    await require_active_device(db, auth.user.id, payload.sender_device_id)

    # Allow bootstrapping epoch 1 metadata row for seeded channels that have none yet.
    if payload.epoch == 1 and channel.current_key_epoch == 1:
        existing_epoch_1 = await db.get(ChannelKeyEpoch, (channel.id, 1))
        if existing_epoch_1 is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Epoch 1 already exists; advance strictly to current_key_epoch + 1",
            )
        channel.cek_rotation_pending = False
        epoch_row = ChannelKeyEpoch(
            channel_id=channel.id,
            epoch=1,
            created_by_device_id=payload.sender_device_id,
            rotation_reason=payload.rotation_reason,
        )
        db.add(epoch_row)
        try:
            await db.commit()
        except IntegrityError as exc:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Epoch already exists; sync winning epoch envelopes",
            ) from exc
        await db.refresh(epoch_row)
        return EpochPublic(
            epoch=epoch_row.epoch,
            created_by_device_id=epoch_row.created_by_device_id,
            rotation_reason=epoch_row.rotation_reason,
            created_at=epoch_row.created_at,
        )

    expected_next = channel.current_key_epoch + 1
    if payload.epoch != expected_next:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Epoch must advance strictly monotonically to {expected_next}",
        )

    # Atomic compare-and-swap on current_key_epoch prevents fork races.
    cas = await db.execute(
        update(Channel)
        .where(
            Channel.id == channel.id,
            Channel.current_key_epoch == channel.current_key_epoch,
        )
        .values(current_key_epoch=payload.epoch, cek_rotation_pending=False)
    )
    if cas.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent epoch rotation detected; refresh and retry",
        )

    epoch_row = ChannelKeyEpoch(
        channel_id=channel.id,
        epoch=payload.epoch,
        created_by_device_id=payload.sender_device_id,
        rotation_reason=payload.rotation_reason,
    )
    db.add(epoch_row)
    await db.commit()
    await db.refresh(epoch_row)
    return EpochPublic(
        epoch=epoch_row.epoch,
        created_by_device_id=epoch_row.created_by_device_id,
        rotation_reason=epoch_row.rotation_reason,
        created_at=epoch_row.created_at,
    )


@router.post(
    "/{channel_id}/keys/envelopes",
    response_model=UploadEnvelopesResponse,
    status_code=status.HTTP_201_CREATED,
)
@router.post(
    "/{channel_id}/envelopes",
    response_model=UploadEnvelopesResponse,
    status_code=status.HTTP_201_CREATED,
)
async def upload_cek_envelopes(
    channel_id: UUID,
    payload: UploadEnvelopesRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UploadEnvelopesResponse:
    await acheck_rate_limit(
        request,
        "cek_envelopes_upload",
        limit=120,
        window_seconds=60,
        extra_key=f"{auth.user.id}:{channel_id}",
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    ensure_not_guest(auth, "Guests cannot upload channel key envelopes")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type == "dm":
        await ensure_dm_not_blocked(db, channel, auth.user.id)
    else:
        if auth.role not in STAFF_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        await ensure_staff_mfa_enrolled(db, auth)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot upload envelopes yet",
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

    if payload.epoch != channel.current_key_epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Envelopes may only be uploaded for current epoch {channel.current_key_epoch} "
                f"(got {payload.epoch})"
            ),
        )
    epoch_row = await db.get(ChannelKeyEpoch, (channel.id, payload.epoch))
    if epoch_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail=f"Channel epoch {payload.epoch} does not exist; create epoch first",
        )
    if epoch_row.created_by_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the device that created this epoch may upload its envelopes",
        )

    is_merkle_batch = payload.mode == "merkle_batch"
    merkle_root_bytes: bytes | None = None
    batch_sig_bytes: bytes | None = None
    if is_merkle_batch:
        if payload.merkle_root is None or payload.batch_sig is None or payload.leaf_count is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="merkle_batch mode requires merkle_root, batch_sig, and leaf_count",
            )
        if payload.leaf_count != len(payload.envelopes):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"leaf_count ({payload.leaf_count}) does not match "
                    f"envelope batch size ({len(payload.envelopes)})"
                ),
            )
        merkle_root_bytes = decode_b64_bytes(
            payload.merkle_root,
            field_name="merkle_root",
            exact_len=MERKLE_HASH_LEN,
        )
        batch_sig_bytes = decode_b64_bytes(
            payload.batch_sig,
            field_name="batch_sig",
            exact_len=HYBRID_SIG_LEN,
        )

    seen_recipients: set[UUID] = set()
    decoded_items: list[tuple[UUID, bytes, bytes, bytes, bytes, list[dict[str, str]] | None]] = []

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
        wrapped_cek = decode_b64_bytes(
            item.wrapped_cek,
            field_name="wrapped_cek",
            min_len=_MIN_WRAPPED_CEK_BYTES,
            max_len=_MAX_WRAPPED_CEK_BYTES,
        )
        sig_payload = build_cek_envelope_sig_payload(
            str(channel.id),
            payload.epoch,
            str(payload.sender_device_id),
            str(item.recipient_device_id),
            kem_ct,
            wrapped_cek,
        )

        if is_merkle_batch:
            if item.merkle_proof is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=(
                        "merkle_proof is required for each envelope in merkle_batch mode "
                        f"(missing for {item.recipient_device_id})"
                    ),
                )
            proof_dicts: list[dict[str, str]] | None = [
                {"hash": step.hash, "side": step.side}
                for step in item.merkle_proof
            ]
            assert batch_sig_bytes is not None
            sender_sig = batch_sig_bytes
        else:
            if item.sender_sig is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=(
                        f"sender_sig is required for recipient device {item.recipient_device_id}"
                    ),
                )
            sender_sig = decode_b64_bytes(
                item.sender_sig,
                field_name="sender_sig",
                exact_len=HYBRID_SIG_LEN,
            )
            proof_dicts = None

        decoded_items.append(
            (item.recipient_device_id, kem_ct, wrapped_cek, sender_sig, sig_payload, proof_dicts)
        )

    recipient_device_ids = [rec_id for rec_id, *_ in decoded_items]

    # Bulk query 1: load all active recipient identity keys.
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

    # Bulk query 2: enforce private-channel membership and bot channel grants.
    if channel.is_private:
        recipient_user_ids = {row.user_id for row in recipient_keys_by_device.values()}
        member_rows = (
            await db.execute(
                select(ChannelMember.user_id).where(
                    ChannelMember.channel_id == channel.id,
                    ChannelMember.user_id.in_(recipient_user_ids),
                )
            )
        ).scalars().all()
        allowed_user_ids = set(member_rows)
        if channel.type != "dm":
            granted_bot_rows = (
                await db.execute(
                    select(BotChannelGrant.bot_user_id)
                    .join(User, User.id == BotChannelGrant.bot_user_id)
                    .where(
                        BotChannelGrant.channel_id == channel.id,
                        BotChannelGrant.bot_user_id.in_(recipient_user_ids),
                        User.is_bot.is_(True),
                        User.status == "active",
                        User.is_banned.is_(False),
                    )
                )
            ).scalars().all()
            allowed_user_ids.update(granted_bot_rows)
        for rec_id in recipient_device_ids:
            if recipient_keys_by_device[rec_id].user_id not in allowed_user_ids:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Recipient device does not belong to a member of this private channel",
                )
    else:
        recipient_user_ids = {row.user_id for row in recipient_keys_by_device.values()}
        bot_recipient_ids = set(
            (
                await db.execute(
                    select(User.id).where(
                        User.id.in_(recipient_user_ids),
                        User.is_bot.is_(True),
                    )
                )
            ).scalars().all()
        )
        if bot_recipient_ids:
            granted_bot_ids = set(
                (
                    await db.execute(
                        select(BotChannelGrant.bot_user_id)
                        .join(User, User.id == BotChannelGrant.bot_user_id)
                        .where(
                            BotChannelGrant.channel_id == channel.id,
                            BotChannelGrant.bot_user_id.in_(bot_recipient_ids),
                            User.is_bot.is_(True),
                            User.status == "active",
                            User.is_banned.is_(False),
                        )
                    )
                ).scalars().all()
            )
            for rec_id in recipient_device_ids:
                rec_uid = recipient_keys_by_device[rec_id].user_id
                if rec_uid in bot_recipient_ids and rec_uid not in granted_bot_ids:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="Bot recipient is not granted access to this channel",
                    )

    # Zero-history floor for visiting federated guests: reject wrapping below min_epoch
    # or for guests without an active channel grant.
    all_rec_user_ids = {row.user_id for row in recipient_keys_by_device.values()}
    guest_rec_ids = set(
        (
            await db.execute(
                select(User.id).where(
                    User.id.in_(all_rec_user_ids),
                    (User.is_remote.is_(True)) | (User.role == "guest"),
                )
            )
        ).scalars().all()
    )
    if guest_rec_ids and channel.type != "dm":
        now_utc = datetime.now(UTC)
        grant_rows = (
            await db.execute(
                select(FederatedGuestGrant).where(
                    FederatedGuestGrant.channel_id == channel.id,
                    FederatedGuestGrant.user_id.in_(guest_rec_ids),
                )
            )
        ).scalars().all()
        grants_by_uid = {g.user_id: g for g in grant_rows}
        for rec_id in recipient_device_ids:
            rec_uid = recipient_keys_by_device[rec_id].user_id
            if rec_uid not in guest_rec_ids:
                continue
            grant = grants_by_uid.get(rec_uid)
            if grant is None or grant.expires_at.replace(
                tzinfo=UTC if grant.expires_at.tzinfo is None else grant.expires_at.tzinfo
            ) <= now_utc:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Guest recipient does not have an active grant for this channel",
                )
            if payload.epoch < int(grant.min_epoch):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=(
                        f"Cannot wrap envelope for guest at epoch {payload.epoch} "
                        f"below guest min_epoch {grant.min_epoch}"
                    ),
                )

    # Bulk query 3: reject duplicates already stored for (channel_id, epoch).
    existing_rec_rows = (
        await db.execute(
            select(ChannelKeyEnvelope.recipient_device_id).where(
                ChannelKeyEnvelope.channel_id == channel.id,
                ChannelKeyEnvelope.epoch == payload.epoch,
                ChannelKeyEnvelope.recipient_device_id.in_(recipient_device_ids),
            )
        )
    ).scalars().all()
    if existing_rec_rows:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Envelope already exists for epoch {payload.epoch} "
                f"and device {existing_rec_rows[0]}"
            ),
        )

    if is_merkle_batch:
        assert merkle_root_bytes is not None
        assert batch_sig_bytes is not None
        assert payload.leaf_count is not None
        batch_valid = await verify_merkle_batch_sig_async(
            sender_key.ik_sig_pub,
            channel.id,
            payload.epoch,
            payload.sender_device_id,
            merkle_root_bytes,
            payload.leaf_count,
            batch_sig_bytes,
        )
        if not batch_valid:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid batch_sig for Merkle-batch CEK envelope upload",
            )
        for rec_id, _, _, _, sig_payload, proof_dicts in decoded_items:
            leaf_hash = compute_merkle_leaf_hash(sig_payload)
            if proof_dicts is None or not verify_merkle_proof(
                leaf_hash,
                proof_dicts,
                merkle_root_bytes,
                leaf_count=payload.leaf_count,
            ):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid merkle_proof for recipient device {rec_id}",
                )
    else:
        # Verify Hybrid Ed25519+ML-DSA-65 signatures concurrently with bounded parallelism.
        sem = asyncio.Semaphore(_ENVELOPE_SIG_VERIFY_CONCURRENCY)

        async def _verify_one(sig_payload: bytes, sender_sig: bytes) -> bool:
            async with sem:
                return await sig_verify_async(
                    sender_key.ik_sig_pub,
                    sig_payload,
                    sender_sig,
                    domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
                )

        verify_results = await asyncio.gather(
            *(
                _verify_one(sig_payload, sender_sig)
                for _, _, _, sender_sig, sig_payload, _ in decoded_items
            )
        )
        for (rec_id, _, _, _, _, _), is_valid in zip(decoded_items, verify_results, strict=True):
            if not is_valid:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid sender_sig for recipient device {rec_id}",
                )

    to_insert = [
        ChannelKeyEnvelope(
            channel_id=channel.id,
            epoch=payload.epoch,
            recipient_device_id=rec_id,
            sender_device_id=payload.sender_device_id,
            kem_ciphertext=kem_ct,
            wrapped_cek=wrapped_cek,
            sender_sig=sender_sig,
            merkle_root=merkle_root_bytes,
            merkle_proof_json=proof_dicts,
            merkle_leaf_count=payload.leaf_count if is_merkle_batch else None,
        )
        for rec_id, kem_ct, wrapped_cek, sender_sig, _, proof_dicts in decoded_items
    ]

    fed_outbox_ids: set[UUID] = set()
    remote_peer: User | None = None
    if channel.type == "dm":
        remote_peer = (
            await db.execute(
                select(User)
                .join(DmParticipant, DmParticipant.user_id == User.id)
                .join(DmThread, DmThread.id == DmParticipant.dm_thread_id)
                .where(
                    DmParticipant.dm_thread_id == channel.id,
                    DmThread.is_group.is_(False),
                    User.id != auth.user.id,
                    User.is_remote.is_(True),
                )
            )
        ).scalar_one_or_none()
        if remote_peer is not None and is_merkle_batch:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    "merkle_batch mode is not supported for federated 1:1 DM outbox "
                    "forwarding; use legacy mode with per-envelope sender_sig"
                ),
            )

    db.add_all(to_insert)
    if remote_peer is not None:
        caller_keys = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == auth.user.id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalars().all()
        devices_payload = [
            {
                "device_id": str(k.device_id),
                "ik_sig_pub": b64_encode(k.ik_sig_pub),
                "dk_kem_pub": b64_encode(k.dk_kem_pub),
                "device_self_sig": b64_encode(k.device_self_sig),
                "fingerprint_sha384": k.fingerprint_sha384,
            }
            for k in caller_keys
        ]
        for rec_id, kem_ct, wrapped_cek, sender_sig, _, _ in decoded_items:
            if recipient_keys_by_device[rec_id].user_id != remote_peer.id:
                continue
            ob_row = await enqueue_federation_outbox(
                db,
                target_domain=remote_peer.home_domain.lower(),
                endpoint_path="/api/v1/federation/dm/deliver",
                payload={
                    "kind": "cek_envelope",
                    "dm_id": str(channel.id),
                    "epoch": int(payload.epoch),
                    "from_user_id": str(auth.user.id),
                    "from_username": auth.user.username.lower(),
                    "from_domain": auth.user.home_domain.lower(),
                    "from_display_name": auth.user.display_name,
                    "avatar_sha256": auth.user.avatar_sha256,
                    "to_username": effective_username(remote_peer).lower(),
                    "sender_device_id": str(payload.sender_device_id),
                    "recipient_device_id": str(rec_id),
                    "kem_ciphertext": b64_encode(kem_ct),
                    "wrapped_cek": b64_encode(wrapped_cek),
                    "sender_sig": b64_encode(sender_sig),
                    "rotation_reason": epoch_row.rotation_reason,
                    "devices": devices_payload,
                },
            )
            fed_outbox_ids.add(ob_row.id)
    # Build post-commit recipient wake-up list (for non-DM envelopes & waiting guests).
    recipient_user_info: list[tuple[UUID, str]] = []
    if channel.type != "dm":
        seen_rec_uids: set[UUID] = set()
        for rec_id, *_ in decoded_items:
            rec_uid = recipient_keys_by_device[rec_id].user_id
            if rec_uid not in seen_rec_uids:
                seen_rec_uids.add(rec_uid)
                recipient_user_info.append((rec_uid, ""))
    guests_to_grant_ws: list[tuple[UUID, str]] = []
    if guest_rec_ids and channel.type != "dm":
        now_wake = datetime.now(UTC)
        wake_grants = (
            await db.execute(
                select(FederatedGuestGrant.user_id, FederatedGuestGrant.peer_domain).where(
                    FederatedGuestGrant.channel_id == channel.id,
                    FederatedGuestGrant.user_id.in_(guest_rec_ids),
                    FederatedGuestGrant.min_epoch <= payload.epoch,
                    FederatedGuestGrant.expires_at > now_wake,
                )
            )
        ).all()
        guests_to_grant_ws = [(uid, dom) for uid, dom in wake_grants]
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="One or more envelopes already exist for this epoch",
        ) from exc
    ch_id = channel.id
    env_epoch = int(payload.epoch)
    is_dm_channel = channel.type == "dm"
    if fed_outbox_ids and getattr(request.app.state, "db_session_factory", None):
        await db.close()
        try:
            await flush_federation_outbox(
                request.app.state,
                request.app.state.db_session_factory,
                only_ids=fed_outbox_ids,
            )
        except Exception as exc:
            logger.debug(
                "best-effort federated CEK envelope flush deferred",
                extra={"error": type(exc).__name__},
            )
    elif not is_dm_channel:
        await db.close()

    if not is_dm_channel:
        ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
        if ws_hub is not None:
            for g_uid, g_dom in guests_to_grant_ws:
                if hasattr(ws_hub, "agrant_guest_channel"):
                    await ws_hub.agrant_guest_channel(g_uid, ch_id, home_domain=g_dom)
                else:
                    ws_hub.grant_guest_channel(g_uid, ch_id, home_domain=g_dom)
            await ws_hub.send_to_users(
                [rec_uid for rec_uid, _ in recipient_user_info],
                "cek_envelope_available",
                {"channel_id": str(ch_id), "epoch": env_epoch},
            )
    return UploadEnvelopesResponse(
        channel_id=ch_id,
        epoch=env_epoch,
        stored_count=len(to_insert),
        mode=payload.mode,
        merkle_root=b64_encode(merkle_root_bytes) if merkle_root_bytes is not None else None,
    )


@router.get("/{channel_id}/envelopes/me", response_model=list[EnvelopePublic])
async def get_my_envelopes(
    channel_id: UUID,
    device_id: UUID | None = None,
    epoch: int | None = Query(default=None, ge=1),
    since_epoch: int | None = Query(default=None, ge=1),
    limit: int = Query(default=500, ge=1, le=1000),
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[EnvelopePublic]:
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    guest_min_epoch: int | None = None
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to fetch channel key envelopes",
            )
        guest_min_epoch = int(grant.min_epoch)
        if epoch is not None and (epoch < guest_min_epoch or epoch != channel.current_key_epoch):
            return []
    target_device_id = device_id or auth.device_id

    # Enforce that callers can only fetch envelopes addressed to their own device.
    own_device = (
        await db.execute(
            select(UserIdentityKey.id).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == target_device_id,
            )
        )
    ).scalar_one_or_none()
    if own_device is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot fetch key envelopes for another user's device",
        )

    stmt = (
        select(
            ChannelKeyEnvelope,
            UserIdentityKey.ik_sig_pub,
            UserIdentityKey.user_id,
        )
        .join(
            UserIdentityKey,
            UserIdentityKey.device_id == ChannelKeyEnvelope.sender_device_id,
        )
        .where(
            ChannelKeyEnvelope.channel_id == channel.id,
            ChannelKeyEnvelope.recipient_device_id == target_device_id,
        )
    )
    if guest_min_epoch is not None:
        stmt = stmt.where(
            ChannelKeyEnvelope.epoch >= guest_min_epoch,
            ChannelKeyEnvelope.epoch == channel.current_key_epoch,
        )
    if epoch is not None:
        stmt = stmt.where(ChannelKeyEnvelope.epoch == epoch)
    elif since_epoch is not None:
        stmt = stmt.where(ChannelKeyEnvelope.epoch >= since_epoch)
    stmt = stmt.order_by(ChannelKeyEnvelope.epoch.asc()).limit(limit)

    rows = (await db.execute(stmt)).all()
    return [
        EnvelopePublic(
            channel_id=env.channel_id,
            epoch=env.epoch,
            sender_user_id=sender_user_id,
            sender_device_id=env.sender_device_id,
            sender_ik_sig_pub=b64_encode(sender_ik_pub),
            recipient_device_id=env.recipient_device_id,
            kem_ciphertext=b64_encode(env.kem_ciphertext),
            wrapped_cek=b64_encode(env.wrapped_cek),
            sender_sig=b64_encode(env.sender_sig),
            merkle_root=b64_encode(env.merkle_root) if env.merkle_root is not None else None,
            merkle_proof=(
                [MerkleProofStep(**step) for step in env.merkle_proof_json]
                if env.merkle_proof_json is not None
                else None
            ),
            merkle_leaf_count=env.merkle_leaf_count,
            created_at=env.created_at,
        )
        for env, sender_ik_pub, sender_user_id in rows
    ]


# ---------------------------------------------------------------------------
# Phase 16: Hybrid PQ-TreeKEM (O(log D)) Public Tree & Signed Commit Endpoints
# ---------------------------------------------------------------------------


@router.get("/{channel_id}/keys/tree", response_model=TreeKemStateResponse)
async def get_channel_treekem_state(
    channel_id: UUID,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TreeKemStateResponse:
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    node_rows = (
        await db.execute(
            select(ChannelTreeKemNode)
            .where(ChannelTreeKemNode.channel_id == channel.id)
            .order_by(ChannelTreeKemNode.node_index.asc())
        )
    ).scalars().all()
    latest_commit = (
        await db.execute(
            select(ChannelTreeKemCommit)
            .where(ChannelTreeKemCommit.channel_id == channel.id)
            .order_by(ChannelTreeKemCommit.epoch.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    return TreeKemStateResponse(
        channel_id=channel.id,
        key_distribution_mode=channel.key_distribution_mode,
        current_key_epoch=channel.current_key_epoch,
        leaf_count=int(latest_commit.leaf_count) if latest_commit is not None else 0,
        nodes=[
            TreeKemNodePublic(
                node_index=row.node_index,
                device_id=row.device_id,
                kem_pub=b64_encode(row.kem_pub),
                generation_epoch=row.generation_epoch,
                updated_at=row.updated_at,
            )
            for row in node_rows
        ],
    )


@router.post(
    "/{channel_id}/keys/tree/commit",
    response_model=TreeKemCommitPublic,
    status_code=status.HTTP_201_CREATED,
)
async def post_channel_treekem_commit(
    channel_id: UUID,
    payload: TreeKemCommitRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TreeKemCommitPublic:
    cfg: Settings = request.app.state.settings
    if not getattr(cfg, "enable_treekem_v2", False):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="treekem_v2 is disabled until all clients support live treekem_commit sync",
        )
    await acheck_rate_limit(
        request,
        "treekem_commit",
        limit=30,
        window_seconds=60,
        extra_key=f"{auth.user.id}:{channel_id}",
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    ensure_not_guest(auth, "Guests cannot commit TreeKEM epochs")
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type == "dm":
        await ensure_dm_not_blocked(db, channel, auth.user.id)
    else:
        if auth.role not in STAFF_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Insufficient permissions for this action",
            )
        await ensure_staff_mfa_enrolled(db, auth)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=(
                "You were recently kicked from this channel and cannot commit "
                "TreeKEM epochs yet"
            ),
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

    expected_next = channel.current_key_epoch + 1
    if payload.epoch != expected_next:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"TreeKEM commit epoch must advance strictly to {expected_next}",
        )

    commit_sig_bytes = decode_b64_bytes(
        payload.sender_sig_b64,
        field_name="sender_sig_b64",
        exact_len=HYBRID_SIG_LEN,
    )

    max_node_idx = treekem_max_node_index(payload.leaf_count)

    # Validate removed_leaf_indices: strict bounds, no duplicates.
    seen_removed: set[int] = set()
    for r_leaf in payload.removed_leaf_indices:
        if r_leaf in seen_removed:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Duplicate leaf index in removed_leaf_indices: {r_leaf}",
            )
        if r_leaf < 0 or r_leaf >= payload.leaf_count:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"removed_leaf_indices entry {r_leaf} out of range "
                    f"[0, {payload.leaf_count - 1}]"
                ),
            )
        seen_removed.add(r_leaf)

    removed_indices = sorted(seen_removed)
    removed_leaf_node_indices = {
        treekem_leaf_node_index(r_leaf, payload.leaf_count) for r_leaf in removed_indices
    }
    dirty_nodes = treekem_dirty_nodes_for_removals(removed_indices, payload.leaf_count)

    seen_node_indices: set[int] = set()
    decoded_nodes: list[tuple[int, UUID | None, bytes]] = []
    updated_nodes_payload: list[dict[str, Any]] = []
    node_device_ids: set[UUID] = set()
    for node in payload.updated_nodes:
        if node.node_idx in seen_node_indices:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Duplicate node_idx in updated_nodes: {node.node_idx}",
            )
        if node.node_idx < 0 or node.node_idx > max_node_idx:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"updated_nodes node_idx {node.node_idx} out of range [0, {max_node_idx}]"
                ),
            )
        if node.node_idx in removed_leaf_node_indices:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Cannot re-insert removed leaf node_idx {node.node_idx} in updated_nodes",
            )
        seen_node_indices.add(node.node_idx)
        kem_pub_bytes = decode_b64_bytes(
            node.node_pub_b64,
            field_name="node_pub_b64",
            exact_len=HYBRID_KEM_PUB_LEN,
        )
        decode_b64_bytes(
            node.encrypted_node_priv_b64,
            field_name="encrypted_node_priv_b64",
            min_len=AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN,
            max_len=4096,
        )
        if node.device_id is not None:
            node_device_ids.add(node.device_id)
        decoded_nodes.append((node.node_idx, node.device_id, kem_pub_bytes))
        updated_nodes_payload.append(
            {
                "node_idx": node.node_idx,
                "node_pub_b64": node.node_pub_b64,
                "encrypted_node_priv_b64": node.encrypted_node_priv_b64,
            }
        )

    # Validate non-null device_ids belong to active authorized channel members
    # (not revoked, banned, guests, or remote users).
    if node_device_ids:
        dev_rows = (
            await db.execute(
                select(UserIdentityKey, User)
                .join(User, User.id == UserIdentityKey.user_id)
                .where(
                    UserIdentityKey.device_id.in_(node_device_ids),
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).all()
        dev_users_by_id = {key_row.device_id: user_row for key_row, user_row in dev_rows}
        for dev_id in node_device_ids:
            u_row = dev_users_by_id.get(dev_id)
            if u_row is None:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail=f"Active device not found for TreeKEM node: {dev_id}",
                )
            if (
                u_row.status != "active"
                or u_row.is_banned
                or u_row.role == "guest"
                or u_row.is_remote
            ):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=f"Device {dev_id} is not authorized for TreeKEM membership",
                )
        member_uids = {u_row.id for u_row in dev_users_by_id.values()}
        if channel.is_private:
            allowed_uids = set(
                (
                    await db.execute(
                        select(ChannelMember.user_id).where(
                            ChannelMember.channel_id == channel.id,
                            ChannelMember.user_id.in_(member_uids),
                        )
                    )
                ).scalars().all()
            )
            if channel.type != "dm":
                granted_bot_uids = set(
                    (
                        await db.execute(
                            select(BotChannelGrant.bot_user_id)
                            .join(User, User.id == BotChannelGrant.bot_user_id)
                            .where(
                                BotChannelGrant.channel_id == channel.id,
                                BotChannelGrant.bot_user_id.in_(member_uids),
                                User.is_bot.is_(True),
                                User.status == "active",
                                User.is_banned.is_(False),
                            )
                        )
                    ).scalars().all()
                )
                allowed_uids.update(granted_bot_uids)
            for dev_id, u_row in dev_users_by_id.items():
                if u_row.id not in allowed_uids:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail=(
                            f"Device {dev_id} does not belong to an authorized member "
                            "of this private channel"
                        ),
                    )
        else:
            bot_uids = {u_row.id for u_row in dev_users_by_id.values() if u_row.is_bot}
            if bot_uids:
                granted_bot_uids = set(
                    (
                        await db.execute(
                            select(BotChannelGrant.bot_user_id)
                            .join(User, User.id == BotChannelGrant.bot_user_id)
                            .where(
                                BotChannelGrant.channel_id == channel.id,
                                BotChannelGrant.bot_user_id.in_(bot_uids),
                                User.is_bot.is_(True),
                                User.status == "active",
                                User.is_banned.is_(False),
                            )
                        )
                    ).scalars().all()
                )
                for dev_id, u_row in dev_users_by_id.items():
                    if u_row.is_bot and u_row.id not in granted_bot_uids:
                        raise HTTPException(
                            status_code=status.HTTP_403_FORBIDDEN,
                            detail=f"Bot device {dev_id} is not granted access to this channel",
                        )

    seen_copath_pairs: set[tuple[int, int]] = set()
    copath_payload: list[dict[str, Any]] = []
    for item in payload.copath_ciphertexts:
        if item.node_idx < 0 or item.node_idx > max_node_idx:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"copath_ciphertexts node_idx {item.node_idx} out of range [0, {max_node_idx}]"
                ),
            )
        if item.target_node_idx < 0 or item.target_node_idx > max_node_idx:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    f"copath_ciphertexts target_node_idx {item.target_node_idx} "
                    f"out of range [0, {max_node_idx}]"
                ),
            )
        pair = (item.node_idx, item.target_node_idx)
        if pair in seen_copath_pairs:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Duplicate copath_ciphertexts entry for (node_idx, target_node_idx)={pair}",
            )
        seen_copath_pairs.add(pair)
        decode_b64_bytes(
            item.kem_ciphertext_b64,
            field_name="kem_ciphertext_b64",
            exact_len=HYBRID_KEM_CT_LEN,
        )
        decode_b64_bytes(
            item.wrapped_path_secret_b64,
            field_name="wrapped_path_secret_b64",
            min_len=_MIN_WRAPPED_CEK_BYTES,
            max_len=_MAX_WRAPPED_CEK_BYTES,
        )
        copath_payload.append(
            {
                "node_idx": item.node_idx,
                "target_node_idx": item.target_node_idx,
                "kem_ciphertext_b64": item.kem_ciphertext_b64,
                "wrapped_path_secret_b64": item.wrapped_path_secret_b64,
            }
        )

    sig_valid = await verify_treekem_commit_sig_async(
        sender_key.ik_sig_pub,
        channel_id=channel.id,
        epoch=payload.epoch,
        sender_device_id=payload.sender_device_id,
        leaf_count=payload.leaf_count,
        updated_nodes=updated_nodes_payload,
        copath_ciphertexts=copath_payload,
        removed_leaf_indices=removed_indices,
        signature=commit_sig_bytes,
    )
    if not sig_valid:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid sender_sig_b64 for TreeKEM commit",
        )

    # Atomic epoch compare-and-swap prevents concurrent commit forks.
    cas = await db.execute(
        update(Channel)
        .where(
            Channel.id == channel.id,
            Channel.current_key_epoch == channel.current_key_epoch,
        )
        .values(
            current_key_epoch=payload.epoch,
            key_distribution_mode="treekem_v2",
            cek_rotation_pending=False,
        )
    )
    if cas.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent epoch rotation detected; refresh and retry",
        )

    now = datetime.now(UTC)
    if dirty_nodes:
        await db.execute(
            delete(ChannelTreeKemNode).where(
                ChannelTreeKemNode.channel_id == channel.id,
                ChannelTreeKemNode.node_index.in_(dirty_nodes),
            )
        )

    if decoded_nodes:
        node_indices = [n_idx for n_idx, _, _ in decoded_nodes]
        existing_nodes = {
            row.node_index: row
            for row in (
                await db.execute(
                    select(ChannelTreeKemNode).where(
                        ChannelTreeKemNode.channel_id == channel.id,
                        ChannelTreeKemNode.node_index.in_(node_indices),
                    )
                )
            ).scalars().all()
        }
        for n_idx, dev_id, kem_pub_bytes in decoded_nodes:
            existing = existing_nodes.get(n_idx)
            if existing is not None:
                existing.device_id = dev_id
                existing.kem_pub = kem_pub_bytes
                existing.generation_epoch = payload.epoch
                existing.updated_at = now
            else:
                db.add(
                    ChannelTreeKemNode(
                        channel_id=channel.id,
                        node_index=n_idx,
                        device_id=dev_id,
                        kem_pub=kem_pub_bytes,
                        generation_epoch=payload.epoch,
                        updated_at=now,
                    )
                )

    db.add(
        ChannelKeyEpoch(
            channel_id=channel.id,
            epoch=payload.epoch,
            created_by_device_id=payload.sender_device_id,
            rotation_reason=payload.rotation_reason,
        )
    )

    commit_json = {
        "channel_id": str(channel.id).lower(),
        "copath_ciphertexts": sorted(
            copath_payload,
            key=lambda c: (int(c["node_idx"]), int(c["target_node_idx"])),
        ),
        "epoch": payload.epoch,
        "leaf_count": payload.leaf_count,
        "removed_leaf_indices": removed_indices,
        "sender_device_id": str(payload.sender_device_id).lower(),
        "updated_nodes": sorted(updated_nodes_payload, key=lambda n: int(n["node_idx"])),
    }
    commit_row = ChannelTreeKemCommit(
        channel_id=channel.id,
        epoch=payload.epoch,
        sender_device_id=payload.sender_device_id,
        leaf_count=payload.leaf_count,
        commit_json=commit_json,
        commit_sig=commit_sig_bytes,
        created_at=now,
    )
    db.add(commit_row)

    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="TreeKEM commit already exists for this epoch",
        ) from exc

    await db.refresh(commit_row)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        target_members: set[str] | None = None
        if channel.is_private:
            m_rows = (
                await db.execute(
                    select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
                )
            ).scalars().all()
            target_members = {str(uid).lower() for uid in m_rows}
        await ws_hub.broadcast_channel(
            channel.id,
            target_members,
            "treekem_commit",
            {
                "channel_id": str(channel.id),
                "epoch": commit_row.epoch,
                "leaf_count": commit_row.leaf_count,
                "sender_device_id": str(commit_row.sender_device_id),
            },
        )

    return TreeKemCommitPublic(
        channel_id=commit_row.channel_id,
        epoch=commit_row.epoch,
        sender_device_id=commit_row.sender_device_id,
        leaf_count=commit_row.leaf_count,
        commit_json=dict(commit_row.commit_json),
        commit_sig=b64_encode(commit_row.commit_sig),
        created_at=commit_row.created_at,
    )


@router.get("/{channel_id}/keys/tree/commits", response_model=TreeKemCommitsResponse)
async def list_channel_treekem_commits(
    channel_id: UUID,
    since_epoch: int = Query(default=1, ge=1),
    limit: int = Query(default=200, ge=1, le=500),
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TreeKemCommitsResponse:
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    rows = (
        await db.execute(
            select(ChannelTreeKemCommit)
            .where(
                ChannelTreeKemCommit.channel_id == channel.id,
                ChannelTreeKemCommit.epoch >= since_epoch,
            )
            .order_by(ChannelTreeKemCommit.epoch.asc())
            .limit(limit)
        )
    ).scalars().all()
    return TreeKemCommitsResponse(
        channel_id=channel.id,
        commits=[
            TreeKemCommitPublic(
                channel_id=row.channel_id,
                epoch=row.epoch,
                sender_device_id=row.sender_device_id,
                leaf_count=row.leaf_count,
                commit_json=dict(row.commit_json),
                commit_sig=b64_encode(row.commit_sig),
                created_at=row.created_at,
            )
            for row in rows
        ],
    )

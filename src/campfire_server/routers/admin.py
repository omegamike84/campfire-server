"""Phase 2 RBAC, admin moderation, user provisioning, audit log, and settings APIs."""

from __future__ import annotations

import asyncio
import importlib.metadata
import logging
import os
import re
import shutil
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, or_, select, text, update
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    AccountClaimToken,
    AiAgentConfig,
    AiMemoryRequest,
    Attachment,
    Channel,
    ChannelMember,
    CustomAvatarAsset,
    CustomJukeboxTrack,
    CustomRoom,
    HearthSpark,
    HearthTrace,
    ModerationLog,
    PasswordResetToken,
    PushSubscription,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
    UserMfaBackupCode,
    format_user_handle,
)
from campfire_server.federation.service import revoke_guest_grants_matching
from campfire_server.pqc import ARGON2_SALT_LEN, PQC_SUITE_VERSION
from campfire_server.rooms.livekit_service import LiveKitServiceProtocol, build_room_name
from campfire_server.rooms.manifests import RoomManifestRegistry
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.schemas import (
    AdminHealthCounts,
    AdminHealthDatabase,
    AdminHealthLiveKit,
    AdminHealthRealtime,
    AdminHealthResponse,
    AdminHealthStorage,
    RoleType,
)
from campfire_server.security.deps import (
    AuthContext,
    check_moderation_hierarchy,
    check_role_assignment_allowed,
    get_db,
    invalidate_auth_cache,
    require_role,
)
from campfire_server.security.images import validate_image_bytes
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.server_secrets import (
    decrypt_mod_log_note,
    encrypt_mod_log_note,
    load_encrypted_server_secrets,
    save_encrypted_server_secrets,
)
from campfire_server.security.smtp import has_control_chars
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import (
    decode_b64_bytes,
    generate_opaque_token,
    hash_opaque_token,
)
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.admin")

router = APIRouter(prefix="/api/v1/admin", tags=["admin"])

UserStatusType = Literal["pending_claim", "active", "banned", "deleted"]
_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$|^[a-z0-9]{2}$")
_SMTP_JSON_FIELD = "smtp"
_SERVER_ICON_MAX_BYTES = 262_144
_SERVER_ICON_MIN_DIM = 16
_SERVER_ICON_MAX_DIM = 512


# ---------------------------------------------------------------------------
# Wire Schemas
# ---------------------------------------------------------------------------


class AdminUserPublic(BaseModel):
    id: UUID
    username: str
    display_name: str
    home_domain: str
    handle: str
    role: RoleType
    status: UserStatusType
    is_bot: bool = False
    has_avatar: bool = False
    avatar_sha256: str | None = None
    is_banned: bool
    mfa_enabled: bool
    created_at: datetime


class AdminUserListResponse(BaseModel):
    users: list[AdminUserPublic]
    total: int
    limit: int
    offset: int


class UpdateUserRoleRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    role: RoleType
    reason: str | None = Field(default=None, max_length=500)


class BanUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)


class BanUserResponse(BaseModel):
    user_id: UUID
    status: UserStatusType
    is_banned: bool
    sessions_revoked: int
    keys_revoked: int
    channels_rotated: int


class UnbanUserResponse(BaseModel):
    user_id: UUID
    status: UserStatusType
    is_banned: bool


class AuditLogPublic(BaseModel):
    id: UUID
    action: str
    actor_id: UUID | None
    target_user_id: UUID | None
    channel_id: UUID | None
    notes: str | None
    notes_opaque: bool
    created_at: datetime


class AuditLogListResponse(BaseModel):
    logs: list[AuditLogPublic]
    total: int
    limit: int
    offset: int


class ProvisionUserRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=2, max_length=64)]
    display_name: Annotated[str, Field(min_length=1, max_length=64)]
    role: RoleType = "member"
    expires_in_hours: int = Field(default=72, ge=1, le=720)


class ProvisionUserResponse(BaseModel):
    user: AdminUserPublic
    claim_token: str
    claim_uri: str
    expires_at: datetime


class ResetMfaRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)
    revoke_sessions: bool = True


class ResetMfaResponse(BaseModel):
    user_id: UUID
    mfa_enabled: bool
    sessions_revoked: int


class IssueResetTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str | None = Field(default=None, max_length=500)
    expires_in_hours: int = Field(default=24, ge=1, le=168)


class IssueResetTokenResponse(BaseModel):
    user_id: UUID
    reset_token: str
    expires_at: datetime


class SmtpSettingsUpdate(BaseModel):
    """Write-only SMTP config encrypted inside ``server_settings.encrypted_server_secrets``."""

    model_config = ConfigDict(extra="forbid")

    host: str | None = Field(default=None, min_length=1, max_length=255)
    port: int | None = Field(default=None, ge=1, le=65535)
    username: str | None = Field(default=None, max_length=255)
    password: str | None = Field(default=None, max_length=1024)
    from_address: str | None = Field(default=None, max_length=255)
    use_tls: bool | None = None
    starttls: bool | None = None


class AdminSettingsResponse(BaseModel):
    community_name: str
    max_upload_bytes: int
    user_quota_bytes: int
    max_stream_bitrate_kbps: int
    max_concurrent_streams: int
    require_invite: bool
    require_mfa_for_staff: bool
    default_campfire_scene_id: str = "retro_forest_camp_2d_v1"
    ai_agents_enabled: bool = False
    smtp_configured: bool
    smtp_host: str | None = None
    smtp_port: int | None = None
    smtp_username: str | None = None
    smtp_from_address: str | None = None
    smtp_use_tls: bool = True
    smtp_starttls: bool = False
    has_server_icon: bool = False
    icon_sha256: str | None = None
    updated_at: datetime


class UpdateServerIconRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    image_b64: str


class UpdateAdminSettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    community_name: Annotated[str, Field(min_length=1, max_length=120)] | None = None
    max_upload_bytes: int | None = Field(default=None, ge=1024, le=10 * 1024 * 1024 * 1024)
    user_quota_bytes: int | None = Field(default=None, ge=1024, le=1024 * 1024 * 1024 * 1024)
    max_stream_bitrate_kbps: int | None = Field(default=None, ge=250, le=50_000)
    max_concurrent_streams: int | None = Field(default=None, ge=1, le=16)
    require_invite: bool | None = None
    require_mfa_for_staff: bool | None = None
    default_campfire_scene_id: str | None = Field(default=None, min_length=1, max_length=64)
    ai_agents_enabled: bool | None = None
    smtp: SmtpSettingsUpdate | None = None
    clear_smtp: bool = False


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _user_to_admin_public(user: User) -> AdminUserPublic:
    has_avatar = bool(user.avatar_sha256)
    return AdminUserPublic(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        home_domain=user.home_domain,
        handle=format_user_handle(user),
        role=user.role,  # type: ignore[arg-type]
        status=user.status,  # type: ignore[arg-type]
        is_bot=user.is_bot,
        has_avatar=has_avatar,
        avatar_sha256=user.avatar_sha256 if has_avatar else None,
        is_banned=user.is_banned,
        mfa_enabled=user.mfa_enabled,
        created_at=user.created_at,
    )


async def _count_active_owners(db: AsyncSession, *, for_update: bool = False) -> int:
    stmt = select(User.id).where(
        User.role == "owner",
        User.is_banned.is_(False),
        User.status == "active",
    )
    if for_update:
        stmt = stmt.with_for_update()
    return len((await db.execute(stmt)).scalars().all())


async def _load_server_settings(
    db: AsyncSession,
    *,
    for_update: bool = False,
) -> ServerSettings:
    if for_update:
        row = (
            await db.execute(
                select(ServerSettings).where(ServerSettings.id == 1).with_for_update()
            )
        ).scalar_one_or_none()
    else:
        row = await db.get(ServerSettings, 1)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server settings are not initialized",
        )
    return row


def _resolve_smtp_tls_flags(smtp_cfg: dict[str, Any]) -> tuple[bool, bool]:
    port = int(smtp_cfg["port"]) if smtp_cfg.get("port") is not None else 587
    if "starttls" in smtp_cfg:
        starttls = bool(smtp_cfg["starttls"])
        use_tls = bool(smtp_cfg.get("use_tls", port == 465 and not starttls))
        return use_tls, starttls
    db_use_tls = bool(smtp_cfg.get("use_tls", True))
    if port == 465 and db_use_tls:
        return True, False
    if db_use_tls:
        return False, True
    return False, False


def _validate_server_icon_bytes(data: bytes) -> tuple[str, str]:
    """Validate PNG/WebP magic bytes and header dimensions without external codecs."""
    return validate_image_bytes(
        data,
        min_dim=_SERVER_ICON_MIN_DIM,
        max_dim=_SERVER_ICON_MAX_DIM,
        max_bytes=_SERVER_ICON_MAX_BYTES,
        label="Server icon",
    )


def _has_server_icon(row: ServerSettings) -> bool:
    return bool(row.icon_sha256)


async def _broadcast_server_settings(ws_hub: AppWsHub | None, row: ServerSettings) -> None:
    if ws_hub is None:
        return
    has_icon = _has_server_icon(row)
    await ws_hub.broadcast_all(
        "server_settings_updated",
        {
            "community_name": row.community_name,
            "max_upload_bytes": row.max_upload_bytes,
            "max_stream_bitrate_kbps": row.max_stream_bitrate_kbps,
            "max_concurrent_streams": row.max_concurrent_streams,
            "default_campfire_scene_id": row.default_campfire_scene_id,
            "ai_agents_enabled": row.ai_agents_enabled,
            "has_server_icon": has_icon,
            "icon_sha256": row.icon_sha256 if has_icon else None,
        },
    )


def _build_settings_response(
    row: ServerSettings,
    secrets_dict: dict[str, Any],
) -> AdminSettingsResponse:
    smtp_cfg = secrets_dict.get(_SMTP_JSON_FIELD)
    if not isinstance(smtp_cfg, dict):
        smtp_cfg = {}
    smtp_host = smtp_cfg.get("host")
    smtp_configured = bool(smtp_host)
    eff_use_tls, eff_starttls = _resolve_smtp_tls_flags(smtp_cfg) if smtp_configured else (
        bool(smtp_cfg.get("use_tls", True)),
        bool(smtp_cfg.get("starttls", False)),
    )
    has_icon = _has_server_icon(row)
    return AdminSettingsResponse(
        community_name=row.community_name,
        max_upload_bytes=row.max_upload_bytes,
        user_quota_bytes=row.user_quota_bytes,
        max_stream_bitrate_kbps=row.max_stream_bitrate_kbps,
        max_concurrent_streams=row.max_concurrent_streams,
        require_invite=row.require_invite,
        require_mfa_for_staff=row.require_mfa_for_staff,
        default_campfire_scene_id=row.default_campfire_scene_id,
        ai_agents_enabled=row.ai_agents_enabled,
        smtp_configured=smtp_configured,
        smtp_host=str(smtp_host) if smtp_host else None,
        smtp_port=int(smtp_cfg["port"]) if smtp_cfg.get("port") is not None else None,
        smtp_username=str(smtp_cfg["username"]) if smtp_cfg.get("username") else None,
        smtp_from_address=(
            str(smtp_cfg["from_address"]) if smtp_cfg.get("from_address") else None
        ),
        smtp_use_tls=eff_use_tls,
        smtp_starttls=eff_starttls,
        has_server_icon=has_icon,
        icon_sha256=row.icon_sha256 if has_icon else None,
        updated_at=row.updated_at,
    )


async def _broadcast_member_updated(
    ws_hub: AppWsHub | None,
    user: User,
    *,
    action: str,
    channel_id: UUID | None = None,
) -> None:
    if ws_hub is None:
        return
    await ws_hub.broadcast_all(
        "member_updated",
        {
            "user_id": str(user.id),
            "role": user.role,
            "status": user.status,
            "is_banned": user.is_banned,
            "channel_id": str(channel_id) if channel_id is not None else None,
            "action": action,
        },
    )


# ---------------------------------------------------------------------------
# Users & Role Management
# ---------------------------------------------------------------------------


@router.get("/users", response_model=AdminUserListResponse)
async def list_users(
    q: str | None = Query(default=None, max_length=64),
    role: RoleType | None = Query(default=None),  # noqa: B008
    user_status: UserStatusType | None = Query(default=None, alias="status"),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminUserListResponse:
    conditions: list[Any] = []
    if q and q.strip():
        escaped = (
            q.strip()
            .lower()
            .replace("\\", "\\\\")
            .replace("%", "\\%")
            .replace("_", "\\_")
        )
        needle = f"%{escaped}%"
        conditions.append(
            or_(
                func.lower(User.username).like(needle, escape="\\"),
                func.lower(User.display_name).like(needle, escape="\\"),
            )
        )
    if role is not None:
        conditions.append(User.role == role)
    if user_status is not None:
        conditions.append(User.status == user_status)

    count_stmt = select(func.count(User.id))
    list_stmt = select(User).order_by(User.created_at.asc()).limit(limit).offset(offset)
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        list_stmt = list_stmt.where(*conditions)

    total = int((await db.execute(count_stmt)).scalar_one())
    rows = (await db.execute(list_stmt)).scalars().all()
    return AdminUserListResponse(
        users=[_user_to_admin_public(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.patch("/users/{user_id}/role", response_model=AdminUserPublic)
async def update_user_role(
    user_id: UUID,
    payload: UpdateUserRoleRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminUserPublic:
    target = (
        await db.execute(select(User).where(User.id == user_id).with_for_update())
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot modify role of a deleted account",
        )
    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot modify your own role",
        )

    if target.is_remote or target.role == "guest":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot modify role of a remote federated guest",
        )
    if target.is_bot and payload.role != "member":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Bot accounts must retain the 'member' role",
        )
    check_role_assignment_allowed(auth.role, target.role, payload.role)

    if target.role == "owner" and payload.role != "owner":
        active_owners = await _count_active_owners(db, for_update=True)
        if active_owners <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot demote the last active server owner",
            )

    old_role = target.role
    if old_role == payload.role:
        return _user_to_admin_public(target)

    cfg: Settings = request.app.state.settings
    target.role = payload.role
    note_payload: dict[str, Any] = {
        "old_role": old_role,
        "new_role": payload.role,
    }
    if payload.reason:
        note_payload["reason"] = payload.reason
    db.add(
        ModerationLog(
            id=uuid4(),
            action="role_changed",
            actor_id=auth.user.id,
            target_user_id=target.id,
            notes_encrypted=encrypt_mod_log_note(cfg.secret_key_bytes, note_payload),
        )
    )
    await db.commit()
    await db.refresh(target)
    invalidate_auth_cache(request, user_id=target.id)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    await _broadcast_member_updated(ws_hub, target, action="role_changed")
    return _user_to_admin_public(target)


# ---------------------------------------------------------------------------
# Bans & Unbans
# ---------------------------------------------------------------------------


@router.get("/bans", response_model=AdminUserListResponse)
async def list_bans(
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminUserListResponse:
    total = int(
        (
            await db.execute(select(func.count(User.id)).where(User.is_banned.is_(True)))
        ).scalar_one()
    )
    rows = (
        await db.execute(
            select(User)
            .where(User.is_banned.is_(True))
            .order_by(User.created_at.desc())
            .limit(limit)
            .offset(offset)
        )
    ).scalars().all()
    return AdminUserListResponse(
        users=[_user_to_admin_public(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("/users/{user_id}/ban", response_model=BanUserResponse)
async def ban_user(
    user_id: UUID,
    request: Request,
    payload: BanUserRequest | None = None,
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BanUserResponse:
    target = await db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot ban yourself",
        )
    check_moderation_hierarchy(auth.role, target.role, "ban")

    if target.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot ban a deleted account",
        )
    if target.role == "owner":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot ban the server owner",
        )

    cfg: Settings = request.app.state.settings
    now = datetime.now(UTC)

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
                AccountClaimToken.user_id == target.id,
                AccountClaimToken.used_at.is_(None),
            )
            .values(used_at=now)
        )

    sess_res = await db.execute(
        update(Session)
        .where(Session.user_id == target.id, Session.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    sessions_revoked = int(sess_res.rowcount or 0)

    key_res = await db.execute(
        update(UserIdentityKey)
        .where(
            UserIdentityKey.user_id == target.id,
            UserIdentityKey.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    keys_revoked = int(key_res.rowcount or 0)

    target_is_guest = bool(target.is_remote or target.role == "guest")
    guest_evict_ch_ids: set[UUID] = set()
    if target_is_guest:
        guest_plan = await revoke_guest_grants_matching(
            db,
            user_id=target.id,
            revoke_sessions=True,
            revoke_identity_keys=True,
        )
        guest_evict_ch_ids = {cid for cid, _ in guest_plan.affected_channels}

    # Gather all channels accessible to target before removing memberships.
    if target_is_guest:
        accessible_channels = (
            (
                await db.execute(
                    select(Channel.id, Channel.is_private, Channel.current_key_epoch).where(
                        Channel.id.in_(guest_evict_ch_ids)
                    )
                )
            ).all()
            if guest_evict_ch_ids
            else []
        )
    else:
        member_ch_ids_subq = select(ChannelMember.channel_id).where(
            ChannelMember.user_id == target.id
        )
        accessible_channels = (
            await db.execute(
                select(Channel.id, Channel.is_private, Channel.current_key_epoch).where(
                    (Channel.is_private.is_(False)) | (Channel.id.in_(member_ch_ids_subq))
                )
            )
        ).all()
    if accessible_channels:
        await db.execute(
            update(Channel)
            .where(Channel.id.in_([cid for cid, _, _ in accessible_channels]))
            .values(cek_rotation_pending=True)
        )

    await db.execute(delete(ChannelMember).where(ChannelMember.user_id == target.id))
    await db.execute(delete(HearthSpark).where(HearthSpark.user_id == target.id))
    await db.execute(delete(PushSubscription).where(PushSubscription.user_id == target.id))
    await db.flush()

    private_ch_ids = [cid for cid, is_priv, _ in accessible_channels if is_priv]
    rot_member_map: dict[UUID, set[str]] = {cid: set() for cid in private_ch_ids}
    if private_ch_ids:
        m_rows = (
            await db.execute(
                select(ChannelMember.channel_id, ChannelMember.user_id).where(
                    ChannelMember.channel_id.in_(private_ch_ids)
                )
            )
        ).all()
        for cid, uid in m_rows:
            rot_member_map[cid].add(str(uid).lower())

    reason = payload.reason if payload is not None else None
    note_payload: dict[str, Any] = {"action": "admin_ban"}
    if reason:
        note_payload["reason"] = reason
    db.add(
        ModerationLog(
            id=uuid4(),
            action="ban",
            actor_id=auth.user.id,
            target_user_id=target.id,
            notes_encrypted=encrypt_mod_log_note(cfg.secret_key_bytes, note_payload),
        )
    )
    active_ai_bot_ids = list(
        (
            await db.execute(
                select(AiAgentConfig.bot_user_id)
                .join(User, User.id == AiAgentConfig.bot_user_id)
                .where(
                    User.is_bot.is_(True),
                    User.status == "active",
                    User.is_banned.is_(False),
                )
            )
        ).scalars().all()
    )
    purge_requests: list[tuple[UUID, UUID, str]] = []
    for bot_uid in active_ai_bot_ids:
        req = AiMemoryRequest(
            id=uuid4(),
            bot_user_id=bot_uid,
            user_id=target.id,
            action="ban_purge",
            status="pending",
            created_at=now,
        )
        db.add(req)
        purge_requests.append((req.id, bot_uid, now.isoformat()))
    await db.commit()
    target_id = target.id
    target_role = target.role
    target_status = target.status
    # Release DB connection before external LiveKit RPCs and WS fan-out.
    await db.close()

    lk_service: LiveKitServiceProtocol | None = getattr(request.app.state, "livekit_service", None)
    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)

    if ws_hub is not None:
        for req_id, bot_uid, created_iso in purge_requests:
            await ws_hub.send_to_user(
                bot_uid,
                "ai_memory_purge",
                {
                    "request_id": str(req_id),
                    "bot_user_id": str(bot_uid),
                    "user_id": str(target_id),
                    "action": "ban_purge",
                    "created_at": created_iso,
                },
            )

    for ch_id, ch_private, ch_epoch in accessible_channels:
        if lk_service is not None:
            room_name = build_room_name(ch_id)
            try:
                await lk_service.remove_participant(room_name, str(target_id).lower())
            except Exception as exc:
                logger.warning(
                    "failed removing banned user from LiveKit",
                    extra={
                        "room_name": room_name,
                        "target_user_id": str(target_id),
                        "error": type(exc).__name__,
                    },
                )
        leave_result = None
        if room_state is not None:
            leave_result = await room_state.mark_left(ch_id, target_id)
        if ws_hub is not None:
            rot_members = rot_member_map[ch_id] if ch_private else None
            if leave_result is not None and leave_result.released_surface_id is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    rot_members,
                    "stream_surface_unbound",
                    {
                        "channel_id": str(ch_id),
                        "surface_id": leave_result.released_surface_id,
                        "user_id": str(target_id),
                    },
                    exclude_user_id=target_id,
                )
            if leave_result is not None and leave_result.stopped_stream:
                await ws_hub.broadcast_channel(
                    ch_id,
                    rot_members,
                    "stream_stopped",
                    {
                        "channel_id": str(ch_id),
                        "user_id": str(target_id),
                        "released_surface_id": leave_result.released_surface_id,
                    },
                    exclude_user_id=target_id,
                )
            if leave_result is not None and leave_result.exited_booth is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    rot_members,
                    "booth_state_changed",
                    leave_result.exited_booth,
                    exclude_user_id=target_id,
                )
            if leave_result is not None:
                for table_summary in leave_result.tables_updated:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "table_session_updated",
                        {
                            "channel_id": str(ch_id),
                            "table": table_summary,
                            "actor_user_id": str(target_id),
                        },
                        exclude_user_id=target_id,
                    )
            if leave_result is not None and leave_result.bard_updated is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    rot_members,
                    "bard_state_updated",
                    {
                        "channel_id": str(ch_id),
                        "bard": leave_result.bard_updated,
                        "actor_user_id": str(target_id),
                    },
                    exclude_user_id=target_id,
                )
            if leave_result is not None and leave_result.cowatch_updated is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    rot_members,
                    "cowatch_state_updated",
                    {
                        "channel_id": str(ch_id),
                        "cowatch": leave_result.cowatch_updated,
                        "actor_user_id": str(target_id),
                    },
                    exclude_user_id=target_id,
                )
            await ws_hub.broadcast_channel(
                ch_id,
                rot_members,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": ch_epoch,
                    "next_epoch": ch_epoch + 1,
                    "reason": "ban",
                    "excluded_user_id": str(target_id),
                    "excluded_device_id": None,
                },
                exclude_user_id=target_id,
            )

    invalidate_auth_cache(request, user_id=target_id)
    if ws_hub is not None:
        if target_is_guest:
            if hasattr(ws_hub, "aclear_guest_channels"):
                await ws_hub.aclear_guest_channels(target_id)
            else:
                ws_hub.clear_guest_channels(target_id)
        await ws_hub.disconnect_user(target_id, code=4403, reason="banned")
        await ws_hub.broadcast_all(
            "member_updated",
            {
                "user_id": str(target_id),
                "role": target_role,
                "status": target_status,
                "is_banned": True,
                "channel_id": None,
                "action": "ban",
            },
        )

    return BanUserResponse(
        user_id=target_id,
        status=target_status,  # type: ignore[arg-type]
        is_banned=True,
        sessions_revoked=sessions_revoked,
        keys_revoked=keys_revoked,
        channels_rotated=len(accessible_channels),
    )


@router.delete("/users/{user_id}/ban", response_model=UnbanUserResponse)
async def unban_user(
    user_id: UUID,
    request: Request,
    reason: str | None = Query(default=None, max_length=500),
    auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UnbanUserResponse:
    target = await db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot unban a deleted account",
        )
    check_moderation_hierarchy(auth.role, target.role, "unban")

    cfg: Settings = request.app.state.settings
    target.is_banned = False
    if (
        target.is_remote
        or target.is_bot
        or (
            target.password_hash is not None
            and target.recovery_salt is not None
            and target.recovery_auth_hash is not None
        )
    ):
        target.status = "active"
    else:
        target.status = "pending_claim"

    note_payload: dict[str, Any] = {"action": "unban"}
    if reason:
        note_payload["reason"] = reason
    db.add(
        ModerationLog(
            id=uuid4(),
            action="unban",
            actor_id=auth.user.id,
            target_user_id=target.id,
            notes_encrypted=encrypt_mod_log_note(cfg.secret_key_bytes, note_payload),
        )
    )
    await db.commit()
    await db.refresh(target)
    invalidate_auth_cache(request, user_id=target.id)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    await _broadcast_member_updated(ws_hub, target, action="unban")

    return UnbanUserResponse(
        user_id=target.id,
        status=target.status,  # type: ignore[arg-type]
        is_banned=target.is_banned,
    )


# ---------------------------------------------------------------------------
# Audit Logs
# ---------------------------------------------------------------------------


@router.get("/audit-logs", response_model=AuditLogListResponse)
async def list_audit_logs(
    request: Request,
    action: str | None = Query(default=None, max_length=64),
    target_user_id: UUID | None = Query(default=None),  # noqa: B008
    limit: int = Query(default=50, ge=1, le=200),
    offset: int = Query(default=0, ge=0),
    _auth: AuthContext = Depends(require_role("owner", "admin", "moderator")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuditLogListResponse:
    conditions: list[Any] = []
    if action is not None:
        conditions.append(ModerationLog.action == action)
    if target_user_id is not None:
        conditions.append(ModerationLog.target_user_id == target_user_id)

    count_stmt = select(func.count(ModerationLog.id))
    list_stmt = (
        select(ModerationLog)
        .order_by(ModerationLog.created_at.desc())
        .limit(limit)
        .offset(offset)
    )
    if conditions:
        count_stmt = count_stmt.where(*conditions)
        list_stmt = list_stmt.where(*conditions)

    total = int((await db.execute(count_stmt)).scalar_one())
    rows = (await db.execute(list_stmt)).scalars().all()
    cfg: Settings = request.app.state.settings

    logs: list[AuditLogPublic] = []
    for row in rows:
        note_text, is_opaque = decrypt_mod_log_note(cfg.secret_key_bytes, row.notes_encrypted)
        logs.append(
            AuditLogPublic(
                id=row.id,
                action=row.action,
                actor_id=row.actor_id,
                target_user_id=row.target_user_id,
                channel_id=row.channel_id,
                notes=note_text,
                notes_opaque=is_opaque,
                created_at=row.created_at,
            )
        )

    return AuditLogListResponse(
        logs=logs,
        total=total,
        limit=limit,
        offset=offset,
    )


# ---------------------------------------------------------------------------
# User Provisioning (pending_claim + one-time claim token)
# ---------------------------------------------------------------------------


@router.post(
    "/users/provision",
    response_model=ProvisionUserResponse,
    status_code=status.HTTP_201_CREATED,
)
async def provision_user(
    payload: ProvisionUserRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ProvisionUserResponse:
    username = payload.username.strip().lower()
    if not _USERNAME_RE.fullmatch(username):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Username must be 2..64 lowercase alphanumeric chars (plus . _ -)",
        )
    display_name = payload.display_name.strip()
    if not display_name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="display_name cannot be empty",
        )

    # Check hierarchy: admins may only provision member/moderator; nobody provisions owner.
    check_role_assignment_allowed(auth.role, "member", payload.role)

    existing = (
        await db.execute(select(User.id).where(User.username == username))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already taken",
        )

    cfg: Settings = request.app.state.settings
    now = datetime.now(UTC)
    expires_at = now + timedelta(hours=payload.expires_in_hours)
    raw_claim_token = generate_opaque_token(32)

    user = User(
        id=uuid4(),
        username=username,
        home_domain=cfg.home_domain,
        auth_salt=os.urandom(ARGON2_SALT_LEN),
        password_hash=None,
        recovery_salt=None,
        recovery_auth_hash=None,
        display_name=display_name,
        role=payload.role,
        status="pending_claim",
        is_bot=False,
        mfa_enabled=False,
        is_banned=False,
    )
    db.add(user)
    await db.flush()

    db.add(
        AccountClaimToken(
            id=uuid4(),
            user_id=user.id,
            token_hash=hash_opaque_token(raw_claim_token),
            created_by_admin_id=auth.user.id,
            expires_at=expires_at,
        )
    )
    db.add(
        ModerationLog(
            id=uuid4(),
            action="user_provisioned",
            actor_id=auth.user.id,
            target_user_id=user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"role": payload.role, "expires_in_hours": payload.expires_in_hours},
            ),
        )
    )
    await db.commit()
    await db.refresh(user)

    return ProvisionUserResponse(
        user=_user_to_admin_public(user),
        claim_token=raw_claim_token,
        claim_uri=f"campfire://claim/{cfg.home_domain}/{raw_claim_token}",
        expires_at=expires_at,
    )


# ---------------------------------------------------------------------------
# MFA Reset & Admin Password Reset Token Issuance
# ---------------------------------------------------------------------------


@router.post("/users/{user_id}/reset-mfa", response_model=ResetMfaResponse)
async def reset_user_mfa(
    user_id: UUID,
    request: Request,
    payload: ResetMfaRequest | None = None,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ResetMfaResponse:
    target = await db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot reset MFA for a deleted account",
        )
    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot admin-reset your own MFA; use /api/v1/auth/mfa/disable",
        )
    check_moderation_hierarchy(auth.role, target.role, "reset MFA for")

    cfg: Settings = request.app.state.settings
    now = datetime.now(UTC)
    target.mfa_enabled = False
    target.totp_secret_enc = None
    target.mfa_last_used_step = None
    await db.execute(delete(UserMfaBackupCode).where(UserMfaBackupCode.user_id == target.id))

    sessions_revoked = 0
    revoke_sessions = payload.revoke_sessions if payload is not None else True
    if revoke_sessions:
        sess_res = await db.execute(
            update(Session)
            .where(Session.user_id == target.id, Session.revoked_at.is_(None))
            .values(revoked_at=now)
        )
        sessions_revoked = int(sess_res.rowcount or 0)

    reason = payload.reason if payload is not None else None
    note_payload: dict[str, Any] = {
        "action": "admin_mfa_reset",
        "revoke_sessions": revoke_sessions,
    }
    if reason:
        note_payload["reason"] = reason
    db.add(
        ModerationLog(
            id=uuid4(),
            action="mfa_reset",
            actor_id=auth.user.id,
            target_user_id=target.id,
            notes_encrypted=encrypt_mod_log_note(cfg.secret_key_bytes, note_payload),
        )
    )
    await db.commit()
    await db.refresh(target)
    invalidate_auth_cache(request, user_id=target.id)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        if revoke_sessions:
            await ws_hub.disconnect_user(target.id, code=4401, reason="mfa_reset")
        await _broadcast_member_updated(ws_hub, target, action="mfa_reset")

    return ResetMfaResponse(
        user_id=target.id,
        mfa_enabled=False,
        sessions_revoked=sessions_revoked,
    )


@router.post(
    "/users/{user_id}/reset-token",
    response_model=IssueResetTokenResponse,
    status_code=status.HTTP_201_CREATED,
)
async def issue_user_reset_token(
    user_id: UUID,
    request: Request,
    payload: IssueResetTokenRequest | None = None,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> IssueResetTokenResponse:
    target = await db.get(User, user_id)
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot issue an admin reset token for your own account",
        )
    check_moderation_hierarchy(auth.role, target.role, "issue reset token for")

    if target.is_banned or target.status != "active":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot issue reset token for banned or pending_claim account",
        )

    cfg: Settings = request.app.state.settings
    now = datetime.now(UTC)
    expires_in_hours = payload.expires_in_hours if payload is not None else 24
    expires_at = now + timedelta(hours=expires_in_hours)
    raw_token = generate_opaque_token(32)

    db.add(
        PasswordResetToken(
            id=uuid4(),
            user_id=target.id,
            source="admin",
            token_hash=hash_opaque_token(raw_token),
            created_by_admin_id=auth.user.id,
            expires_at=expires_at,
        )
    )
    reason = payload.reason if payload is not None else None
    note_payload: dict[str, Any] = {
        "action": "admin_reset_token_issued",
        "expires_in_hours": expires_in_hours,
    }
    if reason:
        note_payload["reason"] = reason
    db.add(
        ModerationLog(
            id=uuid4(),
            action="reset_token_issued",
            actor_id=auth.user.id,
            target_user_id=target.id,
            notes_encrypted=encrypt_mod_log_note(cfg.secret_key_bytes, note_payload),
        )
    )
    await db.commit()

    return IssueResetTokenResponse(
        user_id=target.id,
        reset_token=raw_token,
        expires_at=expires_at,
    )


# ---------------------------------------------------------------------------
# Server Settings (incl. write-only encrypted SMTP config)
# ---------------------------------------------------------------------------


@router.get("/settings", response_model=AdminSettingsResponse)
async def get_admin_settings(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminSettingsResponse:
    row = await _load_server_settings(db)
    cfg: Settings = request.app.state.settings
    secrets_dict = load_encrypted_server_secrets(
        cfg.secret_key_bytes,
        row.encrypted_server_secrets,
    )
    return _build_settings_response(row, secrets_dict)


@router.patch("/settings", response_model=AdminSettingsResponse)
async def update_admin_settings(
    payload: UpdateAdminSettingsRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminSettingsResponse:
    row = await _load_server_settings(db, for_update=True)
    cfg: Settings = request.app.state.settings
    fields = payload.model_fields_set
    changed_fields: list[str] = []
    ai_agents_was_enabled = bool(row.ai_agents_enabled)

    if "community_name" in fields and payload.community_name is not None:
        stripped = payload.community_name.strip()
        if not stripped:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="community_name cannot be empty",
            )
        if has_control_chars(stripped):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="community_name must not contain control characters",
            )
        row.community_name = stripped
        changed_fields.append("community_name")
    if "max_upload_bytes" in fields and payload.max_upload_bytes is not None:
        row.max_upload_bytes = payload.max_upload_bytes
        changed_fields.append("max_upload_bytes")
    if "user_quota_bytes" in fields and payload.user_quota_bytes is not None:
        row.user_quota_bytes = payload.user_quota_bytes
        changed_fields.append("user_quota_bytes")
    if "max_stream_bitrate_kbps" in fields and payload.max_stream_bitrate_kbps is not None:
        row.max_stream_bitrate_kbps = payload.max_stream_bitrate_kbps
        changed_fields.append("max_stream_bitrate_kbps")
    if "max_concurrent_streams" in fields and payload.max_concurrent_streams is not None:
        row.max_concurrent_streams = payload.max_concurrent_streams
        changed_fields.append("max_concurrent_streams")
    if "require_invite" in fields and payload.require_invite is not None:
        row.require_invite = payload.require_invite
        changed_fields.append("require_invite")
    if "require_mfa_for_staff" in fields and payload.require_mfa_for_staff is not None:
        row.require_mfa_for_staff = payload.require_mfa_for_staff
        changed_fields.append("require_mfa_for_staff")
    if "default_campfire_scene_id" in fields and payload.default_campfire_scene_id is not None:
        candidate_scene = payload.default_campfire_scene_id.strip()
        manifests: RoomManifestRegistry = request.app.state.room_manifests
        if not candidate_scene or manifests.get(candidate_scene) is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown campfire scene_id '{payload.default_campfire_scene_id}'",
            )
        row.default_campfire_scene_id = candidate_scene
        changed_fields.append("default_campfire_scene_id")
    if "ai_agents_enabled" in fields and payload.ai_agents_enabled is not None:
        row.ai_agents_enabled = payload.ai_agents_enabled
        changed_fields.append("ai_agents_enabled")

    if row.user_quota_bytes < row.max_upload_bytes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="user_quota_bytes must be greater than or equal to max_upload_bytes",
        )

    secrets_dict = load_encrypted_server_secrets(
        cfg.secret_key_bytes,
        row.encrypted_server_secrets,
    )
    secrets_dirty = False

    if payload.clear_smtp:
        if _SMTP_JSON_FIELD in secrets_dict:
            del secrets_dict[_SMTP_JSON_FIELD]
            secrets_dirty = True
            changed_fields.append("smtp_cleared")
    elif payload.smtp is not None:
        existing_smtp = secrets_dict.get(_SMTP_JSON_FIELD)
        smtp_cfg: dict[str, Any] = dict(existing_smtp) if isinstance(existing_smtp, dict) else {}
        smtp_fields = payload.smtp.model_fields_set
        for key in ("host", "port", "username", "password", "from_address", "use_tls", "starttls"):
            if key in smtp_fields:
                value = getattr(payload.smtp, key)
                if value is None or value == "":
                    smtp_cfg.pop(key, None)
                else:
                    if key in ("host", "username", "from_address") and has_control_chars(
                        str(value)
                    ):
                        raise HTTPException(
                            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail=f"smtp.{key} must not contain control characters",
                        )
                    if key == "host":
                        raw_host = str(value).strip()
                        try:
                            parsed_host = urlsplit(f"https://{raw_host}")
                            parsed_port = parsed_host.port
                        except ValueError as exc:
                            raise HTTPException(
                                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                                detail=f"smtp.host is malformed: {exc}",
                            ) from exc
                        if (
                            parsed_host.path
                            or parsed_host.query
                            or parsed_host.fragment
                            or parsed_host.username is not None
                            or parsed_host.password is not None
                            or "@" in parsed_host.netloc
                            or parsed_port is not None
                            or "/" in raw_host
                            or "?" in raw_host
                            or "#" in raw_host
                        ):
                            raise HTTPException(
                                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                                detail=(
                                    "smtp.host must be a bare hostname or IP address "
                                    "without path, query, or port"
                                ),
                            )
                        try:
                            validate_and_resolve_federation_url(
                                f"https://{raw_host}",
                                allowlist=(),
                                resolve_dns=True,
                            )
                        except SsrfValidationError as exc:
                            raise HTTPException(
                                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                                detail=f"smtp.host rejected by SSRF guard: {exc}",
                            ) from exc
                        value = raw_host
                    smtp_cfg[key] = value
        if not cfg.dev_mode and smtp_cfg.get("host"):
            eff_use_tls, eff_starttls = _resolve_smtp_tls_flags(smtp_cfg)
            if not eff_use_tls and not eff_starttls:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=(
                        "SMTP requires either use_tls=true or starttls=true "
                        "when CAMPFIRE_DEV_MODE=false"
                    ),
                )
        secrets_dict[_SMTP_JSON_FIELD] = smtp_cfg
        secrets_dirty = True
        changed_fields.append("smtp")

    if secrets_dirty:
        row.encrypted_server_secrets = save_encrypted_server_secrets(
            cfg.secret_key_bytes,
            secrets_dict,
        )

    if changed_fields:
        db.add(
            ModerationLog(
                id=uuid4(),
                action="settings_updated",
                actor_id=auth.user.id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    {"changed_fields": changed_fields},
                ),
            )
        )

    ai_agent_ids_to_disconnect: list[UUID] = []
    if ai_agents_was_enabled and not row.ai_agents_enabled:
        ai_agent_ids_to_disconnect = list(
            (await db.execute(select(AiAgentConfig.bot_user_id))).scalars().all()
        )

    await db.commit()
    await db.refresh(row)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)

    for ai_bot_id in ai_agent_ids_to_disconnect:
        invalidate_auth_cache(request, user_id=ai_bot_id)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and ai_agent_ids_to_disconnect:
        for ai_bot_id in ai_agent_ids_to_disconnect:
            await ws_hub.disconnect_user(
                ai_bot_id,
                code=4403,
                reason="ai_agents_disabled",
            )

    if any(
        field in changed_fields
        for field in (
            "community_name",
            "max_upload_bytes",
            "max_stream_bitrate_kbps",
            "max_concurrent_streams",
            "default_campfire_scene_id",
            "ai_agents_enabled",
        )
    ):
        await _broadcast_server_settings(ws_hub, row)

    return _build_settings_response(row, secrets_dict)


@router.put("/server-icon", response_model=AdminSettingsResponse)
async def upload_server_icon(
    payload: UpdateServerIconRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminSettingsResponse:
    await acheck_rate_limit(
        request,
        "admin_server_icon",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    raw_bytes = decode_b64_bytes(
        payload.image_b64,
        field_name="image_b64",
        min_len=24,
        max_len=_SERVER_ICON_MAX_BYTES,
    )
    mime, sha256_hex = _validate_server_icon_bytes(raw_bytes)

    row = await _load_server_settings(db, for_update=True)
    cfg: Settings = request.app.state.settings
    row.icon_bytes = raw_bytes
    row.icon_mime = mime
    row.icon_sha256 = sha256_hex
    db.add(
        ModerationLog(
            id=uuid4(),
            action="server_icon_updated",
            actor_id=auth.user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"mime": mime, "sha256": sha256_hex, "bytes": len(raw_bytes)},
            ),
        )
    )
    await db.commit()
    await db.refresh(row)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request, include_icon=True)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    await _broadcast_server_settings(ws_hub, row)

    secrets_dict = load_encrypted_server_secrets(
        cfg.secret_key_bytes,
        row.encrypted_server_secrets,
    )
    return _build_settings_response(row, secrets_dict)


@router.delete("/server-icon", response_model=AdminSettingsResponse)
async def delete_server_icon(
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminSettingsResponse:
    await acheck_rate_limit(
        request,
        "admin_server_icon",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    row = await _load_server_settings(db, for_update=True)
    cfg: Settings = request.app.state.settings
    row.icon_bytes = None
    row.icon_mime = None
    row.icon_sha256 = None
    db.add(
        ModerationLog(
            id=uuid4(),
            action="server_icon_cleared",
            actor_id=auth.user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"cleared": True},
            ),
        )
    )
    await db.commit()
    await db.refresh(row)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request, include_icon=True)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    await _broadcast_server_settings(ws_hub, row)

    secrets_dict = load_encrypted_server_secrets(
        cfg.secret_key_bytes,
        row.encrypted_server_secrets,
    )
    return _build_settings_response(row, secrets_dict)


# ---------------------------------------------------------------------------
# Admin Health Diagnostics (Zero-Secret, Owner/Admin Only)
# ---------------------------------------------------------------------------

_ADMIN_LIVEKIT_PROBE_MAX_TIMEOUT_S = 1.5


def _resolve_server_version(cfg: Settings) -> str:
    try:
        return importlib.metadata.version("campfire-server")
    except importlib.metadata.PackageNotFoundError:
        return cfg.server_version


def _collect_disk_usage(uploads_dir: Path) -> tuple[int, int]:
    """Read filesystem free/total bytes off the event loop without following symlinks."""
    if uploads_dir.is_symlink():
        return 0, 0
    probe_path = uploads_dir
    while not probe_path.exists() and probe_path.parent != probe_path:
        probe_path = probe_path.parent
    try:
        usage = shutil.disk_usage(probe_path)
        return int(usage.free), int(usage.total)
    except OSError:
        return 0, 0


async def _probe_admin_livekit(
    request: Request,
    cfg: Settings,
) -> AdminHealthLiveKit:
    """Probe LiveKit HTTP endpoint with <= 1.5s timeout and zero sensitive leakage."""
    internal_url = cfg.livekit_internal_url
    if not internal_url:
        return AdminHealthLiveKit(ok=True, configured=False, detail="not_configured")

    probe_url = internal_url.rstrip("/") + "/"
    timeout_s = min(float(cfg.livekit_health_timeout_s), _ADMIN_LIVEKIT_PROBE_MAX_TIMEOUT_S)
    http_client: httpx.AsyncClient | None = getattr(request.app.state, "http_client", None)
    try:
        if http_client is not None:
            resp = await http_client.get(
                probe_url,
                timeout=timeout_s,
                follow_redirects=False,
            )
        else:
            async with httpx.AsyncClient(follow_redirects=False) as ephemeral_client:
                resp = await ephemeral_client.get(probe_url, timeout=timeout_s)
        if resp.status_code < 500:
            return AdminHealthLiveKit(ok=True, configured=True, detail="reachable")
        return AdminHealthLiveKit(ok=False, configured=True, detail="unreachable")
    except (httpx.HTTPError, OSError):
        return AdminHealthLiveKit(ok=False, configured=True, detail="unreachable")


@router.get("/health", response_model=AdminHealthResponse)
async def get_admin_health(
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AdminHealthResponse:
    """Return operational server health diagnostics without secrets or PII."""
    await acheck_rate_limit(
        request,
        "admin_health",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    cfg: Settings = request.app.state.settings
    started_at: float = float(getattr(request.app.state, "started_at", time.monotonic()))
    uptime_seconds = max(0, int(time.monotonic() - started_at))

    # Database probe + latency + counts + optional alembic_version.
    db_ok = True
    alembic_revision: str | None = None
    users_active = 0
    channels_count = 0
    active_devices = 0
    t0 = time.perf_counter()
    try:
        await db.execute(text("SELECT 1"))
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)
        users_active = int(
            (
                await db.execute(
                    select(func.count(User.id)).where(
                        User.status == "active",
                        User.is_banned.is_(False),
                        User.is_remote.is_(False),
                    )
                )
            ).scalar_one()
        )
        channels_count = int(
            (
                await db.execute(select(func.count(Channel.id)).where(Channel.type != "dm"))
            ).scalar_one()
        )
        active_devices = int(
            (
                await db.execute(
                    select(func.count(UserIdentityKey.id)).where(
                        UserIdentityKey.revoked_at.is_(None)
                    )
                )
            ).scalar_one()
        )
        try:
            async with db.begin_nested():
                rev_row = (
                    await db.execute(text("SELECT version_num FROM alembic_version LIMIT 1"))
                ).first()
            if rev_row is not None and rev_row[0] is not None:
                alembic_revision = str(rev_row[0])
        except SQLAlchemyError:
            alembic_revision = None
    except (SQLAlchemyError, OSError):
        db_ok = False
        latency_ms = round((time.perf_counter() - t0) * 1000.0, 2)

    uploads_bytes = 0
    uploads_file_count = 0
    if db_ok and not cfg.uploads_dir.is_symlink():
        att_bytes, att_count = (
            await db.execute(
                select(
                    func.coalesce(func.sum(Attachment.ciphertext_byte_size), 0),
                    func.count(Attachment.id),
                )
            )
        ).one()
        rm_bytes, rm_count = (
            await db.execute(
                select(
                    func.coalesce(func.sum(CustomRoom.ciphertext_byte_size), 0),
                    func.count(CustomRoom.id),
                ).where(CustomRoom.ciphertext_byte_size > 0)
            )
        ).one()
        jb_bytes, jb_count = (
            await db.execute(
                select(
                    func.coalesce(func.sum(CustomJukeboxTrack.ciphertext_byte_size), 0),
                    func.count(CustomJukeboxTrack.id),
                ).where(CustomJukeboxTrack.ciphertext_byte_size > 0)
            )
        ).one()
        av_bytes, av_count = (
            await db.execute(
                select(
                    func.coalesce(func.sum(CustomAvatarAsset.ciphertext_byte_size), 0),
                    func.count(CustomAvatarAsset.id),
                ).where(CustomAvatarAsset.ciphertext_byte_size > 0)
            )
        ).one()
        tr_bytes, tr_count = (
            await db.execute(
                select(
                    func.coalesce(func.sum(HearthTrace.ciphertext_byte_size), 0),
                    func.count(HearthTrace.id),
                ).where(HearthTrace.ciphertext_byte_size > 0)
            )
        ).one()
        uploads_bytes = (
            int(att_bytes) + int(rm_bytes) + int(jb_bytes) + int(av_bytes) + int(tr_bytes)
        )
        uploads_file_count = (
            int(att_count) + int(rm_count) + int(jb_count) + int(av_count) + int(tr_count)
        )

    livekit_status, (disk_free_bytes, disk_total_bytes) = await asyncio.gather(
        _probe_admin_livekit(request, cfg),
        asyncio.to_thread(_collect_disk_usage, cfg.uploads_dir),
    )
    storage_stats = AdminHealthStorage(
        uploads_bytes=uploads_bytes,
        uploads_file_count=uploads_file_count,
        disk_free_bytes=disk_free_bytes,
        disk_total_bytes=disk_total_bytes,
    )

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    room_stats = (
        room_state.stats()
        if room_state is not None
        else {"active_rooms": 0, "active_occupants": 0, "active_streams": 0}
    )

    overall: Literal["healthy", "degraded"] = (
        "healthy" if (db_ok and livekit_status.ok) else "degraded"
    )
    return AdminHealthResponse(
        status=overall,
        server_version=_resolve_server_version(cfg),
        pqc_suite_version=PQC_SUITE_VERSION,
        uptime_seconds=uptime_seconds,
        database=AdminHealthDatabase(
            ok=db_ok,
            latency_ms=latency_ms,
            alembic_revision=alembic_revision,
        ),
        livekit=livekit_status,
        realtime=AdminHealthRealtime(
            active_ws_connections=ws_hub.total_connections() if ws_hub is not None else 0,
            active_rooms=room_stats["active_rooms"],
            active_occupants=room_stats["active_occupants"],
            active_streams=room_stats["active_streams"],
        ),
        storage=storage_stats,
        counts=AdminHealthCounts(
            users_active=users_active,
            channels=channels_count,
            active_devices=active_devices,
        ),
    )

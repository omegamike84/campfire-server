"""Phase 5.5 scoped E2EE bots, tokens, channel grants, and ``/command`` manifests."""

from __future__ import annotations

import json
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    AiAgentConfig,
    AiMemoryRequest,
    BotChannelGrant,
    BotCommand,
    BotToken,
    BridgeBotConfig,
    Channel,
    ChannelMember,
    ModerationLog,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.pqc import ARGON2_SALT_LEN
from campfire_server.routers.channels import (
    _channel_to_public,
    _load_channel_ai_agents_map,
    _load_channel_bots_map,
    _load_channel_bridges_map,
    ensure_channel_access,
)
from campfire_server.routers.schemas import (
    AiAgentBadgePublic,
    BridgeBadgePublic,
    BridgeNetworkType,
)
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_guest,
    get_current_auth,
    get_db,
    invalidate_auth_cache,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.server_secrets import encrypt_mod_log_note
from campfire_server.security.tokens import generate_bot_token
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1", tags=["bots"])

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$|^[a-z0-9]{2}$")
_COMMAND_NAME_RE = re.compile(r"^[a-z0-9_-]{1,32}$")
_MAX_COMMANDS_PER_SCOPE = 25
_MAX_ARGS_SCHEMA_KEYS = 32
_MAX_ARGS_SCHEMA_BYTES = 4096
_MAX_ARGS_SCHEMA_DEPTH = 4
_BRIDGE_DEFAULT_LABELS: dict[str, str] = {
    "matrix": "Matrix",
    "xmpp": "XMPP",
    "discord": "Discord",
    "irc": "IRC",
}


def _validate_json_depth(value: Any, max_depth: int, _depth: int = 1) -> None:
    if isinstance(value, dict):
        if _depth > max_depth:
            raise ValueError(f"args_schema exceeds maximum nesting depth of {max_depth}")
        for item in value.values():
            _validate_json_depth(item, max_depth, _depth + 1)
    elif isinstance(value, list):
        if _depth > max_depth:
            raise ValueError(f"args_schema exceeds maximum nesting depth of {max_depth}")
        for item in value:
            _validate_json_depth(item, max_depth, _depth + 1)


# ---------------------------------------------------------------------------
# Wire Schemas
# ---------------------------------------------------------------------------


class BotUserPublic(BaseModel):
    id: UUID
    username: str
    home_domain: str
    handle: str
    display_name: str
    role: str
    status: str
    is_bot: bool = True
    is_banned: bool = False
    created_at: datetime


class BotTokenMetadata(BaseModel):
    id: UUID
    token_prefix: str
    label: str
    scopes: list[str]
    device_id: UUID
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    last_used_at: datetime | None = None
    created_at: datetime


class BotCommandPublic(BaseModel):
    id: UUID
    bot_user_id: UUID
    channel_id: UUID | None = None
    name: str
    description: str
    args_schema: dict[str, Any] = Field(default_factory=dict)
    updated_at: datetime


class BotListItem(BaseModel):
    bot: BotUserPublic
    device_id: UUID | None = None
    fingerprint_sha384: str | None = None
    tokens: list[BotTokenMetadata] = Field(default_factory=list)
    granted_channel_ids: list[UUID] = Field(default_factory=list)
    commands: list[BotCommandPublic] = Field(default_factory=list)
    ai_agent: AiAgentBadgePublic | None = None
    bridge: BridgeBadgePublic | None = None


class CreateBotRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=2, max_length=64)]
    display_name: Annotated[str, Field(min_length=1, max_length=64)]
    token_label: Annotated[str, Field(min_length=1, max_length=64)] = "default"  # noqa: S105
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    bridge_network: BridgeNetworkType | None = None
    bridge_label: Annotated[str, Field(min_length=1, max_length=48)] | None = None

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _USERNAME_RE.fullmatch(cleaned):
            raise ValueError(
                "username must be 2-64 lowercase characters (a-z, 0-9, '.', '_', '-')"
            )
        return cleaned

    @field_validator("display_name")
    @classmethod
    def _validate_display_name(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("display_name cannot be empty")
        return cleaned

    @field_validator("bridge_label")
    @classmethod
    def _validate_bridge_label(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("bridge_label cannot be empty")
        return cleaned

    @model_validator(mode="after")
    def _validate_bridge_fields(self) -> CreateBotRequest:
        if self.bridge_label is not None and self.bridge_network is None:
            raise ValueError("bridge_label requires bridge_network")
        return self


class CreateBotResponse(BaseModel):
    bot: BotUserPublic
    token_id: UUID
    token_prefix: str
    token: str
    device_id: UUID
    bridge: BridgeBadgePublic | None = None


class UpsertBotBridgeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    network: BridgeNetworkType
    network_label: Annotated[str, Field(min_length=1, max_length=48)] | None = None

    @field_validator("network_label")
    @classmethod
    def _validate_network_label(cls, value: str | None) -> str | None:
        if value is None:
            return None
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("network_label cannot be empty")
        return cleaned


class MintBotTokenRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: Annotated[str, Field(min_length=1, max_length=64)] = "default"
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)


class MintBotTokenResponse(BaseModel):
    bot_id: UUID
    token_id: UUID
    token_prefix: str
    token: str
    device_id: UUID
    label: str
    expires_at: datetime | None = None
    created_at: datetime


class BotChannelGrantResponse(BaseModel):
    bot_user_id: UUID
    channel_id: UUID
    granted_at: datetime


class BotCommandInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=32)]
    description: Annotated[str, Field(min_length=1, max_length=200)]
    args_schema: dict[str, Any] = Field(default_factory=dict)

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        if not _COMMAND_NAME_RE.fullmatch(value):
            raise ValueError("command name must match ^[a-z0-9_-]{1,32}$")
        return value

    @field_validator("description")
    @classmethod
    def _validate_description(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("description cannot be empty")
        return cleaned

    @field_validator("args_schema")
    @classmethod
    def _validate_args_schema(cls, value: dict[str, Any]) -> dict[str, Any]:
        if len(value) > _MAX_ARGS_SCHEMA_KEYS:
            raise ValueError(f"args_schema may contain at most {_MAX_ARGS_SCHEMA_KEYS} keys")
        _validate_json_depth(value, _MAX_ARGS_SCHEMA_DEPTH)
        try:
            encoded = json.dumps(
                value, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("args_schema must contain valid JSON values") from exc
        if len(encoded) > _MAX_ARGS_SCHEMA_BYTES:
            raise ValueError(
                f"args_schema serialized JSON exceeds {_MAX_ARGS_SCHEMA_BYTES} UTF-8 bytes"
            )
        return value


class PutBotCommandsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    channel_id: UUID | None = None
    commands: Annotated[list[BotCommandInput], Field(max_length=_MAX_COMMANDS_PER_SCOPE)]


class PutBotCommandsResponse(BaseModel):
    bot_user_id: UUID
    channel_id: UUID | None = None
    commands: list[BotCommandPublic]


class ChannelBotCommandsEntry(BaseModel):
    bot_user_id: UUID
    username: str
    handle: str
    display_name: str
    commands: list[BotCommandPublic]


class ChannelCommandsResponse(BaseModel):
    channel_id: UUID
    bots: list[ChannelBotCommandsEntry]


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _bot_user_to_public(user: User) -> BotUserPublic:
    return BotUserPublic(
        id=user.id,
        username=user.username,
        home_domain=user.home_domain,
        handle=f"{user.username}@{user.home_domain}",
        display_name=user.display_name,
        role=user.role,
        status=user.status,
        is_bot=user.is_bot,
        is_banned=user.is_banned,
        created_at=user.created_at,
    )


def _token_to_meta(tok: BotToken) -> BotTokenMetadata:
    return BotTokenMetadata(
        id=tok.id,
        token_prefix=tok.token_prefix,
        label=tok.label,
        scopes=list(tok.scopes_json or []),
        device_id=tok.device_id,
        expires_at=tok.expires_at,
        revoked_at=tok.revoked_at,
        last_used_at=tok.last_used_at,
        created_at=tok.created_at,
    )


def _cmd_to_public(row: BotCommand) -> BotCommandPublic:
    return BotCommandPublic(
        id=row.id,
        bot_user_id=row.bot_user_id,
        channel_id=row.channel_id,
        name=row.name,
        description=row.description,
        args_schema=dict(row.args_schema_json or {}),
        updated_at=row.updated_at,
    )


async def _channel_target_members(db: AsyncSession, channel: Channel) -> set[str] | None:
    if not channel.is_private:
        return None
    m_rows = (
        await db.execute(
            select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
        )
    ).scalars().all()
    return {str(uid).lower() for uid in m_rows}


# ---------------------------------------------------------------------------
# Admin Bot Management
# ---------------------------------------------------------------------------


@router.post("/admin/bots", response_model=CreateBotResponse, status_code=status.HTTP_201_CREATED)
async def create_bot(
    payload: CreateBotRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> CreateBotResponse:
    """Create a scoped bot user (``role='member'``) and return its one-time ``cfb_`` token."""
    await acheck_rate_limit(
        request,
        "admin_bot_create",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    cfg: Settings = request.app.state.settings
    now = datetime.now(UTC)
    expires_at = (
        now + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )

    bot_user = User(
        id=uuid4(),
        username=payload.username,
        home_domain=cfg.home_domain.strip().lower(),
        auth_salt=os.urandom(ARGON2_SALT_LEN),
        password_hash=None,
        recovery_salt=None,
        recovery_auth_hash=None,
        display_name=payload.display_name,
        role="member",
        status="active",
        is_bot=True,
        is_banned=False,
    )
    device_id = uuid4()
    raw_token, token_prefix, token_hash = generate_bot_token()
    bot_token = BotToken(
        id=uuid4(),
        bot_user_id=bot_user.id,
        created_by_user_id=auth.user.id,
        device_id=device_id,
        token_prefix=token_prefix,
        token_hash=token_hash,
        label=payload.token_label.strip() or "default",
        scopes_json=["bot"],
        expires_at=expires_at,
        created_at=now,
    )

    db.add(bot_user)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user or bot with that username already exists",
        ) from exc

    db.add(bot_token)
    bridge_badge: BridgeBadgePublic | None = None
    if payload.bridge_network is not None:
        bridge_label = (
            payload.bridge_label or _BRIDGE_DEFAULT_LABELS[payload.bridge_network]
        )
        db.add(
            BridgeBotConfig(
                bot_user_id=bot_user.id,
                network=payload.bridge_network,
                network_label=bridge_label,
                created_at=now,
                updated_at=now,
            )
        )
        bridge_badge = BridgeBadgePublic(
            bot_user_id=bot_user.id,
            username=bot_user.username,
            display_name=bot_user.display_name,
            network=payload.bridge_network,
            network_label=bridge_label,
        )
    log_note: dict[str, Any] = {
        "bot_username": bot_user.username,
        "device_id": str(device_id),
        "token_id": str(bot_token.id),
        "token_prefix": token_prefix,
    }
    if payload.bridge_network is not None:
        log_note["bridge_network"] = payload.bridge_network
    db.add(
        ModerationLog(
            id=uuid4(),
            action="bot_created",
            actor_id=auth.user.id,
            target_user_id=bot_user.id,
            notes_encrypted=encrypt_mod_log_note(cfg.secret_key_bytes, log_note),
        )
    )
    await db.commit()
    await db.refresh(bot_user)

    return CreateBotResponse(
        bot=_bot_user_to_public(bot_user),
        token_id=bot_token.id,
        token_prefix=token_prefix,
        token=raw_token,
        device_id=device_id,
        bridge=bridge_badge,
    )


@router.get("/admin/bots", response_model=list[BotListItem])
async def list_bots(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[BotListItem]:
    """List all non-deleted bots with token metadata (never hashes), grants, and commands."""
    bots = (
        await db.execute(
            select(User)
            .where(User.is_bot.is_(True), User.status != "deleted")
            .order_by(User.created_at.asc())
        )
    ).scalars().all()
    if not bots:
        return []

    bot_ids = [b.id for b in bots]
    tokens = (
        await db.execute(
            select(BotToken)
            .where(BotToken.bot_user_id.in_(bot_ids))
            .order_by(BotToken.created_at.desc())
        )
    ).scalars().all()
    tokens_by_bot: dict[UUID, list[BotToken]] = {}
    for tok in tokens:
        tokens_by_bot.setdefault(tok.bot_user_id, []).append(tok)

    grants = (
        await db.execute(
            select(BotChannelGrant.bot_user_id, BotChannelGrant.channel_id).where(
                BotChannelGrant.bot_user_id.in_(bot_ids)
            )
        )
    ).all()
    grants_by_bot: dict[UUID, list[UUID]] = {}
    for buid, cid in grants:
        grants_by_bot.setdefault(buid, []).append(cid)

    cmds = (
        await db.execute(
            select(BotCommand)
            .where(BotCommand.bot_user_id.in_(bot_ids))
            .order_by(BotCommand.name.asc())
        )
    ).scalars().all()
    cmds_by_bot: dict[UUID, list[BotCommand]] = {}
    for cmd in cmds:
        cmds_by_bot.setdefault(cmd.bot_user_id, []).append(cmd)

    keys = (
        await db.execute(
            select(UserIdentityKey)
            .where(
                UserIdentityKey.user_id.in_(bot_ids),
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(UserIdentityKey.created_at.desc())
        )
    ).scalars().all()
    active_key_by_bot: dict[UUID, UserIdentityKey] = {}
    for k in keys:
        active_key_by_bot.setdefault(k.user_id, k)

    ai_configs = (
        await db.execute(select(AiAgentConfig).where(AiAgentConfig.bot_user_id.in_(bot_ids)))
    ).scalars().all()
    ai_by_bot = {cfg.bot_user_id: cfg for cfg in ai_configs}

    bridge_configs = (
        await db.execute(select(BridgeBotConfig).where(BridgeBotConfig.bot_user_id.in_(bot_ids)))
    ).scalars().all()
    bridge_by_bot = {cfg.bot_user_id: cfg for cfg in bridge_configs}

    items: list[BotListItem] = []
    for bot in bots:
        active_key = active_key_by_bot.get(bot.id)
        bot_tokens = tokens_by_bot.get(bot.id, [])
        device_id: UUID | None = (
            active_key.device_id
            if active_key is not None
            else (bot_tokens[0].device_id if bot_tokens else None)
        )
        ai_cfg = ai_by_bot.get(bot.id)
        ai_badge = (
            AiAgentBadgePublic(
                bot_user_id=bot.id,
                username=bot.username,
                display_name=bot.display_name,
                provider_type=ai_cfg.provider_type,  # type: ignore[arg-type]
                provider_label=ai_cfg.provider_label,
            )
            if ai_cfg is not None
            else None
        )
        bridge_cfg = bridge_by_bot.get(bot.id)
        bridge_badge = (
            BridgeBadgePublic(
                bot_user_id=bot.id,
                username=bot.username,
                display_name=bot.display_name,
                network=bridge_cfg.network,  # type: ignore[arg-type]
                network_label=bridge_cfg.network_label,
            )
            if bridge_cfg is not None
            else None
        )
        items.append(
            BotListItem(
                bot=_bot_user_to_public(bot),
                device_id=device_id,
                fingerprint_sha384=(
                    active_key.fingerprint_sha384 if active_key is not None else None
                ),
                tokens=[_token_to_meta(t) for t in bot_tokens],
                granted_channel_ids=grants_by_bot.get(bot.id, []),
                commands=[_cmd_to_public(c) for c in cmds_by_bot.get(bot.id, [])],
                ai_agent=ai_badge,
                bridge=bridge_badge,
            )
        )
    return items


@router.put("/admin/bots/{bot_id}/bridge", response_model=BridgeBadgePublic)
async def upsert_bot_bridge(
    bot_id: UUID,
    payload: UpsertBotBridgeRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BridgeBadgePublic:
    """Create or update a bot's sidecar bridge badge and broadcast ``channel_updated``."""
    bot = await db.get(User, bot_id)
    if bot is None or not bot.is_bot or bot.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bot not found",
        )
    now = datetime.now(UTC)
    label = payload.network_label or _BRIDGE_DEFAULT_LABELS[payload.network]
    existing = await db.get(BridgeBotConfig, bot.id)
    if existing is None:
        existing = BridgeBotConfig(
            bot_user_id=bot.id,
            network=payload.network,
            network_label=label,
            created_at=now,
            updated_at=now,
        )
        db.add(existing)
    else:
        existing.network = payload.network
        existing.network_label = label
        existing.updated_at = now

    cfg: Settings = request.app.state.settings
    db.add(
        ModerationLog(
            id=uuid4(),
            action="bot_bridge_updated",
            actor_id=auth.user.id,
            target_user_id=bot.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"network": payload.network, "network_label": label},
            ),
        )
    )
    await db.commit()

    granted_channel_ids = list(
        (
            await db.execute(
                select(BotChannelGrant.channel_id).where(BotChannelGrant.bot_user_id == bot.id)
            )
        ).scalars().all()
    )
    channel_broadcasts: list[
        tuple[
            Channel,
            set[str] | None,
            list[str],
            list[AiAgentBadgePublic],
            list[BridgeBadgePublic],
        ]
    ] = []
    if granted_channel_ids:
        channels = list(
            (
                await db.execute(select(Channel).where(Channel.id.in_(granted_channel_ids)))
            ).scalars().all()
        )
        bots_map = await _load_channel_bots_map(db, granted_channel_ids)
        ai_map = await _load_channel_ai_agents_map(db, granted_channel_ids)
        bridges_map = await _load_channel_bridges_map(db, granted_channel_ids)
        for ch in channels:
            members = await _channel_target_members(db, ch)
            channel_broadcasts.append(
                (
                    ch,
                    members,
                    bots_map.get(ch.id, []),
                    ai_map.get(ch.id, []),
                    bridges_map.get(ch.id, []),
                )
            )

    badge = BridgeBadgePublic(
        bot_user_id=bot.id,
        username=bot.username,
        display_name=bot.display_name,
        network=payload.network,
        network_label=label,
    )
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    room_state = getattr(request.app.state, "room_state", None)
    if ws_hub is not None and channel_broadcasts:
        for ch, target_members, bot_names, ai_badges, bridges in channel_broadcasts:
            ch_public = _channel_to_public(
                ch,
                occupant_count=(
                    await room_state.aoccupancy_count(ch.id) if room_state is not None else 0
                ),
                bot_names=bot_names,
                ai_agents=ai_badges,
                active_bridges=bridges,
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "channel_updated",
                {"channel": ch_public.model_dump(mode="json")},
            )
    return badge


@router.delete(
    "/admin/bots/{bot_id}/bridge",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_bot_bridge(
    bot_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Remove a bot's sidecar bridge config, revoke all channel grants, and trigger CEK rotation."""
    bot = await db.get(User, bot_id)
    if bot is None or not bot.is_bot or bot.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bot not found",
        )
    existing = await db.get(BridgeBotConfig, bot.id)
    if existing is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bridge config not found",
        )
    removed_network = existing.network
    granted_channel_ids = list(
        (
            await db.execute(
                select(BotChannelGrant.channel_id).where(BotChannelGrant.bot_user_id == bot.id)
            )
        ).scalars().all()
    )
    active_dev_id = (
        await db.execute(
            select(UserIdentityKey.device_id)
            .where(UserIdentityKey.user_id == bot.id)
            .order_by(UserIdentityKey.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    affected_channels: list[Channel] = []
    if granted_channel_ids:
        affected_channels = list(
            (
                await db.execute(select(Channel).where(Channel.id.in_(granted_channel_ids)))
            ).scalars().all()
        )
        await db.execute(
            update(Channel)
            .where(Channel.id.in_(granted_channel_ids))
            .values(cek_rotation_pending=True)
        )
        await db.execute(
            delete(BotCommand).where(
                BotCommand.bot_user_id == bot.id,
                BotCommand.channel_id.in_(granted_channel_ids),
            )
        )
        await db.execute(delete(BotChannelGrant).where(BotChannelGrant.bot_user_id == bot.id))

    await db.delete(existing)
    cfg: Settings = request.app.state.settings
    db.add(
        ModerationLog(
            id=uuid4(),
            action="bot_bridge_removed",
            actor_id=auth.user.id,
            target_user_id=bot.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {
                    "network": removed_network,
                    "revoked_channels": [str(cid) for cid in granted_channel_ids],
                },
            ),
        )
    )
    await db.commit()
    invalidate_auth_cache(request, user_id=bot.id)

    channel_broadcasts: list[
        tuple[
            Channel,
            set[str] | None,
            list[str],
            list[AiAgentBadgePublic],
            list[BridgeBadgePublic],
        ]
    ] = []
    if granted_channel_ids:
        bots_map = await _load_channel_bots_map(db, granted_channel_ids)
        ai_map = await _load_channel_ai_agents_map(db, granted_channel_ids)
        bridges_map = await _load_channel_bridges_map(db, granted_channel_ids)
        for ch in affected_channels:
            ch.cek_rotation_pending = True
            members = await _channel_target_members(db, ch)
            channel_broadcasts.append(
                (
                    ch,
                    members,
                    bots_map.get(ch.id, []),
                    ai_map.get(ch.id, []),
                    bridges_map.get(ch.id, []),
                )
            )
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    room_state = getattr(request.app.state, "room_state", None)
    if ws_hub is not None:
        for ch_id in granted_channel_ids:
            if hasattr(ws_hub, "arevoke_bot_channel"):
                await ws_hub.arevoke_bot_channel(bot.id, ch_id)
            else:
                ws_hub.revoke_bot_channel(bot.id, ch_id)
        for ch, target_members, bot_names, ai_badges, bridges in channel_broadcasts:
            ch_public = _channel_to_public(
                ch,
                occupant_count=(
                    await room_state.aoccupancy_count(ch.id) if room_state is not None else 0
                ),
                bot_names=bot_names,
                ai_agents=ai_badges,
                active_bridges=bridges,
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "cek_rotation_required",
                {
                    "channel_id": str(ch.id),
                    "current_epoch": ch.current_key_epoch,
                    "next_epoch": ch.current_key_epoch + 1,
                    "reason": "bot_removed",
                    "excluded_user_id": str(bot.id),
                    "excluded_device_id": str(active_dev_id) if active_dev_id is not None else None,
                },
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "channel_updated",
                {"channel": ch_public.model_dump(mode="json")},
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/admin/bots/{bot_id}/tokens",
    response_model=MintBotTokenResponse,
    status_code=status.HTTP_201_CREATED,
)
async def mint_bot_token(
    bot_id: UUID,
    payload: MintBotTokenRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MintBotTokenResponse:
    """Mint a new ``cfb_`` token bound to the bot's device (returned once)."""
    await acheck_rate_limit(
        request,
        "admin_mint_bot_token",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    bot = await db.get(User, bot_id)
    if bot is None or not bot.is_bot or bot.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bot not found",
        )
    if bot.is_banned or bot.status != "active":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Bot account is not active",
        )
    active_tok_count = int(
        (
            await db.execute(
                select(func.count())
                .select_from(BotToken)
                .where(
                    BotToken.bot_user_id == bot.id,
                    BotToken.revoked_at.is_(None),
                )
            )
        ).scalar_one()
        or 0
    )
    if active_tok_count >= 10:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Maximum active bot tokens (10) reached; revoke unused tokens first",
        )

    active_key = (
        await db.execute(
            select(UserIdentityKey)
            .where(
                UserIdentityKey.user_id == bot.id,
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(UserIdentityKey.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if active_key is not None:
        device_id = active_key.device_id
    else:
        latest_token_dev = (
            await db.execute(
                select(BotToken.device_id)
                .where(BotToken.bot_user_id == bot.id)
                .order_by(BotToken.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        if latest_token_dev is not None:
            revoked_key = (
                await db.execute(
                    select(UserIdentityKey.id).where(
                        UserIdentityKey.user_id == bot.id,
                        UserIdentityKey.device_id == latest_token_dev,
                        UserIdentityKey.revoked_at.is_not(None),
                    )
                )
            ).scalar_one_or_none()
            device_id = uuid4() if revoked_key is not None else latest_token_dev
        else:
            device_id = uuid4()

    now = datetime.now(UTC)
    expires_at = (
        now + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )
    raw_token, token_prefix, token_hash = generate_bot_token()
    tok = BotToken(
        id=uuid4(),
        bot_user_id=bot.id,
        created_by_user_id=auth.user.id,
        device_id=device_id,
        token_prefix=token_prefix,
        token_hash=token_hash,
        label=payload.label.strip() or "default",
        scopes_json=["bot"],
        expires_at=expires_at,
        created_at=now,
    )
    cfg: Settings = request.app.state.settings
    db.add(tok)
    db.add(
        ModerationLog(
            id=uuid4(),
            action="bot_token_created",
            actor_id=auth.user.id,
            target_user_id=bot.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"token_id": str(tok.id), "token_prefix": token_prefix, "label": tok.label},
            ),
        )
    )
    await db.commit()
    return MintBotTokenResponse(
        bot_id=bot.id,
        token_id=tok.id,
        token_prefix=token_prefix,
        token=raw_token,
        device_id=device_id,
        label=tok.label,
        expires_at=expires_at,
        created_at=now,
    )


@router.delete(
    "/admin/bots/{bot_id}/tokens/{token_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def revoke_bot_token(
    bot_id: UUID,
    token_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Revoke a bot token immediately and disconnect the bot's active WebSocket sessions."""
    tok = (
        await db.execute(
            select(BotToken).where(
                BotToken.id == token_id,
                BotToken.bot_user_id == bot_id,
            )
        )
    ).scalar_one_or_none()
    if tok is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bot token not found",
        )
    if tok.revoked_at is None:
        cfg: Settings = request.app.state.settings
        tok.revoked_at = datetime.now(UTC)
        db.add(
            ModerationLog(
                id=uuid4(),
                action="bot_token_revoked",
                actor_id=auth.user.id,
                target_user_id=bot_id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    {"token_id": str(tok.id), "token_prefix": tok.token_prefix},
                ),
            )
        )
        await db.commit()
    await db.close()
    invalidate_auth_cache(request, user_id=bot_id, session_id=token_id)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.disconnect_user(bot_id, code=4401, reason="bot_token_revoked")
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post(
    "/admin/bots/{bot_id}/channels/{channel_id}",
    response_model=BotChannelGrantResponse,
)
async def grant_bot_channel(
    bot_id: UUID,
    channel_id: UUID,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BotChannelGrantResponse:
    """Grant a bot access to a non-DM channel (idempotent) and emit ``channel_updated``."""
    bot = await db.get(User, bot_id)
    if bot is None or not bot.is_bot or bot.status != "active" or bot.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Active bot not found",
        )
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    ai_cfg = await db.get(AiAgentConfig, bot.id)
    if ai_cfg is not None:
        settings_row = await db.get(ServerSettings, 1)
        if settings_row is None or not settings_row.ai_agents_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="AI agents are disabled on this server",
            )
        if channel.type != "text":
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="AI agents may only be invited to text channels",
            )

    existing = await db.get(BotChannelGrant, (bot.id, channel.id))
    created = False
    if existing is None:
        existing = BotChannelGrant(
            bot_user_id=bot.id,
            channel_id=channel.id,
            granted_by_user_id=auth.user.id,
            granted_at=datetime.now(UTC),
        )
        db.add(existing)
        cfg: Settings = request.app.state.settings
        db.add(
            ModerationLog(
                id=uuid4(),
                action="bot_channel_granted",
                actor_id=auth.user.id,
                target_user_id=bot.id,
                channel_id=channel.id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    {"bot_username": bot.username, "channel_id": str(channel.id)},
                ),
            )
        )
        await db.commit()
        await db.refresh(existing)
        created = True
        response.status_code = status.HTTP_201_CREATED
    else:
        response.status_code = status.HTTP_200_OK

    granted_at = existing.granted_at
    target_members = await _channel_target_members(db, channel)
    bots_by_channel = await _load_channel_bots_map(db, [channel.id])
    ai_by_channel = await _load_channel_ai_agents_map(db, [channel.id])
    bridges_by_channel = await _load_channel_bridges_map(db, [channel.id])
    room_state = getattr(request.app.state, "room_state", None)
    ch_public = _channel_to_public(
        channel,
        occupant_count=(
            await room_state.aoccupancy_count(channel.id) if room_state is not None else 0
        ),
        bot_names=bots_by_channel.get(channel.id),
        ai_agents=ai_by_channel.get(channel.id),
        active_bridges=bridges_by_channel.get(channel.id),
    )
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        if hasattr(ws_hub, "agrant_bot_channel"):
            await ws_hub.agrant_bot_channel(bot_id, channel_id)
        else:
            ws_hub.grant_bot_channel(bot_id, channel_id)
        if created:
            await ws_hub.broadcast_channel(
                channel_id,
                target_members,
                "channel_updated",
                {"channel": ch_public.model_dump(mode="json")},
            )
    return BotChannelGrantResponse(
        bot_user_id=bot_id,
        channel_id=channel_id,
        granted_at=granted_at,
    )


@router.delete(
    "/admin/bots/{bot_id}/channels/{channel_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def revoke_bot_channel(
    bot_id: UUID,
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Revoke a bot's channel access and trigger ``cek_rotation_required`` (``bot_removed``)."""
    grant = await db.get(BotChannelGrant, (bot_id, channel_id))
    if grant is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bot channel grant not found",
        )
    channel = await db.get(Channel, channel_id)
    if channel is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )

    active_dev_id = (
        await db.execute(
            select(UserIdentityKey.device_id)
            .where(UserIdentityKey.user_id == bot_id)
            .order_by(UserIdentityKey.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    await db.delete(grant)
    await db.execute(
        delete(BotCommand).where(
            BotCommand.bot_user_id == bot_id,
            BotCommand.channel_id == channel_id,
        )
    )
    channel.cek_rotation_pending = True
    cfg: Settings = request.app.state.settings
    db.add(
        ModerationLog(
            id=uuid4(),
            action="bot_channel_revoked",
            actor_id=auth.user.id,
            target_user_id=bot_id,
            channel_id=channel_id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"bot_user_id": str(bot_id), "channel_id": str(channel_id)},
            ),
        )
    )
    await db.commit()
    await db.refresh(channel)

    ch_current_epoch = channel.current_key_epoch
    target_members = await _channel_target_members(db, channel)
    bots_by_channel = await _load_channel_bots_map(db, [channel.id])
    ai_by_channel = await _load_channel_ai_agents_map(db, [channel.id])
    bridges_by_channel = await _load_channel_bridges_map(db, [channel.id])
    room_state = getattr(request.app.state, "room_state", None)
    ch_public = _channel_to_public(
        channel,
        occupant_count=(
            await room_state.aoccupancy_count(channel.id) if room_state is not None else 0
        ),
        bot_names=bots_by_channel.get(channel.id),
        ai_agents=ai_by_channel.get(channel.id),
        active_bridges=bridges_by_channel.get(channel.id),
    )
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        if hasattr(ws_hub, "arevoke_bot_channel"):
            await ws_hub.arevoke_bot_channel(bot_id, channel_id)
        else:
            ws_hub.revoke_bot_channel(bot_id, channel_id)
        await ws_hub.broadcast_channel(
            channel_id,
            target_members,
            "cek_rotation_required",
            {
                "channel_id": str(channel_id),
                "current_epoch": ch_current_epoch,
                "next_epoch": ch_current_epoch + 1,
                "reason": "bot_removed",
                "excluded_user_id": str(bot_id),
                "excluded_device_id": str(active_dev_id) if active_dev_id is not None else None,
            },
        )
        await ws_hub.broadcast_channel(
            channel_id,
            target_members,
            "channel_updated",
            {"channel": ch_public.model_dump(mode="json")},
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.delete("/admin/bots/{bot_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_bot(
    bot_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Delete a bot: revoke tokens/keys, clear grants/commands, mark channels for CEK rotation."""
    bot = await db.get(User, bot_id)
    if bot is None or not bot.is_bot or bot.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Bot not found",
        )

    now = datetime.now(UTC)
    granted_channel_ids = list(
        (
            await db.execute(
                select(BotChannelGrant.channel_id).where(BotChannelGrant.bot_user_id == bot.id)
            )
        ).scalars().all()
    )
    active_dev_id = (
        await db.execute(
            select(UserIdentityKey.device_id)
            .where(UserIdentityKey.user_id == bot.id)
            .order_by(UserIdentityKey.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    affected_channels: list[Channel] = []
    if granted_channel_ids:
        affected_channels = list(
            (
                await db.execute(
                    select(Channel).where(Channel.id.in_(granted_channel_ids))
                )
            ).scalars().all()
        )
        await db.execute(
            update(Channel)
            .where(Channel.id.in_(granted_channel_ids))
            .values(cek_rotation_pending=True)
        )

    await db.execute(
        update(BotToken)
        .where(BotToken.bot_user_id == bot.id, BotToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await db.execute(
        update(UserIdentityKey)
        .where(UserIdentityKey.user_id == bot.id, UserIdentityKey.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await db.execute(delete(BotChannelGrant).where(BotChannelGrant.bot_user_id == bot.id))
    await db.execute(delete(BotCommand).where(BotCommand.bot_user_id == bot.id))
    await db.execute(
        update(AiMemoryRequest)
        .where(AiMemoryRequest.bot_user_id == bot.id)
        .values(response_json=None)
    )
    await db.execute(delete(AiAgentConfig).where(AiAgentConfig.bot_user_id == bot.id))
    await db.execute(delete(BridgeBotConfig).where(BridgeBotConfig.bot_user_id == bot.id))

    bot.status = "deleted"
    bot.is_banned = False
    bot.avatar_bytes = None
    bot.avatar_mime = None
    bot.avatar_sha256 = None

    cfg: Settings = request.app.state.settings
    db.add(
        ModerationLog(
            id=uuid4(),
            action="bot_deleted",
            actor_id=auth.user.id,
            target_user_id=bot.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {
                    "bot_username": bot.username,
                    "affected_channels": [str(cid) for cid in granted_channel_ids],
                },
            ),
        )
    )
    await db.commit()
    invalidate_auth_cache(request, user_id=bot.id)

    channel_broadcasts: list[
        tuple[
            Channel,
            set[str] | None,
            list[str],
            list[AiAgentBadgePublic],
            list[BridgeBadgePublic],
        ]
    ] = []
    affected_ids = [ch.id for ch in affected_channels]
    bots_map = await _load_channel_bots_map(db, affected_ids)
    ai_map = await _load_channel_ai_agents_map(db, affected_ids)
    bridges_map = await _load_channel_bridges_map(db, affected_ids)
    for ch in affected_channels:
        ch.cek_rotation_pending = True
        members = await _channel_target_members(db, ch)
        channel_broadcasts.append(
            (
                ch,
                members,
                bots_map.get(ch.id, []),
                ai_map.get(ch.id, []),
                bridges_map.get(ch.id, []),
            )
        )
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    room_state = getattr(request.app.state, "room_state", None)
    if ws_hub is not None:
        if hasattr(ws_hub, "aclear_bot_channels"):
            await ws_hub.aclear_bot_channels(bot_id)
        else:
            ws_hub.clear_bot_channels(bot_id)
        await ws_hub.disconnect_user(bot_id, code=4401, reason="bot_deleted")
        for ch, target_members, bot_names, ai_badges, bridges in channel_broadcasts:
            ch_public = _channel_to_public(
                ch,
                occupant_count=(
                    await room_state.aoccupancy_count(ch.id) if room_state is not None else 0
                ),
                bot_names=bot_names,
                ai_agents=ai_badges,
                active_bridges=bridges,
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "cek_rotation_required",
                {
                    "channel_id": str(ch.id),
                    "current_epoch": ch.current_key_epoch,
                    "next_epoch": ch.current_key_epoch + 1,
                    "reason": "bot_removed",
                    "excluded_user_id": str(bot_id),
                    "excluded_device_id": str(active_dev_id) if active_dev_id is not None else None,
                },
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "channel_updated",
                {"channel": ch_public.model_dump(mode="json")},
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Bot & Member /command Manifests
# ---------------------------------------------------------------------------


@router.put("/bots/me/commands", response_model=PutBotCommandsResponse)
async def put_my_bot_commands(
    payload: PutBotCommandsRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PutBotCommandsResponse:
    """Replace the authenticated bot's ``/command`` manifest (global or granted channel)."""
    if not auth.user.is_bot:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only bot accounts may register command manifests",
        )
    await acheck_rate_limit(
        request,
        "bot_commands_put",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    seen_names: set[str] = set()
    for cmd in payload.commands:
        if cmd.name in seen_names:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Duplicate command name in manifest: {cmd.name}",
            )
        seen_names.add(cmd.name)

    affected_channels: list[Channel] = []
    if payload.channel_id is not None:
        channel = await db.get(Channel, payload.channel_id)
        if channel is None or channel.type == "dm":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Channel not found",
            )
        grant = await db.get(BotChannelGrant, (auth.user.id, payload.channel_id))
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bot is not granted access to this channel",
            )
        affected_channels = [channel]
        await db.execute(
            delete(BotCommand).where(
                BotCommand.bot_user_id == auth.user.id,
                BotCommand.channel_id == payload.channel_id,
            )
        )
    else:
        granted_ids = list(
            (
                await db.execute(
                    select(BotChannelGrant.channel_id).where(
                        BotChannelGrant.bot_user_id == auth.user.id
                    )
                )
            ).scalars().all()
        )
        if granted_ids:
            affected_channels = list(
                (
                    await db.execute(
                        select(Channel).where(
                            Channel.id.in_(granted_ids),
                            Channel.type != "dm",
                        )
                    )
                ).scalars().all()
            )
        await db.execute(
            delete(BotCommand).where(
                BotCommand.bot_user_id == auth.user.id,
                BotCommand.channel_id.is_(None),
            )
        )

    now = datetime.now(UTC)
    new_rows = [
        BotCommand(
            id=uuid4(),
            bot_user_id=auth.user.id,
            channel_id=payload.channel_id,
            name=cmd.name,
            description=cmd.description,
            args_schema_json=cmd.args_schema,
            updated_at=now,
        )
        for cmd in payload.commands
    ]
    if new_rows:
        db.add_all(new_rows)
    await db.commit()

    broadcasts: list[tuple[UUID, set[str] | None]] = []
    for ch in affected_channels:
        broadcasts.append((ch.id, await _channel_target_members(db, ch)))
    bot_user_id = auth.user.id
    scope_channel_id = payload.channel_id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        for ch_id, target_members in broadcasts:
            await ws_hub.broadcast_channel(
                ch_id,
                target_members,
                "bot_commands_updated",
                {
                    "channel_id": str(ch_id),
                    "bot_user_id": str(bot_user_id),
                    "scope": "channel" if scope_channel_id is not None else "global",
                },
            )

    return PutBotCommandsResponse(
        bot_user_id=bot_user_id,
        channel_id=scope_channel_id,
        commands=[_cmd_to_public(r) for r in new_rows],
    )


@router.get("/channels/{channel_id}/commands", response_model=ChannelCommandsResponse)
async def get_channel_commands(
    channel_id: UUID,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelCommandsResponse:
    """Return active granted bots and their merged ``/command`` manifests for a channel."""
    ensure_not_guest(auth, "Guests cannot query bot command manifests")
    channel = await ensure_channel_access(
        db,
        channel_id,
        auth.user.id,
        is_bot=auth.user.is_bot,
        scoped_channel_id=auth.scoped_channel_id,
    )
    if channel.type == "dm":
        return ChannelCommandsResponse(channel_id=channel.id, bots=[])

    bots = (
        await db.execute(
            select(User)
            .join(BotChannelGrant, BotChannelGrant.bot_user_id == User.id)
            .where(
                BotChannelGrant.channel_id == channel.id,
                User.is_bot.is_(True),
                User.status == "active",
                User.is_banned.is_(False),
            )
            .order_by(User.display_name.asc(), User.username.asc())
        )
    ).scalars().all()
    if not bots:
        return ChannelCommandsResponse(channel_id=channel.id, bots=[])

    bot_ids = [b.id for b in bots]
    cmds = (
        await db.execute(
            select(BotCommand)
            .where(
                BotCommand.bot_user_id.in_(bot_ids),
                BotCommand.channel_id.is_(None) | (BotCommand.channel_id == channel.id),
            )
            .order_by(BotCommand.name.asc())
        )
    ).scalars().all()

    merged_by_bot: dict[UUID, dict[str, BotCommand]] = {b.id: {} for b in bots}
    # Apply global commands first, then let channel-specific commands override same name.
    for cmd in cmds:
        if cmd.channel_id is None:
            merged_by_bot[cmd.bot_user_id][cmd.name] = cmd
    for cmd in cmds:
        if cmd.channel_id == channel.id:
            merged_by_bot[cmd.bot_user_id][cmd.name] = cmd

    entries: list[ChannelBotCommandsEntry] = []
    for bot in bots:
        bot_cmds = sorted(merged_by_bot[bot.id].values(), key=lambda c: c.name)
        entries.append(
            ChannelBotCommandsEntry(
                bot_user_id=bot.id,
                username=bot.username,
                handle=f"{bot.username}@{bot.home_domain}",
                display_name=bot.display_name,
                commands=[_cmd_to_public(c) for c in bot_cmds],
            )
        )
    return ChannelCommandsResponse(channel_id=channel.id, bots=entries)

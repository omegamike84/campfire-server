"""Post-quantum device key directory endpoints."""

from __future__ import annotations

import asyncio
import hashlib
import logging
from datetime import UTC, datetime
from pathlib import Path
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    BotChannelGrant,
    Channel,
    ChannelMember,
    FederatedGuestGrant,
    ModerationLog,
    PushSubscription,
    Session,
    User,
    UserIdentityKey,
    effective_username,
)
from campfire_server.federation.service import (
    can_guest_access_channel,
    flush_federation_outbox,
    get_active_guest_grant,
)
from campfire_server.pqc import (
    HYBRID_KEM_PUB_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    sig_fingerprint_sha384,
    sig_verify_async,
)
from campfire_server.routers.attachments import safe_unlink_upload
from campfire_server.routers.ratchet_prekeys import clear_device_delivery_receipts
from campfire_server.routers.schemas import ChannelDeviceKeyPublic, DeviceKeyPublic
from campfire_server.security.deps import (
    AuthContext,
    check_moderation_hierarchy,
    ensure_not_guest,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_current_auth_allow_unregistered_bot,
    get_db,
    invalidate_auth_cache,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.server_secrets import encrypt_mod_log_note
from campfire_server.security.tokens import (
    DEVICE_SELF_SIG_DOMAIN,
    b64_encode,
    build_device_self_sig_message,
    decode_b64_bytes,
)

router = APIRouter(prefix="/api/v1", tags=["keys"])
logger = logging.getLogger("campfire_server.routers.keys")

_MAX_DEVICE_LABEL_BYTES = 4096
MAX_ACTIVE_DEVICES_PER_USER = 32


class RegisterDeviceRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    device_id: UUID
    device_label_ciphertext: str
    ik_sig_pub: str
    dk_kem_pub: str
    device_self_sig: str


class MyDevicePublic(BaseModel):
    """Caller's device summary for ``GET /api/v1/keys/devices/me``."""

    device_id: UUID
    device_label_ciphertext: str
    fingerprint_sha384: str
    created_at: datetime
    revoked_at: datetime | None = None
    is_current: bool


class DeviceRevokeResponse(BaseModel):
    """Result payload for ``POST /api/v1/keys/devices/{device_id}/revoke``."""

    device_id: UUID
    user_id: UUID
    revoked_at: datetime
    sessions_revoked: int
    channels_notified: int


def _key_to_public(row: UserIdentityKey) -> DeviceKeyPublic:
    return DeviceKeyPublic(
        device_id=row.device_id,
        device_label_ciphertext=b64_encode(row.device_label_ciphertext),
        ik_sig_pub=b64_encode(row.ik_sig_pub),
        dk_kem_pub=b64_encode(row.dk_kem_pub),
        device_self_sig=b64_encode(row.device_self_sig),
        fingerprint_sha384=row.fingerprint_sha384,
        created_at=row.created_at,
        revoked_at=row.revoked_at,
    )


@router.post("/keys/devices", response_model=DeviceKeyPublic, status_code=status.HTTP_201_CREATED)
async def register_device(
    payload: RegisterDeviceRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth_allow_unregistered_bot),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DeviceKeyPublic:
    ensure_not_guest(auth, "Guests cannot register devices")
    await acheck_rate_limit(
        request,
        "keys_register_device",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if auth.is_bot_token and payload.device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Bot token may only register its assigned device_id",
        )
    existing = (
        await db.execute(
            select(UserIdentityKey.id).where(
                UserIdentityKey.device_id == payload.device_id,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="device_id is already registered",
        )

    await db.execute(select(User.id).where(User.id == auth.user.id).with_for_update())
    active_count = (
        await db.execute(
            select(func.count(UserIdentityKey.id)).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one()
    if active_count >= MAX_ACTIVE_DEVICES_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Maximum active devices per user ({MAX_ACTIVE_DEVICES_PER_USER}) reached",
        )

    label_ct = decode_b64_bytes(
        payload.device_label_ciphertext,
        field_name="device_label_ciphertext",
        min_len=1,
        max_len=_MAX_DEVICE_LABEL_BYTES,
    )
    ik_sig_pub = decode_b64_bytes(
        payload.ik_sig_pub, field_name="ik_sig_pub", exact_len=HYBRID_SIG_PUB_LEN
    )
    dk_kem_pub = decode_b64_bytes(
        payload.dk_kem_pub, field_name="dk_kem_pub", exact_len=HYBRID_KEM_PUB_LEN
    )
    device_self_sig = decode_b64_bytes(
        payload.device_self_sig, field_name="device_self_sig", exact_len=HYBRID_SIG_LEN
    )
    signed_msg = build_device_self_sig_message(payload.device_id, ik_sig_pub, dk_kem_pub)
    if not await sig_verify_async(
        ik_sig_pub,
        signed_msg,
        device_self_sig,
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid device_self_sig signature",
        )

    row = UserIdentityKey(
        id=uuid4(),
        user_id=auth.user.id,
        device_id=payload.device_id,
        device_label_ciphertext=label_ct,
        ik_sig_pub=ik_sig_pub,
        dk_kem_pub=dk_kem_pub,
        device_self_sig=device_self_sig,
        fingerprint_sha384=sig_fingerprint_sha384(ik_sig_pub).hex(),
    )
    db.add(row)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="device_id is already registered",
        ) from exc
    await db.refresh(row)
    invalidate_auth_cache(request, user_id=auth.user.id, device_id=payload.device_id)
    return _key_to_public(row)


@router.get("/keys/devices/me", response_model=list[MyDevicePublic])
async def list_my_devices_me(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[MyDevicePublic]:
    """List all devices (active and revoked) belonging to the authenticated user."""
    ensure_not_guest(auth, "Guests cannot manage devices")
    stmt = (
        select(UserIdentityKey)
        .where(UserIdentityKey.user_id == auth.user.id)
        .order_by(UserIdentityKey.created_at.asc())
    )
    rows = (await db.execute(stmt)).scalars().all()
    return [
        MyDevicePublic(
            device_id=row.device_id,
            device_label_ciphertext=b64_encode(row.device_label_ciphertext),
            fingerprint_sha384=row.fingerprint_sha384,
            created_at=row.created_at,
            revoked_at=row.revoked_at,
            is_current=row.device_id == auth.device_id,
        )
        for row in rows
    ]


@router.get("/keys/devices", response_model=list[DeviceKeyPublic])
async def list_my_devices(
    include_revoked: bool = False,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[DeviceKeyPublic]:
    ensure_not_guest(auth, "Guests cannot manage devices")
    stmt = select(UserIdentityKey).where(UserIdentityKey.user_id == auth.user.id)
    if not include_revoked:
        stmt = stmt.where(UserIdentityKey.revoked_at.is_(None))
    stmt = stmt.order_by(UserIdentityKey.created_at.asc())
    rows = (await db.execute(stmt)).scalars().all()
    return [_key_to_public(row) for row in rows]


async def _revoke_device_row(
    db: AsyncSession,
    request: Request,
    auth: AuthContext,
    row: UserIdentityKey,
    *,
    admin_action: bool,
) -> tuple[datetime, int, int]:
    """Revoke ``row``, invalidate its sessions, close WS sockets, and notify channels."""
    now = datetime.now(UTC)
    if row.revoked_at is not None:
        return row.revoked_at, 0, 0

    target_user_id = row.user_id
    device_id = row.device_id
    row.revoked_at = now
    sess_res = await db.execute(
        update(Session)
        .where(
            Session.user_id == target_user_id,
            Session.device_id == device_id,
            Session.revoked_at.is_(None),
        )
        .values(revoked_at=now)
    )
    sessions_revoked = int(sess_res.rowcount or 0)
    await db.execute(
        delete(PushSubscription).where(
            PushSubscription.user_id == target_user_id,
            PushSubscription.device_id == device_id,
        )
    )

    cfg: Settings = request.app.state.settings
    notes_enc = (
        encrypt_mod_log_note(
            cfg.secret_key_bytes,
            {
                "device_id": str(device_id),
                "target_user_id": str(target_user_id),
                "revoked_by": str(auth.user.id),
            },
        )
        if admin_action
        else None
    )
    target_user = await db.get(User, target_user_id)
    if target_user is not None and target_user.is_bot:
        granted_channel_ids = select(BotChannelGrant.channel_id).where(
            BotChannelGrant.bot_user_id == target_user_id
        )
        channels = (
            await db.execute(select(Channel).where(Channel.id.in_(granted_channel_ids)))
        ).scalars().all()
    else:
        member_channel_ids = select(ChannelMember.channel_id).where(
            ChannelMember.user_id == target_user_id
        )
        channels = (
            await db.execute(
                select(Channel).where(
                    (Channel.is_private.is_(False)) | (Channel.id.in_(member_channel_ids))
                )
            )
        ).scalars().all()
    if channels:
        await db.execute(
            update(Channel)
            .where(Channel.id.in_([ch.id for ch in channels]))
            .values(cek_rotation_pending=True)
        )

    db.add(
        ModerationLog(
            id=uuid4(),
            action="device_revoked",
            actor_id=auth.user.id,
            target_user_id=target_user_id,
            notes_encrypted=notes_enc,
        )
    )
    (
        paths_to_unlink,
        per_channel_purged,
        purged_channel_members,
        ack_outbox_ids,
    ) = await clear_device_delivery_receipts(
        db,
        request.app.state,
        device_id,
        revoking_user=target_user,
    )
    await db.commit()
    invalidate_auth_cache(request, user_id=target_user_id, device_id=device_id)

    ws_hub = getattr(request.app.state, "ws_hub", None)
    channels_notified = 0
    private_member_map: dict[UUID, set[str]] = {}
    if ws_hub is not None:
        private_ids = [ch.id for ch in channels if ch.is_private]
        private_member_map = {cid: set() for cid in private_ids}
        if private_ids:
            m_rows = (
                await db.execute(
                    select(ChannelMember.channel_id, ChannelMember.user_id).where(
                        ChannelMember.channel_id.in_(private_ids)
                    )
                )
            ).all()
            for cid, uid in m_rows:
                private_member_map[cid].add(str(uid).lower())
    # Release DB connection back to pool before blob unlinks / outbox flush / WS broadcasts.
    await db.close()

    uploads_dir: Path | None = getattr(cfg, "uploads_dir", None)
    if uploads_dir is not None and paths_to_unlink:
        for stored_path in paths_to_unlink:
            await asyncio.to_thread(safe_unlink_upload, uploads_dir, stored_path)

    if ack_outbox_ids and getattr(request.app.state, "db_session_factory", None):
        try:
            await flush_federation_outbox(
                request.app.state,
                request.app.state.db_session_factory,
                only_ids=set(ack_outbox_ids),
            )
        except Exception as exc:
            logger.debug(
                "best-effort federated DM ACK flush deferred on device revoke",
                extra={"error": type(exc).__name__},
            )

    if ws_hub is not None:
        await ws_hub.disconnect_device(
            target_user_id,
            device_id,
            code=4401,
            reason="device_revoked",
        )
        for ch_id, purged_mids in per_channel_purged.items():
            if ch_id not in purged_channel_members:
                continue
            await ws_hub.broadcast_channel(
                ch_id,
                purged_channel_members[ch_id],
                "dm_server_purged",
                {
                    "channel_id": str(ch_id),
                    "message_ids": [str(mid) for mid in purged_mids],
                },
            )
        for ch in channels:
            member_ids: set[str] | None = (
                private_member_map[ch.id] if ch.is_private else None
            )
            await ws_hub.broadcast_channel(
                ch.id,
                member_ids,
                "cek_rotation_required",
                {
                    "channel_id": str(ch.id),
                    "current_epoch": ch.current_key_epoch,
                    "next_epoch": ch.current_key_epoch + 1,
                    "reason": "device_revoked",
                    "excluded_user_id": str(target_user_id),
                    "excluded_device_id": str(device_id),
                },
            )
            channels_notified += 1

    return now, sessions_revoked, channels_notified


@router.post("/keys/devices/{device_id}/revoke", response_model=DeviceRevokeResponse)
async def revoke_device(
    device_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DeviceRevokeResponse:
    """Revoke a device owned by the caller, or (as admin/owner) another user's device."""
    ensure_not_guest(auth, "Guests cannot revoke devices")
    row = (
        await db.execute(
            select(UserIdentityKey).where(UserIdentityKey.device_id == device_id)
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Device not found",
        )

    is_admin_action = row.user_id != auth.user.id
    if is_admin_action:
        if auth.role not in ("admin", "owner"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the device owner, an admin, or the server owner may revoke a device",
            )
        await ensure_staff_mfa_enrolled(db, auth)
        target_user = await db.get(User, row.user_id)
        if target_user is not None:
            check_moderation_hierarchy(auth.role, target_user.role, "revoke devices of")

    target_user_id = row.user_id
    revoked_at, sessions_revoked, channels_notified = await _revoke_device_row(
        db, request, auth, row, admin_action=is_admin_action
    )
    return DeviceRevokeResponse(
        device_id=device_id,
        user_id=target_user_id,
        revoked_at=revoked_at,
        sessions_revoked=sessions_revoked,
        channels_notified=channels_notified,
    )


@router.delete("/keys/devices/{device_id}", status_code=status.HTTP_204_NO_CONTENT)
async def revoke_my_device(
    device_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    ensure_not_guest(auth, "Guests cannot revoke devices")
    row = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == device_id,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Device not found",
        )
    await _revoke_device_row(db, request, auth, row, admin_action=False)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/users/{user_id}/keys", response_model=list[DeviceKeyPublic])
async def get_user_keys(
    user_id: UUID,
    include_revoked: bool = False,
    _auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[DeviceKeyPublic]:
    user = await db.get(User, user_id)
    if user is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    stmt = select(UserIdentityKey).where(UserIdentityKey.user_id == user_id)
    if not include_revoked:
        stmt = stmt.where(UserIdentityKey.revoked_at.is_(None))
    stmt = stmt.order_by(UserIdentityKey.created_at.asc())
    rows = (await db.execute(stmt)).scalars().all()
    return [_key_to_public(row) for row in rows]


class ChannelKeysPageResponse(BaseModel):
    """Cursor-paginated channel key directory envelope returned when ``?paginated=true``."""

    items: list[ChannelDeviceKeyPublic]
    has_more: bool
    next_cursor: str | None = None


@router.get(
    "/channels/{channel_id}/keys",
    response_model=list[ChannelDeviceKeyPublic] | ChannelKeysPageResponse,
)
async def get_channel_keys(
    channel_id: UUID,
    request: Request,
    response: Response,
    paginated: bool = Query(default=False),
    limit: int = Query(default=200, ge=1, le=200),
    after_device_id: UUID | None = Query(default=None),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ChannelDeviceKeyPublic] | ChannelKeysPageResponse | Response:
    channel = await db.get(Channel, channel_id)
    if channel is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot fetch its keys yet",
        )
    if auth.user.is_bot:
        if channel.type == "dm":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bots cannot access direct message channels",
            )
        bot_grant = await db.get(BotChannelGrant, (auth.user.id, channel.id))
        if bot_grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Bot is not granted access to this channel",
            )
    if auth.role == "guest" or auth.user.is_remote:
        if auth.scoped_channel_id is not None and channel.id != auth.scoped_channel_id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="passport_channel_scope_mismatch",
            )
        if not await can_guest_access_channel(db, auth.user, channel):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Guest access to this channel is not permitted",
            )
        if await get_active_guest_grant(db, auth.user.id, channel.id) is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to fetch channel keys",
            )
    if channel.is_private or channel.type == "dm":
        if not auth.user.is_bot:
            membership = await db.get(ChannelMember, (channel.id, auth.user.id))
            if membership is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Not a member of this private channel",
                )
        member_subq = select(ChannelMember.user_id).where(
            ChannelMember.channel_id == channel.id
        )
        if channel.type == "dm":
            user_filter = User.id.in_(member_subq)
        else:
            granted_bot_subq = select(BotChannelGrant.bot_user_id).where(
                BotChannelGrant.channel_id == channel.id
            )
            user_filter = (
                User.id.in_(member_subq)
                | (User.is_bot.is_(True) & User.id.in_(granted_bot_subq))
            )
        stmt = (
            select(UserIdentityKey, User)
            .join(User, User.id == UserIdentityKey.user_id)
            .where(
                user_filter,
                User.is_banned.is_(False),
                User.status == "active",
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(User.username.asc(), UserIdentityKey.created_at.asc())
        )
    else:
        granted_bot_subq = select(BotChannelGrant.bot_user_id).where(
            BotChannelGrant.channel_id == channel.id
        )
        now_utc = datetime.now(UTC)
        granted_guest_subq = select(FederatedGuestGrant.user_id).where(
            FederatedGuestGrant.channel_id == channel.id,
            FederatedGuestGrant.expires_at > now_utc,
        )
        stmt = (
            select(UserIdentityKey, User)
            .join(User, User.id == UserIdentityKey.user_id)
            .where(
                (
                    (User.is_bot.is_(False) & User.is_remote.is_(False))
                    | (User.is_bot.is_(True) & User.id.in_(granted_bot_subq))
                    | (User.is_remote.is_(True) & User.id.in_(granted_guest_subq))
                ),
                User.is_banned.is_(False),
                User.status == "active",
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(User.username.asc(), UserIdentityKey.created_at.asc())
        )

    excluded_ids = (
        await room_state.aexcluded_user_ids(channel.id)
        if room_state is not None and not channel.is_private and channel.type != "dm"
        else set()
    )
    has_more = False
    next_cursor: str | None = None
    if paginated:
        stmt = stmt.order_by(None).order_by(UserIdentityKey.device_id.asc())
        if after_device_id is not None:
            stmt = stmt.where(UserIdentityKey.device_id > after_device_id)
        if excluded_ids:
            # Filter excluded users in SQL so page limit/has_more remain exact.
            excl_uuids = []
            for raw in excluded_ids:
                try:
                    excl_uuids.append(UUID(raw))
                except (ValueError, TypeError):
                    continue
            if excl_uuids:
                stmt = stmt.where(UserIdentityKey.user_id.not_in(excl_uuids))
        stmt = stmt.limit(limit + 1)
    rows = list((await db.execute(stmt)).all())
    if not paginated and excluded_ids:
        rows = [(k, u) for k, u in rows if str(k.user_id).lower() not in excluded_ids]
    if paginated and len(rows) > limit:
        has_more = True
        rows = rows[:limit]
    if paginated and has_more and rows:
        next_cursor = str(rows[-1][0].device_id)

    hasher = hashlib.sha256()
    hasher.update(
        (
            f"{channel.id}|{channel.current_key_epoch}|{paginated}|{limit}|"
            f"{after_device_id}|{has_more}|{next_cursor or ''}|"
        ).encode()
    )
    for key, user in rows:
        hasher.update(
            f"{key.device_id}:{key.fingerprint_sha384}:{bool(user.is_remote)}|".encode()
        )
    etag = f'"{hasher.hexdigest()[:32]}"'
    etag_headers = {"ETag": etag, "Cache-Control": "private, max-age=0, must-revalidate"}
    if_none_match = request.headers.get("if-none-match", "").strip()
    if if_none_match and any(
        tag == "*" or tag == etag or tag == f"W/{etag}"
        for raw_tag in if_none_match.split(",")
        if (tag := raw_tag.strip())
    ):
        return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=etag_headers)

    for h_key, h_val in etag_headers.items():
        response.headers[h_key] = h_val

    items = [
        ChannelDeviceKeyPublic(
            user_id=key.user_id,
            username=effective_username(user),
            device_id=key.device_id,
            ik_sig_pub=b64_encode(key.ik_sig_pub),
            dk_kem_pub=b64_encode(key.dk_kem_pub),
            device_self_sig=b64_encode(key.device_self_sig),
            fingerprint_sha384=key.fingerprint_sha384,
            is_bot=bool(user.is_bot),
            home_domain=user.home_domain.lower(),
            is_guest=bool(user.is_remote or user.role == "guest"),
        )
        for key, user in rows
    ]
    if paginated:
        return ChannelKeysPageResponse(
            items=items,
            has_more=has_more,
            next_cursor=next_cursor,
        )
    return items

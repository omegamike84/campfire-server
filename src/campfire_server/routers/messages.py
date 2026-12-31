"""Zero-plaintext encrypted message endpoints.

``CreateMessageRequest`` and ``EditMessageRequest`` strictly enforce ``extra="forbid"``
so plaintext fields like ``body``, ``content``, or ``text`` can never be accepted or persisted.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Attachment,
    BotChannelGrant,
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    ChannelReadState,
    DmDeliveryReceipt,
    DmParticipant,
    DmThread,
    Friendship,
    Message,
    MessageReaction,
    ModerationLog,
    Poll,
    User,
    UserIdentityKey,
    effective_username,
)
from campfire_server.federation.service import (
    enqueue_federation_outbox,
    flush_federation_outbox,
    get_active_guest_grant,
)
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    MSG_EDIT_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    build_message_aad,
    build_message_edit_aad,
    canonical_json_compact,
    sig_verify_async,
)
from campfire_server.routers.attachments import (
    MAX_ATTACHMENTS_PER_MESSAGE,
    load_attachments_by_message_ids,
    safe_unlink_upload,
)
from campfire_server.routers.channels import (
    can_guest_access_channel,
    ensure_channel_access,
    require_active_device,
)
from campfire_server.routers.friends import _BLOCKED_GENERIC_DETAIL, ensure_dm_not_blocked
from campfire_server.routers.reactions import load_reactions_by_message_ids
from campfire_server.routers.rooms import get_channel_member_ids
from campfire_server.routers.schemas import (
    AttachmentSummary,
    MessageType,
    PollSummary,
    ReactionSummary,
)
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    check_moderation_hierarchy,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit, acheck_weighted_rate_limit
from campfire_server.security.server_secrets import encrypt_mod_log_note
from campfire_server.security.tokens import b64_encode, decode_b64_bytes, ensure_utc
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.messages")

router = APIRouter(prefix="/api/v1/channels/{channel_id}/messages", tags=["messages"])

_MAX_CIPHERTEXT_BYTES = 64 * 1024  # 64 KiB encrypted message envelope cap
_MAX_MESSAGE_BYTES_PER_MINUTE = 1024 * 1024  # 1 MiB/min/user anti-stuffing byte budget
_MAX_RATCHET_HEADER_BYTES = 8192
_IMPORT_SIG_VERIFY_CONCURRENCY = 4
_MIN_IMPORT_CREATED_AT = datetime(1990, 1, 1, tzinfo=UTC)
_MAX_IMPORT_FUTURE_SKEW = timedelta(minutes=5)


class ImportMessageItem(BaseModel):
    """Strict ciphertext-only message item for batch archive import."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    epoch: Annotated[int, Field(ge=1)]
    reply_to_id: UUID | None = None
    message_type: Literal["default", "system"] = "default"
    nonce: str
    ciphertext: str
    sender_sig: str
    created_at: datetime | None = None
    attachment_ids: list[UUID] = Field(
        default_factory=list,
        max_length=MAX_ATTACHMENTS_PER_MESSAGE,
    )


class ImportMessageBatchRequest(BaseModel):
    """Strict batch archive import request (owner/admin only, ciphertext-only)."""

    model_config = ConfigDict(extra="forbid")

    sender_device_id: UUID
    messages: Annotated[list[ImportMessageItem], Field(min_length=1, max_length=100)]


class ImportMessageBatchResponse(BaseModel):
    """Summary returned after an idempotent batch archive import."""

    channel_id: UUID
    imported_count: int
    skipped_duplicate_count: int
    imported_ids: list[UUID]


class CreateMessageRequest(BaseModel):
    """Strict ciphertext-only message envelope (rejects any unknown/plaintext field)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    sender_device_id: UUID
    epoch: Annotated[int, Field(ge=1)]
    reply_to_id: UUID | None = None
    message_type: MessageType = "default"
    nonce: str
    ciphertext: str
    sender_sig: str | None = None
    attachment_ids: list[UUID] = Field(
        default_factory=list,
        max_length=MAX_ATTACHMENTS_PER_MESSAGE,
    )
    chain_index: int | None = Field(default=None, ge=0)
    ratchet_header: dict[str, Any] | None = None


class EditMessageRequest(BaseModel):
    """Strict ciphertext-only message edit envelope (rejects unknown/plaintext fields)."""

    model_config = ConfigDict(extra="forbid")

    sender_device_id: UUID
    epoch: Annotated[int, Field(ge=1)]
    nonce: str
    ciphertext: str
    sender_sig: str | None = None


class MessagePublic(BaseModel):
    """Zero-plaintext encrypted message record returned to authorized channel members."""

    id: UUID
    channel_id: UUID
    author_id: UUID
    sender_device_id: UUID
    epoch: int
    reply_to_id: UUID | None = None
    message_type: MessageType
    nonce: str
    ciphertext: str
    sender_sig: str | None = None
    edited_at: datetime | None = None
    deleted_at: datetime | None = None
    created_at: datetime
    chain_index: int | None = None
    ratchet_header: dict[str, Any] | None = None
    expires_at: datetime | None = None
    requires_delivery_ack: bool = False
    reactions: list[ReactionSummary] = Field(default_factory=list)
    poll: PollSummary | None = None
    attachments: list[AttachmentSummary] = Field(default_factory=list)


class MessagePageResponse(BaseModel):
    """Cursor-paginated envelope returned when ``?paginated=true``."""

    messages: list[MessagePublic]
    has_more: bool
    next_before_id: UUID | None = None
    next_before_created_at: datetime | None = None


def _message_to_public(
    row: Message,
    *,
    reactions: list[ReactionSummary] | None = None,
    poll: PollSummary | None = None,
    attachments: list[AttachmentSummary] | None = None,
) -> MessagePublic:
    parsed_ratchet_header: dict[str, Any] | None = None
    if row.ratchet_header_json is not None:
        try:
            loaded = json.loads(row.ratchet_header_json)
            if isinstance(loaded, dict):
                parsed_ratchet_header = loaded
        except ValueError:
            parsed_ratchet_header = None
    return MessagePublic(
        id=row.id,
        channel_id=row.channel_id,
        author_id=row.author_id,
        sender_device_id=row.sender_device_id,
        epoch=row.epoch,
        reply_to_id=row.reply_to_id,
        message_type=row.message_type,  # type: ignore[arg-type]
        nonce=b64_encode(row.nonce),
        ciphertext=b64_encode(row.ciphertext),
        sender_sig=b64_encode(row.sender_sig) if row.sender_sig is not None else None,
        edited_at=row.edited_at,
        deleted_at=row.deleted_at,
        created_at=row.created_at,
        chain_index=row.chain_index,
        ratchet_header=parsed_ratchet_header,
        expires_at=row.expires_at,
        requires_delivery_ack=bool(row.queue_expires_at is not None),
        reactions=reactions if reactions is not None else [],
        poll=poll,
        attachments=attachments if attachments is not None else [],
    )


async def _advance_read_seq_for_users(
    db: AsyncSession,
    channel_id: UUID,
    user_ids: list[UUID],
    *,
    delta: int,
    now: datetime,
) -> None:
    if not user_ids or delta <= 0:
        return
    if hasattr(db, "get_bind"):
        bind = db.get_bind()
    else:
        raw_session = getattr(db, "_s", None)
        bind = raw_session.get_bind() if raw_session is not None else None
    dialect_name = bind.dialect.name if bind is not None else "postgresql"
    if dialect_name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as dialect_insert
    else:
        from sqlalchemy.dialects.postgresql import insert as dialect_insert

    for uid in user_ids:
        stmt = dialect_insert(ChannelReadState).values(
            user_id=uid,
            channel_id=channel_id,
            last_read_message_id=None,
            unread_count=0,
            last_read_seq=delta,
            muted=False,
            updated_at=now,
        )
        stmt = stmt.on_conflict_do_update(
            index_elements=[ChannelReadState.user_id, ChannelReadState.channel_id],
            set_={
                "last_read_seq": ChannelReadState.last_read_seq + delta,
                "updated_at": now,
            },
        )
        await db.execute(stmt)


async def _increment_unread_counts(
    db: AsyncSession,
    channel: Channel,
    author_id: UUID,
    *,
    excluded_user_ids: set[str],
    now: datetime,
) -> None:
    """Advance ``channels.last_message_seq`` and author/excluded cursors in strictly O(1) writes."""
    new_seq = (
        await db.execute(
            update(Channel)
            .where(Channel.id == channel.id)
            .values(last_message_seq=Channel.last_message_seq + 1)
            .returning(Channel.last_message_seq)
        )
    ).scalar_one()
    channel.last_message_seq = int(new_seq)

    candidate_ids: set[UUID] = {author_id}
    for raw_id in excluded_user_ids:
        try:
            candidate_ids.add(UUID(raw_id))
        except (ValueError, TypeError):
            continue

    skip_ids = list(
        (
            await db.execute(
                select(User.id)
                .where(
                    User.id.in_(candidate_ids),
                    User.is_bot.is_(False),
                    User.is_remote.is_(False),
                    User.status == "active",
                    User.is_banned.is_(False),
                )
                .order_by(User.id.asc())
            )
        ).scalars().all()
    )
    await _advance_read_seq_for_users(db, channel.id, skip_ids, delta=1, now=now)


def _dialect_insert_for_session(db: AsyncSession) -> Any:
    if hasattr(db, "get_bind"):
        bind = db.get_bind()
    else:
        raw_session = getattr(db, "_s", None)
        bind = raw_session.get_bind() if raw_session is not None else None
    dialect_name = bind.dialect.name if bind is not None else "postgresql"
    if dialect_name == "sqlite":
        from sqlalchemy.dialects.sqlite import insert as dialect_insert
    else:
        from sqlalchemy.dialects.postgresql import insert as dialect_insert
    return dialect_insert


@router.post("", response_model=MessagePublic, status_code=status.HTTP_201_CREATED)
async def post_message(
    channel_id: UUID,
    payload: CreateMessageRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MessagePublic:
    await acheck_rate_limit(
        request,
        "channel_message",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.message_type == "system":
        if auth.role not in STAFF_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only staff may send system messages",
            )
        await ensure_staff_mfa_enrolled(db, auth)

    # RM-8: Consolidate channel + membership + DM thread + active device + epoch
    # checks into a single joined SELECT on the standard hot path.
    pre_row = (
        await db.execute(
            select(
                Channel,
                ChannelMember.user_id,
                DmThread,
                UserIdentityKey,
                ChannelKeyEpoch.epoch,
            )
            .outerjoin(
                ChannelMember,
                (ChannelMember.channel_id == Channel.id)
                & (ChannelMember.user_id == auth.user.id),
            )
            .outerjoin(DmThread, DmThread.id == Channel.id)
            .outerjoin(
                UserIdentityKey,
                (UserIdentityKey.user_id == auth.user.id)
                & (UserIdentityKey.device_id == payload.sender_device_id)
                & (UserIdentityKey.revoked_at.is_(None)),
            )
            .outerjoin(
                ChannelKeyEpoch,
                (ChannelKeyEpoch.channel_id == Channel.id)
                & (ChannelKeyEpoch.epoch == payload.epoch),
            )
            .where(Channel.id == channel_id)
        )
    ).first()
    if pre_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    channel, member_user_id, dm_row, sender_key, epoch_val = pre_row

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
    elif auth.role == "guest" or auth.user.is_remote:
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
    elif (channel.is_private or channel.type == "dm") and member_user_id is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a member of this private channel",
        )

    if channel.is_archived:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="channel_archived",
        )
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to post messages",
            )
        if payload.epoch < int(grant.min_epoch):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot post message below guest min_epoch",
            )

    is_dm_channel = channel.type == "dm"
    if is_dm_channel and dm_row is not None and not dm_row.is_group:
        # Single-query DM block check for 1:1 threads.
        blocked_row = (
            await db.execute(
                select(Friendship.id)
                .join(
                    ChannelMember,
                    (ChannelMember.channel_id == channel.id)
                    & (ChannelMember.user_id != auth.user.id),
                )
                .where(
                    Friendship.status == "blocked",
                    or_(
                        (Friendship.user_id == auth.user.id)
                        & (Friendship.peer_user_id == ChannelMember.user_id),
                        (Friendship.user_id == ChannelMember.user_id)
                        & (Friendship.peer_user_id == auth.user.id),
                    ),
                )
                .limit(1)
            )
        ).scalar_one_or_none()
        if blocked_row is not None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=_BLOCKED_GENERIC_DETAIL,
            )

    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot post yet",
        )
    if sender_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active registered identity key not found for device",
        )

    if payload.epoch > channel.current_key_epoch:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid message epoch {payload.epoch} (> current {channel.current_key_epoch})",
        )
    if payload.epoch < channel.current_key_epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Stale message epoch {payload.epoch} "
                f"(current is {channel.current_key_epoch}); rotate/refresh CEK and retry"
            ),
        )
    if epoch_val is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Channel epoch {payload.epoch} does not exist",
        )

    if payload.reply_to_id is not None:
        reply_msg = await db.get(Message, payload.reply_to_id)
        if reply_msg is None or reply_msg.channel_id != channel.id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="reply_to_id does not reference a message in this channel",
            )

    nonce = decode_b64_bytes(
        payload.nonce, field_name="nonce", exact_len=AES256GCM_NONCE_LEN
    )
    ciphertext = decode_b64_bytes(
        payload.ciphertext,
        field_name="ciphertext",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_CIPHERTEXT_BYTES,
    )
    await acheck_weighted_rate_limit(
        request,
        "channel_message_bytes",
        weight=len(ciphertext),
        limit=_MAX_MESSAGE_BYTES_PER_MINUTE,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    ratchet_header_json: str | None = None
    if payload.ratchet_header is not None:
        ratchet_header_json = canonical_json_compact(payload.ratchet_header)
        if len(ratchet_header_json.encode("utf-8")) > _MAX_RATCHET_HEADER_BYTES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="ratchet_header exceeds maximum serialized size (8192 bytes)",
            )

    cfg: Settings = request.app.state.settings
    sender_sig: bytes | None = None
    if payload.sender_sig is None:
        if not getattr(cfg, "enable_deniable_dm_v1", True):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="deniable_dm_v1 is disabled on this server",
            )
        if not (
            is_dm_channel
            and dm_row is not None
            and dm_row.is_group is False
            and payload.message_type == "default"
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="sender_sig is required outside 1:1 direct messages",
            )
        if getattr(cfg, "require_ratchet_for_deniable_dm", True) and (
            payload.ratchet_header is None
            or not isinstance(payload.ratchet_header, dict)
            or not payload.ratchet_header
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="non-empty ratchet_header is required for deniable 1:1 direct messages",
            )
    else:
        sender_sig = decode_b64_bytes(
            payload.sender_sig, field_name="sender_sig", exact_len=HYBRID_SIG_LEN
        )
        aad = build_message_aad(
            str(channel.id),
            str(payload.id),
            str(auth.user.id),
            payload.epoch,
            str(payload.reply_to_id) if payload.reply_to_id is not None else None,
        )
        sig_payload = aad + b"|" + nonce + ciphertext
        if not await sig_verify_async(
            sender_key.ik_sig_pub,
            sig_payload,
            sender_sig,
            domain_prefix=MSG_SIG_DOMAIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid hybrid sender_sig signature over message envelope",
            )

    attached_summaries: list[AttachmentSummary] = []
    if payload.attachment_ids:
        if len(set(payload.attachment_ids)) != len(payload.attachment_ids):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Duplicate attachment_ids are not allowed",
            )
        att_rows = (
            await db.execute(select(Attachment).where(Attachment.id.in_(payload.attachment_ids)))
        ).scalars().all()
        if len(att_rows) != len(payload.attachment_ids):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="One or more attachments were not found",
            )
        att_by_id = {att.id: att for att in att_rows}
        for att_id in payload.attachment_ids:
            att = att_by_id[att_id]
            if att.uploader_id != auth.user.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot attach an attachment uploaded by another user",
                )
            if att.channel_id != channel.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot attach an attachment from another channel",
                )
            if att.message_id is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Attachment is already linked to a message",
                )
            attached_summaries.append(
                AttachmentSummary(
                    attachment_id=att.id,
                    ciphertext_byte_size=att.ciphertext_byte_size,
                    has_preview=bool(att.preview_uuid_path),
                )
            )

    now = datetime.now(UTC)
    is_delete_on_delivery = (
        is_dm_channel
        and dm_row is not None
        and dm_row.is_group is False
        and dm_row.retention_mode == "delete_on_delivery"
    )
    if is_delete_on_delivery:
        expires_at = None
        queue_expires_at: datetime | None = now + timedelta(days=7)
    else:
        ttl_seconds = channel.disappearing_ttl_seconds
        if ttl_seconds is None and dm_row is not None:
            ttl_seconds = dm_row.disappearing_ttl_seconds
        expires_at = (
            now + timedelta(seconds=int(ttl_seconds)) if ttl_seconds is not None else None
        )
        queue_expires_at = None
    excluded_ids = (
        await room_state.aexcluded_user_ids(channel.id)
        if room_state is not None and not channel.is_private
        else set()
    )
    dialect_insert = _dialect_insert_for_session(db)
    ins_stmt = (
        dialect_insert(Message)
        .values(
            id=payload.id,
            channel_id=channel.id,
            author_id=auth.user.id,
            sender_device_id=payload.sender_device_id,
            epoch=payload.epoch,
            reply_to_id=payload.reply_to_id,
            message_type=payload.message_type,
            nonce=nonce,
            ciphertext=ciphertext,
            sender_sig=sender_sig,
            chain_index=payload.chain_index,
            ratchet_header_json=ratchet_header_json,
            expires_at=expires_at,
            queue_expires_at=queue_expires_at,
            remote_ack_pending=False,
            created_at=now,
        )
        .on_conflict_do_nothing(index_elements=[Message.id])
        .returning(Message.id)
    )
    inserted_id = (await db.execute(ins_stmt)).scalar_one_or_none()
    if inserted_id is None:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Message ID already exists",
        )
    msg = Message(
        id=payload.id,
        channel_id=channel.id,
        author_id=auth.user.id,
        sender_device_id=payload.sender_device_id,
        epoch=payload.epoch,
        reply_to_id=payload.reply_to_id,
        message_type=payload.message_type,
        nonce=nonce,
        ciphertext=ciphertext,
        sender_sig=sender_sig,
        chain_index=payload.chain_index,
        ratchet_header_json=ratchet_header_json,
        expires_at=expires_at,
        queue_expires_at=queue_expires_at,
        remote_ack_pending=False,
        created_at=now,
    )
    if payload.attachment_ids:
        link_result = await db.execute(
            update(Attachment)
            .where(
                Attachment.id.in_(payload.attachment_ids),
                Attachment.uploader_id == auth.user.id,
                Attachment.channel_id == channel.id,
                Attachment.message_id.is_(None),
            )
            .values(message_id=msg.id)
        )
        if link_result.rowcount != len(payload.attachment_ids):
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="One or more attachments are already linked to a message",
            )
    if is_delete_on_delivery:
        pending_device_rows = (
            await db.execute(
                select(UserIdentityKey.device_id, UserIdentityKey.user_id)
                .join(User, User.id == UserIdentityKey.user_id)
                .join(DmParticipant, DmParticipant.user_id == User.id)
                .where(
                    DmParticipant.dm_thread_id == channel.id,
                    User.is_remote.is_(False),
                    User.is_bot.is_(False),
                    User.is_banned.is_(False),
                    User.status == "active",
                    UserIdentityKey.revoked_at.is_(None),
                    UserIdentityKey.device_id != payload.sender_device_id,
                )
            )
        ).all()
        for dev_id, uid in pending_device_rows:
            db.add(
                DmDeliveryReceipt(
                    message_id=msg.id,
                    device_id=dev_id,
                    user_id=uid,
                    created_at=now,
                )
            )
    await _increment_unread_counts(
        db,
        channel,
        auth.user.id,
        excluded_user_ids=excluded_ids,
        now=now,
    )
    fed_outbox_id: UUID | None = None
    dm_push_target_ids: list[UUID] = []
    if is_dm_channel:
        dm_local_rows = (
            await db.execute(
                select(User.id)
                .join(DmParticipant, DmParticipant.user_id == User.id)
                .where(
                    DmParticipant.dm_thread_id == channel.id,
                    User.id != auth.user.id,
                    User.is_remote.is_(False),
                    User.is_bot.is_(False),
                )
            )
        ).scalars().all()
        dm_push_target_ids = list(dm_local_rows)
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
        if remote_peer is not None:
            caller_keys = (
                await db.execute(
                    select(UserIdentityKey).where(
                        UserIdentityKey.user_id == auth.user.id,
                        UserIdentityKey.revoked_at.is_(None),
                    )
                )
            ).scalars().all()
            fed_payload: dict[str, Any] = {
                "kind": "message",
                "dm_id": str(channel.id),
                "id": str(msg.id),
                "from_user_id": str(auth.user.id),
                "from_username": auth.user.username.lower(),
                "from_domain": auth.user.home_domain.lower(),
                "from_display_name": auth.user.display_name,
                "avatar_sha256": auth.user.avatar_sha256,
                "to_username": effective_username(remote_peer).lower(),
                "sender_device_id": str(msg.sender_device_id),
                "epoch": int(msg.epoch),
                "reply_to_id": str(msg.reply_to_id) if msg.reply_to_id else None,
                "message_type": msg.message_type,
                "nonce": b64_encode(nonce),
                "ciphertext": b64_encode(ciphertext),
                "sender_sig": b64_encode(sender_sig) if sender_sig is not None else None,
                "attachments": [
                    {
                        "attachment_id": str(a.attachment_id),
                        "ciphertext_byte_size": a.ciphertext_byte_size,
                        "has_preview": a.has_preview,
                    }
                    for a in attached_summaries
                ],
                "devices": [
                    {
                        "device_id": str(k.device_id),
                        "ik_sig_pub": b64_encode(k.ik_sig_pub),
                        "dk_kem_pub": b64_encode(k.dk_kem_pub),
                        "device_self_sig": b64_encode(k.device_self_sig),
                        "fingerprint_sha384": k.fingerprint_sha384,
                    }
                    for k in caller_keys
                ],
            }
            if is_delete_on_delivery:
                fed_payload["request_delivery_ack"] = True
                await db.execute(
                    update(Message)
                    .where(Message.id == msg.id)
                    .values(remote_ack_pending=True)
                )
                msg.remote_ack_pending = True
            if msg.chain_index is not None:
                fed_payload["chain_index"] = msg.chain_index
            if payload.ratchet_header is not None:
                fed_payload["ratchet_header"] = payload.ratchet_header
            outbox_row = await enqueue_federation_outbox(
                db,
                target_domain=remote_peer.home_domain.lower(),
                endpoint_path="/api/v1/federation/dm/deliver",
                payload=fed_payload,
            )
            fed_outbox_id = outbox_row.id
    ember_res: tuple[float, str, bool] | None = None
    if not is_dm_channel:
        from campfire_server.routers.traces import EMBER_DELTA_MESSAGE, apply_channel_ember_bump

        ember_res = await apply_channel_ember_bump(db, channel.id, EMBER_DELTA_MESSAGE)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Message ID already exists",
        ) from exc
    public_msg = _message_to_public(msg, attachments=attached_summaries)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    member_ids = await get_channel_member_ids(db, channel) if ws_hub is not None else []
    # Release DB connection back to pool before WS fan-out / best-effort S2S flush.
    await db.close()

    if fed_outbox_id is not None and getattr(request.app.state, "db_session_factory", None):
        try:
            await flush_federation_outbox(
                request.app.state,
                request.app.state.db_session_factory,
                only_ids={fed_outbox_id},
            )
        except Exception as exc:
            logger.debug(
                "best-effort federated DM flush deferred to retry sweep",
                extra={"error": type(exc).__name__},
            )

    if ws_hub is not None:
        ws_payload: dict[str, Any] = {
            "id": str(public_msg.id),
            "channel_id": str(public_msg.channel_id),
            "author_id": str(public_msg.author_id),
            "sender_device_id": str(public_msg.sender_device_id),
            "epoch": public_msg.epoch,
            "reply_to_id": (
                str(public_msg.reply_to_id) if public_msg.reply_to_id is not None else None
            ),
            "message_type": public_msg.message_type,
            "nonce": public_msg.nonce,
            "ciphertext": public_msg.ciphertext,
            "sender_sig": public_msg.sender_sig,
            "created_at": public_msg.created_at.isoformat(),
            "requires_delivery_ack": public_msg.requires_delivery_ack,
            "attachments": [
                {
                    "attachment_id": str(att.attachment_id),
                    "ciphertext_byte_size": att.ciphertext_byte_size,
                    "has_preview": att.has_preview,
                    "origin_domain": att.origin_domain,
                }
                for att in public_msg.attachments
            ],
        }
        if public_msg.chain_index is not None:
            ws_payload["chain_index"] = public_msg.chain_index
        if public_msg.ratchet_header is not None:
            ws_payload["ratchet_header"] = public_msg.ratchet_header
        if public_msg.expires_at is not None:
            ws_payload["expires_at"] = public_msg.expires_at.isoformat()
        await ws_hub.broadcast_channel(
            public_msg.channel_id,
            member_ids,
            "message_created",
            ws_payload,
        )
        if ember_res is not None and ember_res[2]:
            from campfire_server.routers.traces import emit_ember_warmth_updated

            await emit_ember_warmth_updated(
                ws_hub,
                public_msg.channel_id,
                member_ids,
                ember_res[0],
                ember_res[1],
            )
    if is_dm_channel and dm_push_target_ids:
        session_factory = getattr(request.app.state, "db_session_factory", None)
        if session_factory is not None:
            from campfire_server.security.webpush import schedule_push_wakeups

            schedule_push_wakeups(
                request.app.state,
                session_factory,
                target_user_ids=dm_push_target_ids,
                channel_id=public_msg.channel_id,
                trigger_kind="dm_message",
                actor_user_id=public_msg.author_id,
            )
    return public_msg


@router.post(
    "/import-batch",
    response_model=ImportMessageBatchResponse,
    status_code=status.HTTP_201_CREATED,
)
async def import_message_batch(
    channel_id: UUID,
    payload: ImportMessageBatchRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ImportMessageBatchResponse:
    """Idempotently import a batch of client-encrypted historical messages."""
    await ensure_staff_mfa_enrolled(db, auth)
    await acheck_rate_limit(
        request,
        "channel_import_batch",
        limit=300,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    channel = await db.get(Channel, channel_id)
    if channel is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    if channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Archive import is not supported in DM channels",
        )

    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

    now = datetime.now(UTC)
    max_created_at = now + _MAX_IMPORT_FUTURE_SKEW

    seen_ids: set[UUID] = set()
    decoded_items: list[tuple[ImportMessageItem, bytes, bytes, bytes, datetime]] = []
    seen_attachment_ids: set[UUID] = set()

    for item in payload.messages:
        if item.id in seen_ids:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Duplicate message id {item.id} within import batch",
            )
        seen_ids.add(item.id)

        if item.epoch > channel.current_key_epoch:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Invalid message epoch {item.epoch} (> current {channel.current_key_epoch})"
                ),
            )
        if item.epoch < channel.current_key_epoch:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Stale message epoch {item.epoch} "
                    f"(current is {channel.current_key_epoch}); rotate/refresh CEK and retry"
                ),
            )

        if item.created_at is None:
            item_ts = now
        else:
            if item.created_at.tzinfo is None:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="created_at must include a timezone offset",
                )
            item_ts = item.created_at.astimezone(UTC)
            if item_ts < _MIN_IMPORT_CREATED_AT or item_ts > max_created_at:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="created_at is outside the allowed historical timestamp range",
                )

        nonce = decode_b64_bytes(
            item.nonce, field_name="nonce", exact_len=AES256GCM_NONCE_LEN
        )
        ciphertext = decode_b64_bytes(
            item.ciphertext,
            field_name="ciphertext",
            min_len=AES256GCM_TAG_LEN,
            max_len=_MAX_CIPHERTEXT_BYTES,
        )
        sender_sig = decode_b64_bytes(
            item.sender_sig, field_name="sender_sig", exact_len=HYBRID_SIG_LEN
        )

        for att_id in item.attachment_ids:
            if att_id in seen_attachment_ids:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Duplicate attachment_ids are not allowed across import batch",
                )
            seen_attachment_ids.add(att_id)

        decoded_items.append((item, nonce, ciphertext, sender_sig, item_ts))

    epoch_row = await db.get(ChannelKeyEpoch, (channel.id, channel.current_key_epoch))
    if epoch_row is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Channel epoch {channel.current_key_epoch} does not exist",
        )

    # Bounded concurrency for Hybrid Ed25519 + ML-DSA-65 verification.
    sem = asyncio.Semaphore(_IMPORT_SIG_VERIFY_CONCURRENCY)

    async def _verify_item(
        item: ImportMessageItem,
        nonce: bytes,
        ciphertext: bytes,
        sender_sig: bytes,
    ) -> bool:
        aad = build_message_aad(
            str(channel.id),
            str(item.id),
            str(auth.user.id),
            item.epoch,
            str(item.reply_to_id) if item.reply_to_id is not None else None,
        )
        sig_payload = aad + b"|" + nonce + ciphertext
        async with sem:
            return await sig_verify_async(
                sender_key.ik_sig_pub,
                sig_payload,
                sender_sig,
                domain_prefix=MSG_SIG_DOMAIN,
            )

    verify_results = await asyncio.gather(
        *(_verify_item(item, nonce, ct, sig) for item, nonce, ct, sig, _ts in decoded_items)
    )
    for ok in verify_results:
        if not ok:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid hybrid sender_sig signature over imported message envelope",
            )

    existing_rows = (
        await db.execute(
            select(Message.id, Message.channel_id).where(Message.id.in_(seen_ids))
        )
    ).all()
    existing_same_channel: set[UUID] = set()
    for ex_id, ex_ch_id in existing_rows:
        if ex_ch_id != channel.id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Message ID {ex_id} already exists in a different channel",
            )
        existing_same_channel.add(ex_id)

    to_import: list[tuple[ImportMessageItem, bytes, bytes, bytes, datetime]] = []
    skipped_duplicate_count = 0
    for entry in decoded_items:
        if entry[0].id in existing_same_channel:
            skipped_duplicate_count += 1
        else:
            to_import.append(entry)

    # Validate reply_to_id references (DB in channel, skipped dupes, or earlier batch item).
    earlier_ids: set[UUID] = set(existing_same_channel)
    needed_db_replies: set[UUID] = set()
    for item, _n, _c, _s, _ts in to_import:
        if item.reply_to_id is not None and item.reply_to_id not in earlier_ids:
            needed_db_replies.add(item.reply_to_id)
        earlier_ids.add(item.id)

    if needed_db_replies:
        valid_reply_rows = (
            await db.execute(
                select(Message.id).where(
                    Message.id.in_(needed_db_replies),
                    Message.channel_id == channel.id,
                )
            )
        ).scalars().all()
        if set(valid_reply_rows) != needed_db_replies:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="reply_to_id does not reference a message in this channel",
            )

    # Validate all attachment_ids for non-skipped items.
    all_att_ids: list[UUID] = []
    for item, _n, _c, _s, _ts in to_import:
        all_att_ids.extend(item.attachment_ids)

    if all_att_ids:
        att_rows = (
            await db.execute(select(Attachment).where(Attachment.id.in_(all_att_ids)))
        ).scalars().all()
        if len(att_rows) != len(all_att_ids):
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="One or more attachments were not found",
            )
        att_by_id = {att.id: att for att in att_rows}
        for att_id in all_att_ids:
            att = att_by_id[att_id]
            if att.uploader_id != auth.user.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot attach an attachment uploaded by another user",
                )
            if att.channel_id != channel.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Cannot attach an attachment from another channel",
                )
            if att.message_id is not None:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Attachment is already linked to a message",
                )

    imported_ids: list[UUID] = []
    for item, nonce, ciphertext, sender_sig, item_ts in to_import:
        db.add(
            Message(
                id=item.id,
                channel_id=channel.id,
                author_id=auth.user.id,
                sender_device_id=payload.sender_device_id,
                epoch=item.epoch,
                reply_to_id=item.reply_to_id,
                message_type=item.message_type,
                nonce=nonce,
                ciphertext=ciphertext,
                sender_sig=sender_sig,
                created_at=item_ts,
            )
        )
        imported_ids.append(item.id)

    imported_count = len(imported_ids)
    if imported_count > 0:
        try:
            await db.flush()
        except IntegrityError as exc:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Message ID conflict during import batch",
            ) from exc

        for item, _n, _c, _s, _ts in to_import:
            if item.attachment_ids:
                link_result = await db.execute(
                    update(Attachment)
                    .where(
                        Attachment.id.in_(item.attachment_ids),
                        Attachment.uploader_id == auth.user.id,
                        Attachment.channel_id == channel.id,
                        Attachment.message_id.is_(None),
                    )
                    .values(message_id=item.id)
                )
                if link_result.rowcount != len(item.attachment_ids):
                    await db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail="One or more attachments are already linked to a message",
                    )

        new_seq = (
            await db.execute(
                update(Channel)
                .where(Channel.id == channel.id)
                .values(last_message_seq=Channel.last_message_seq + imported_count)
                .returning(Channel.last_message_seq)
            )
        ).scalar_one()
        channel.last_message_seq = int(new_seq)
        await _advance_read_seq_for_users(
            db, channel.id, [auth.user.id], delta=imported_count, now=now
        )

    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Message ID conflict during import batch",
        ) from exc

    return ImportMessageBatchResponse(
        channel_id=channel.id,
        imported_count=imported_count,
        skipped_duplicate_count=skipped_duplicate_count,
        imported_ids=imported_ids,
    )


@router.patch("/{message_id}", response_model=MessagePublic)
async def edit_message(
    channel_id: UUID,
    message_id: UUID,
    payload: EditMessageRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MessagePublic:
    await acheck_rate_limit(
        request,
        "channel_message_edit",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.is_archived:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="channel_archived",
        )
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to post messages",
            )
        if payload.epoch < int(grant.min_epoch):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Cannot post message below guest min_epoch",
            )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot edit messages yet",
        )

    msg = await db.get(Message, message_id)
    if msg is None or msg.channel_id != channel.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in this channel",
        )
    if msg.expires_at is not None and ensure_utc(msg.expires_at) <= datetime.now(UTC):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in this channel",
        )
    if msg.deleted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot edit a deleted message",
        )
    if msg.message_type == "poll":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Poll messages cannot be edited directly",
        )
    if msg.author_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the message author may edit this message",
        )
    if payload.epoch != msg.epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Edit epoch {payload.epoch} must match original message epoch {msg.epoch}"
            ),
        )

    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)
    nonce = decode_b64_bytes(
        payload.nonce, field_name="nonce", exact_len=AES256GCM_NONCE_LEN
    )
    ciphertext = decode_b64_bytes(
        payload.ciphertext,
        field_name="ciphertext",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_CIPHERTEXT_BYTES,
    )
    await acheck_weighted_rate_limit(
        request,
        "channel_message_bytes",
        weight=len(ciphertext),
        limit=_MAX_MESSAGE_BYTES_PER_MINUTE,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    sender_sig: bytes | None = None
    if payload.sender_sig is None:
        cfg: Settings = request.app.state.settings
        if not getattr(cfg, "enable_deniable_dm_v1", True):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="deniable_dm_v1 is disabled on this server",
            )
        edit_dm_row = (
            await db.get(DmThread, channel.id) if channel.type == "dm" else None
        )
        if not (
            channel.type == "dm"
            and edit_dm_row is not None
            and edit_dm_row.is_group is False
            and msg.message_type == "default"
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="sender_sig is required outside 1:1 direct messages",
            )
        if getattr(cfg, "require_ratchet_for_deniable_dm", True) and (
            not msg.ratchet_header_json or msg.ratchet_header_json.strip() in ("", "{}", "null")
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="non-empty ratchet_header is required for deniable 1:1 direct messages",
            )
    else:
        sender_sig = decode_b64_bytes(
            payload.sender_sig, field_name="sender_sig", exact_len=HYBRID_SIG_LEN
        )
        aad = build_message_edit_aad(
            str(channel.id),
            str(msg.id),
            str(auth.user.id),
            payload.epoch,
        )
        sig_payload = aad + b"|" + nonce + ciphertext
        if not await sig_verify_async(
            sender_key.ik_sig_pub,
            sig_payload,
            sender_sig,
            domain_prefix=MSG_EDIT_SIG_DOMAIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid hybrid sender_sig signature over message edit envelope",
            )

    member_ids = await get_channel_member_ids(db, channel)
    msg.sender_device_id = payload.sender_device_id
    msg.nonce = nonce
    msg.ciphertext = ciphertext
    msg.sender_sig = sender_sig
    msg.edited_at = datetime.now(UTC)

    await db.commit()
    await db.refresh(msg)
    attachments_map = await load_attachments_by_message_ids(db, [msg.id])
    public_msg = _message_to_public(msg, attachments=attachments_map.get(msg.id, []))
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            public_msg.channel_id,
            member_ids,
            "message_updated",
            {
                "id": str(public_msg.id),
                "channel_id": str(public_msg.channel_id),
                "author_id": str(public_msg.author_id),
                "sender_device_id": str(public_msg.sender_device_id),
                "epoch": public_msg.epoch,
                "nonce": public_msg.nonce,
                "ciphertext": public_msg.ciphertext,
                "sender_sig": public_msg.sender_sig,
                "edited_at": public_msg.edited_at.isoformat() if public_msg.edited_at else None,
            },
        )
    return public_msg


@router.delete("/{message_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_message(
    channel_id: UUID,
    message_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.is_archived and auth.role not in ("owner", "admin"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="channel_archived",
        )
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot delete messages yet",
        )

    msg = await db.get(Message, message_id)
    if msg is None or msg.channel_id != channel.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in this channel",
        )

    is_author = msg.author_id == auth.user.id
    if not is_author:
        if channel.type == "dm":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the message author may delete messages in a direct message",
            )
        if auth.role not in STAFF_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the message author or staff may delete this message",
            )
        await ensure_staff_mfa_enrolled(db, auth)
        author = await db.get(User, msg.author_id)
        if author is not None:
            check_moderation_hierarchy(auth.role, author.role, "delete messages of")

    if msg.deleted_at is not None:
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    cfg: Settings = request.app.state.settings
    now = datetime.now(UTC)
    member_ids = await get_channel_member_ids(db, channel)

    # Zero-knowledge scrub of message payload and signature.
    msg.ciphertext = b""
    msg.nonce = b""
    msg.sender_sig = b""
    msg.deleted_at = now

    await db.execute(delete(Poll).where(Poll.message_id == msg.id))
    await db.execute(delete(MessageReaction).where(MessageReaction.message_id == msg.id))

    attachments = (
        await db.execute(select(Attachment).where(Attachment.message_id == msg.id))
    ).scalars().all()
    files_to_unlink: list[str] = []
    for att in attachments:
        files_to_unlink.append(att.storage_uuid_path)
        if att.preview_uuid_path:
            files_to_unlink.append(att.preview_uuid_path)
        await db.delete(att)

    if not is_author:
        db.add(
            ModerationLog(
                id=uuid4(),
                action="message_delete",
                actor_id=auth.user.id,
                target_user_id=msg.author_id,
                channel_id=channel.id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    {
                        "message_id": str(msg.id),
                        "channel_id": str(channel.id),
                        "deleted_by": str(auth.user.id),
                    },
                ),
            )
        )

    await db.commit()
    await db.close()

    for stored_path in files_to_unlink:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            channel.id,
            member_ids,
            "message_deleted",
            {
                "id": str(message_id),
                "message_id": str(message_id),
                "channel_id": str(channel.id),
                "deleted_at": now.isoformat(),
                "deleted_by": str(auth.user.id),
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("", response_model=list[MessagePublic] | MessagePageResponse)
async def list_messages(
    channel_id: UUID,
    response: Response,
    before: UUID | None = None,
    before_id: UUID | None = None,
    before_created_at: datetime | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    paginated: bool = Query(default=False),
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[MessagePublic] | MessagePageResponse:
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    guest_min_epoch: int | None = None
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to read messages",
            )
        guest_min_epoch = int(grant.min_epoch)
    cursor_id = before or before_id

    now = datetime.now(UTC)
    stmt = select(Message).where(
        Message.channel_id == channel.id,
        Message.deleted_at.is_(None),
        or_(Message.expires_at.is_(None), Message.expires_at > now),
    )
    if guest_min_epoch is not None:
        stmt = stmt.where(Message.epoch >= guest_min_epoch)
    if before_created_at is not None and cursor_id is not None:
        stmt = stmt.where(
            (Message.created_at < before_created_at)
            | ((Message.created_at == before_created_at) & (Message.id < cursor_id))
        )
    elif before_created_at is not None:
        stmt = stmt.where(Message.created_at < before_created_at)
    elif cursor_id is not None:
        anchor = await db.get(Message, cursor_id)
        if anchor is None or anchor.channel_id != channel.id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Pagination cursor message not found in this channel",
            )
        stmt = stmt.where(
            (Message.created_at < anchor.created_at)
            | ((Message.created_at == anchor.created_at) & (Message.id < anchor.id))
        )

    stmt = stmt.order_by(Message.created_at.desc(), Message.id.desc()).limit(limit + 1)
    rows = (await db.execute(stmt)).scalars().all()
    has_more = len(rows) > limit
    page_rows = rows[:limit]
    page_message_ids = [row.id for row in page_rows]
    poll_message_ids = [row.id for row in page_rows if row.message_type == "poll"]
    reactions_map = await load_reactions_by_message_ids(db, page_message_ids, auth.user.id)
    attachments_map = await load_attachments_by_message_ids(db, page_message_ids)
    if poll_message_ids:
        from campfire_server.routers.polls import load_polls_by_message_ids

        polls_map = await load_polls_by_message_ids(db, poll_message_ids, auth.user.id)
    else:
        polls_map = {}
    public_rows = [
        _message_to_public(
            row,
            reactions=reactions_map.get(row.id, []),
            poll=polls_map.get(row.id),
            attachments=attachments_map.get(row.id, []),
        )
        for row in page_rows
    ]

    next_before_id = page_rows[-1].id if (has_more and page_rows) else None
    next_before_created_at = page_rows[-1].created_at if (has_more and page_rows) else None

    response.headers["X-Has-More"] = "true" if has_more else "false"
    if next_before_id is not None:
        response.headers["X-Next-Before-Id"] = str(next_before_id)
    if next_before_created_at is not None:
        response.headers["X-Next-Before-Created-At"] = next_before_created_at.isoformat()

    if paginated:
        return MessagePageResponse(
            messages=public_rows,
            has_more=has_more,
            next_before_id=next_before_id,
            next_before_created_at=next_before_created_at,
        )
    return public_rows

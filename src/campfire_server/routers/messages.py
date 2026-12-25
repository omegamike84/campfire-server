"""Zero-plaintext encrypted message endpoints.

``CreateMessageRequest`` strictly enforces ``extra="forbid"`` so plaintext fields
like ``body``, ``content``, or ``text`` can never be accepted or persisted.
"""

from __future__ import annotations

from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import ChannelKeyEpoch, Message
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    MSG_SIG_DOMAIN,
    build_message_aad,
    sig_verify_async,
)
from campfire_server.routers.channels import ensure_channel_access, require_active_device
from campfire_server.routers.rooms import get_channel_member_ids
from campfire_server.routers.schemas import MessageType
from campfire_server.security.deps import AuthContext, get_current_auth, get_db
from campfire_server.security.rate_limit import check_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/channels/{channel_id}/messages", tags=["messages"])

_MAX_CIPHERTEXT_BYTES = 64 * 1024  # 64 KiB encrypted message envelope cap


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
    sender_sig: str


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
    sender_sig: str
    edited_at: datetime | None = None
    deleted_at: datetime | None = None
    created_at: datetime


def _message_to_public(row: Message) -> MessagePublic:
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
        sender_sig=b64_encode(row.sender_sig),
        edited_at=row.edited_at,
        deleted_at=row.deleted_at,
        created_at=row.created_at,
    )


@router.post("", response_model=MessagePublic, status_code=status.HTTP_201_CREATED)
async def post_message(
    channel_id: UUID,
    payload: CreateMessageRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MessagePublic:
    check_rate_limit(
        request,
        "channel_message",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.message_type == "system" and auth.role not in ("owner", "admin", "moderator"):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only staff may send system messages",
        )
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and room_state.is_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot post yet",
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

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
    epoch_row = await db.get(ChannelKeyEpoch, (channel.id, payload.epoch))
    if epoch_row is None:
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

    existing = await db.get(Message, payload.id)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Message ID already exists",
        )

    member_ids = await get_channel_member_ids(db, channel)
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
    )
    db.add(msg)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Message ID already exists",
        ) from exc
    await db.refresh(msg)
    public_msg = _message_to_public(msg)
    # Release DB connection back to pool before WS fan-out.
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            public_msg.channel_id,
            member_ids,
            "message_created",
            {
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
            },
        )
    return public_msg


@router.get("", response_model=list[MessagePublic])
async def list_messages(
    channel_id: UUID,
    before: UUID | None = None,
    before_id: UUID | None = None,
    limit: int = Query(default=50, ge=1, le=100),
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[MessagePublic]:
    channel = await ensure_channel_access(db, channel_id, auth.user.id)
    cursor_id = before or before_id

    stmt = select(Message).where(
        Message.channel_id == channel.id,
        Message.deleted_at.is_(None),
    )
    if cursor_id is not None:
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

    stmt = stmt.order_by(Message.created_at.desc(), Message.id.desc()).limit(limit)
    rows = (await db.execute(stmt)).scalars().all()
    return [_message_to_public(row) for row in rows]

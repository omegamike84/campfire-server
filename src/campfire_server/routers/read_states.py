"""Per-user channel read states, unread counters, and mute preferences."""

from __future__ import annotations

from datetime import UTC, datetime
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import (
    BotChannelGrant,
    Channel,
    ChannelMember,
    ChannelReadState,
    Message,
)
from campfire_server.federation.service import list_guest_accessible_channels
from campfire_server.routers.channels import ensure_channel_access
from campfire_server.security.deps import AuthContext, get_current_auth, get_db
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1", tags=["read-states"])


class ReadStatePublic(BaseModel):
    """Per-channel read marker, unread count, and mute toggle for the caller."""

    channel_id: UUID
    last_read_message_id: UUID | None = None
    unread_count: int
    muted: bool
    updated_at: datetime


class MarkReadRequest(BaseModel):
    """Request body for ``POST /api/v1/channels/{channel_id}/read``."""

    model_config = ConfigDict(extra="forbid")

    last_read_message_id: UUID | None = None
    muted: bool | None = None


class MuteChannelRequest(BaseModel):
    """Request body for ``PATCH /api/v1/channels/{channel_id}/mute``."""

    model_config = ConfigDict(extra="forbid")

    muted: bool


def compute_unread_count(
    channel_last_message_seq: int,
    read_state: ChannelReadState | None,
    *,
    is_bot_or_guest: bool = False,
) -> int:
    """Compute unread message count in O(1) from channel sequence and user cursor."""
    if is_bot_or_guest and read_state is None:
        return 0
    last_read_seq = int(read_state.last_read_seq) if read_state is not None else 0
    return max(0, int(channel_last_message_seq) - last_read_seq)


def _row_to_public(
    row: ChannelReadState,
    *,
    channel_last_message_seq: int,
) -> ReadStatePublic:
    return ReadStatePublic(
        channel_id=row.channel_id,
        last_read_message_id=row.last_read_message_id,
        unread_count=compute_unread_count(channel_last_message_seq, row),
        muted=row.muted,
        updated_at=row.updated_at,
    )


def _ws_payload(state: ReadStatePublic) -> dict[str, object]:
    return {
        "channel_id": str(state.channel_id),
        "last_read_message_id": (
            str(state.last_read_message_id) if state.last_read_message_id is not None else None
        ),
        "unread_count": state.unread_count,
        "muted": state.muted,
        "updated_at": state.updated_at.isoformat(),
    }


@router.get("/read-states", response_model=list[ReadStatePublic])
async def list_read_states(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ReadStatePublic]:
    """Return read states for all channels visible to the authenticated user."""
    if auth.user.is_bot:
        granted_channel_ids = select(BotChannelGrant.channel_id).where(
            BotChannelGrant.bot_user_id == auth.user.id
        )
        channels = (
            await db.execute(
                select(Channel)
                .where(
                    Channel.type != "dm",
                    Channel.id.in_(granted_channel_ids),
                )
                .order_by(Channel.position.asc(), Channel.created_at.asc())
            )
        ).scalars().all()
    elif auth.role == "guest" or auth.user.is_remote:
        channels = await list_guest_accessible_channels(db, auth.user)
        if auth.scoped_channel_id is not None:
            channels = [ch for ch in channels if ch.id == auth.scoped_channel_id]
    else:
        member_channel_ids = select(ChannelMember.channel_id).where(
            ChannelMember.user_id == auth.user.id
        )
        channels = (
            await db.execute(
                select(Channel)
                .where(
                    Channel.type != "dm",
                    (Channel.is_private.is_(False)) | (Channel.id.in_(member_channel_ids)),
                )
                .order_by(Channel.position.asc(), Channel.created_at.asc())
            )
        ).scalars().all()

    existing_rows = (
        await db.execute(
            select(ChannelReadState).where(ChannelReadState.user_id == auth.user.id)
        )
    ).scalars().all()
    by_channel = {row.channel_id: row for row in existing_rows}

    is_bot_or_guest = bool(auth.user.is_bot or auth.user.is_remote or auth.role == "guest")
    result: list[ReadStatePublic] = []
    for ch in channels:
        state = by_channel.get(ch.id)
        seq = int(ch.last_message_seq)
        if state is not None:
            result.append(_row_to_public(state, channel_last_message_seq=seq))
        else:
            result.append(
                ReadStatePublic(
                    channel_id=ch.id,
                    last_read_message_id=None,
                    unread_count=compute_unread_count(
                        seq,
                        None,
                        is_bot_or_guest=is_bot_or_guest,
                    ),
                    muted=False,
                    updated_at=ch.created_at,
                )
            )
    return result


@router.post("/channels/{channel_id}/read", response_model=ReadStatePublic)
async def mark_channel_read(
    channel_id: UUID,
    payload: MarkReadRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ReadStatePublic:
    """Reset unread count and update ``last_read_message_id`` for the caller."""
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if payload.last_read_message_id is not None:
        anchor = await db.get(Message, payload.last_read_message_id)
        if anchor is None or anchor.channel_id != channel.id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="last_read_message_id not found in this channel",
            )

    now = datetime.now(UTC)
    channel_seq = int(channel.last_message_seq)
    row = await db.get(ChannelReadState, (auth.user.id, channel.id))
    if row is None:
        row = ChannelReadState(
            user_id=auth.user.id,
            channel_id=channel.id,
            last_read_message_id=payload.last_read_message_id,
            unread_count=0,
            last_read_seq=channel_seq,
            muted=payload.muted if payload.muted is not None else False,
            updated_at=now,
        )
        db.add(row)
    else:
        row.last_read_message_id = payload.last_read_message_id
        row.unread_count = 0
        row.last_read_seq = channel_seq
        if payload.muted is not None:
            row.muted = payload.muted
        row.updated_at = now

    await db.commit()
    await db.refresh(row)
    public_state = _row_to_public(row, channel_last_message_seq=channel_seq)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.send_to_user(auth.user.id, "read_state_updated", _ws_payload(public_state))
    return public_state


@router.patch("/channels/{channel_id}/mute", response_model=ReadStatePublic)
async def set_channel_mute(
    channel_id: UUID,
    payload: MuteChannelRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ReadStatePublic:
    """Toggle per-channel mute state for the authenticated user."""
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    now = datetime.now(UTC)
    channel_seq = int(channel.last_message_seq)
    row = await db.get(ChannelReadState, (auth.user.id, channel.id))
    if row is None:
        row = ChannelReadState(
            user_id=auth.user.id,
            channel_id=channel.id,
            last_read_message_id=None,
            unread_count=0,
            last_read_seq=0,
            muted=payload.muted,
            updated_at=now,
        )
        db.add(row)
    else:
        row.muted = payload.muted
        row.updated_at = now

    await db.commit()
    await db.refresh(row)
    public_state = _row_to_public(row, channel_last_message_seq=channel_seq)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.send_to_user(auth.user.id, "read_state_updated", _ws_payload(public_state))
    return public_state

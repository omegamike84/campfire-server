"""Zero-plaintext encrypted message reaction endpoints.

Reactions are keyed by an opaque client-derived HMAC-SHA384 ``reaction_slot_id`` and
store only AES-256-GCM ciphertext blobs. The server never receives plaintext emoji.
"""

from __future__ import annotations

import logging
import re
from collections import defaultdict
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import case, delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import ChannelKeyEpoch, Message, MessageReaction
from campfire_server.federation.service import get_active_guest_grant
from campfire_server.pqc import AES256GCM_NONCE_LEN, AES256GCM_TAG_LEN
from campfire_server.routers.channels import ensure_channel_access
from campfire_server.routers.friends import ensure_dm_not_blocked
from campfire_server.routers.rooms import get_channel_member_ids
from campfire_server.routers.schemas import ReactionSummary
from campfire_server.security.deps import AuthContext, get_current_auth, get_db
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.reactions")

router = APIRouter(
    prefix="/api/v1/channels/{channel_id}/messages/{message_id}/reactions",
    tags=["reactions"],
)

_REACTION_SLOT_RE = re.compile(r"^[0-9a-f]{32,64}$")
_MAX_REACTION_CT_BYTES = 1024


class AddReactionRequest(BaseModel):
    """Strict ciphertext-only reaction upsert body (rejects unknown/plaintext fields)."""

    model_config = ConfigDict(extra="forbid")

    reaction_slot_id: str
    ciphertext_emoji: str
    nonce: str
    epoch: Annotated[int, Field(ge=1)]


class ReactionsResponse(BaseModel):
    """Aggregated encrypted reaction slots for a single message."""

    channel_id: UUID
    message_id: UUID
    reactions: list[ReactionSummary]


def _validate_reaction_slot_id(slot_id: str) -> str:
    if not _REACTION_SLOT_RE.fullmatch(slot_id):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="reaction_slot_id must be 32..64 lowercase hexadecimal characters",
        )
    return slot_id


async def load_reactions_by_message_ids(
    db: AsyncSession,
    message_ids: list[UUID],
    viewer_user_id: UUID,
) -> dict[UUID, list[ReactionSummary]]:
    """Batch-load SQL-aggregated reactions and one sample ciphertext per slot."""
    if not message_ids:
        return {}

    agg_rows = (
        await db.execute(
            select(
                MessageReaction.message_id,
                MessageReaction.reaction_slot_id,
                func.count().label("cnt"),
                func.max(case((MessageReaction.user_id == viewer_user_id, 1), else_=0)).label(
                    "me_flag"
                ),
            )
            .where(MessageReaction.message_id.in_(message_ids))
            .group_by(MessageReaction.message_id, MessageReaction.reaction_slot_id)
            .order_by(
                func.min(MessageReaction.created_at).asc(),
                MessageReaction.reaction_slot_id.asc(),
            )
        )
    ).all()
    if not agg_rows:
        return {}

    ranked = (
        select(
            MessageReaction.message_id,
            MessageReaction.reaction_slot_id,
            MessageReaction.ciphertext_emoji,
            MessageReaction.nonce,
            MessageReaction.epoch,
            MessageReaction.user_id,
            func.row_number()
            .over(
                partition_by=(MessageReaction.message_id, MessageReaction.reaction_slot_id),
                order_by=(MessageReaction.created_at.asc(), MessageReaction.user_id.asc()),
            )
            .label("rn"),
        )
        .where(MessageReaction.message_id.in_(message_ids))
        .subquery()
    )
    sample_rows = (
        await db.execute(
            select(
                ranked.c.message_id,
                ranked.c.reaction_slot_id,
                ranked.c.ciphertext_emoji,
                ranked.c.nonce,
                ranked.c.epoch,
                ranked.c.user_id,
            ).where(ranked.c.rn == 1)
        )
    ).all()

    samples: dict[tuple[UUID, str], tuple[bytes, bytes, int, UUID]] = {
        (mid, slot_id): (ct, nonce, int(epoch), uid)
        for mid, slot_id, ct, nonce, epoch, uid in sample_rows
    }

    result: dict[UUID, list[ReactionSummary]] = defaultdict(list)
    for mid, slot_id, cnt, me_flag in agg_rows:
        sample = samples.get((mid, slot_id))
        if sample is None:
            continue
        ct_bytes, nonce_bytes, epoch_val, sample_uid = sample
        result[mid].append(
            ReactionSummary(
                reaction_slot_id=slot_id,
                count=int(cnt),
                me_reacted=bool(me_flag),
                ciphertext_emoji_b64=b64_encode(ct_bytes),
                nonce_b64=b64_encode(nonce_bytes),
                epoch=epoch_val,
                sample_user_id=sample_uid,
            )
        )
    return dict(result)


@router.post("", response_model=ReactionsResponse)
async def add_reaction(
    channel_id: UUID,
    message_id: UUID,
    payload: AddReactionRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ReactionsResponse:
    await acheck_rate_limit(
        request,
        "channel_reaction",
        limit=120,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    slot_id = _validate_reaction_slot_id(payload.reaction_slot_id)
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    guest_min_epoch: int | None = None
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to react to messages",
            )
        guest_min_epoch = int(grant.min_epoch)
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot react yet",
        )

    msg = await db.get(Message, message_id)
    if msg is None or msg.channel_id != channel.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in this channel",
        )
    if guest_min_epoch is not None and (
        int(msg.epoch) < guest_min_epoch or int(payload.epoch) < guest_min_epoch
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot react to a message before guest grant min_epoch",
        )
    if msg.deleted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot react to a deleted message",
        )
    if payload.epoch > channel.current_key_epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Invalid reaction epoch {payload.epoch} "
                f"(> current {channel.current_key_epoch})"
            ),
        )
    epoch_row = await db.get(ChannelKeyEpoch, (channel.id, payload.epoch))
    if epoch_row is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Channel epoch {payload.epoch} does not exist",
        )

    nonce = decode_b64_bytes(
        payload.nonce, field_name="nonce", exact_len=AES256GCM_NONCE_LEN
    )
    ciphertext_emoji = decode_b64_bytes(
        payload.ciphertext_emoji,
        field_name="ciphertext_emoji",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_REACTION_CT_BYTES,
    )

    member_ids = await get_channel_member_ids(db, channel)
    existing = await db.get(MessageReaction, (msg.id, auth.user.id, slot_id))
    if existing is not None:
        existing.ciphertext_emoji = ciphertext_emoji
        existing.nonce = nonce
        existing.epoch = payload.epoch
        await db.commit()
    else:
        db.add(
            MessageReaction(
                message_id=msg.id,
                user_id=auth.user.id,
                reaction_slot_id=slot_id,
                ciphertext_emoji=ciphertext_emoji,
                nonce=nonce,
                epoch=payload.epoch,
            )
        )
        try:
            await db.commit()
        except IntegrityError:
            await db.rollback()
            existing = await db.get(MessageReaction, (msg.id, auth.user.id, slot_id))
            if existing is not None:
                existing.ciphertext_emoji = ciphertext_emoji
                existing.nonce = nonce
                existing.epoch = payload.epoch
                await db.commit()

    summaries_map = await load_reactions_by_message_ids(db, [msg.id], auth.user.id)
    summaries = summaries_map.get(msg.id, [])
    updated_slot = next((s for s in summaries if s.reaction_slot_id == slot_id), None)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and updated_slot is not None:
        await ws_hub.broadcast_channel(
            channel.id,
            member_ids,
            "reaction_updated",
            {
                "channel_id": str(channel.id),
                "message_id": str(msg.id),
                "user_id": str(auth.user.id),
                "sample_user_id": (
                    str(updated_slot.sample_user_id)
                    if updated_slot.sample_user_id is not None
                    else None
                ),
                "reaction_slot_id": slot_id,
                "action": "add",
                "count": updated_slot.count,
                "epoch": updated_slot.epoch,
                "nonce_b64": updated_slot.nonce_b64,
                "ciphertext_emoji_b64": updated_slot.ciphertext_emoji_b64,
            },
        )
    return ReactionsResponse(
        channel_id=channel.id,
        message_id=msg.id,
        reactions=summaries,
    )


@router.delete("/{reaction_slot_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_reaction(
    channel_id: UUID,
    message_id: UUID,
    reaction_slot_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    await acheck_rate_limit(
        request,
        "channel_reaction",
        limit=120,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    slot_id = _validate_reaction_slot_id(reaction_slot_id)
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    guest_min_epoch: int | None = None
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to remove reactions",
            )
        guest_min_epoch = int(grant.min_epoch)
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot remove reactions yet",
        )

    msg = await db.get(Message, message_id)
    if msg is None or msg.channel_id != channel.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Message not found in this channel",
        )
    if guest_min_epoch is not None and int(msg.epoch) < guest_min_epoch:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot modify reactions on a message before guest grant min_epoch",
        )
    if msg.deleted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot modify reactions on a deleted message",
        )

    member_ids = await get_channel_member_ids(db, channel)
    del_result = await db.execute(
        delete(MessageReaction).where(
            MessageReaction.message_id == msg.id,
            MessageReaction.user_id == auth.user.id,
            MessageReaction.reaction_slot_id == slot_id,
        )
    )
    removed = (del_result.rowcount or 0) > 0
    await db.commit()

    remaining_count = 0
    sample_epoch: int | None = None
    sample_nonce_b64: str | None = None
    sample_ct_b64: str | None = None
    sample_user_id: str | None = None
    if removed:
        remaining_count = int(
            (
                await db.execute(
                    select(func.count())
                    .select_from(MessageReaction)
                    .where(
                        MessageReaction.message_id == msg.id,
                        MessageReaction.reaction_slot_id == slot_id,
                    )
                )
            ).scalar_one()
            or 0
        )
        if remaining_count > 0:
            first = (
                await db.execute(
                    select(MessageReaction)
                    .where(
                        MessageReaction.message_id == msg.id,
                        MessageReaction.reaction_slot_id == slot_id,
                    )
                    .order_by(MessageReaction.created_at.asc(), MessageReaction.user_id.asc())
                    .limit(1)
                )
            ).scalar_one_or_none()
            if first is not None:
                sample_epoch = first.epoch
                sample_nonce_b64 = b64_encode(first.nonce)
                sample_ct_b64 = b64_encode(first.ciphertext_emoji)
                sample_user_id = str(first.user_id)

    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and removed:
        await ws_hub.broadcast_channel(
            channel.id,
            member_ids,
            "reaction_updated",
            {
                "channel_id": str(channel.id),
                "message_id": str(msg.id),
                "user_id": str(auth.user.id),
                "sample_user_id": sample_user_id,
                "reaction_slot_id": slot_id,
                "action": "remove",
                "count": remaining_count,
                "epoch": sample_epoch,
                "nonce_b64": sample_nonce_b64,
                "ciphertext_emoji_b64": sample_ct_b64,
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

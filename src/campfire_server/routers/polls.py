"""Zero-knowledge encrypted poll endpoints.

Poll questions and option labels are stored strictly as AES-256-GCM ciphertext blobs
authenticated by Hybrid ``Ed25519 + ML-DSA-65`` signatures (``PROTOCOL.md`` §3.7).
Votes are keyed by opaque UUIDs and broadcasts expose aggregate counts only.
"""

from __future__ import annotations

import logging
from collections import defaultdict
from datetime import UTC, datetime
from typing import Annotated, Any
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import (
    ChannelKeyEpoch,
    DmThread,
    Message,
    Poll,
    PollOption,
    PollVote,
    User,
)
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    POLL_SIG_DOMAIN,
    build_poll_sig_payload,
    sig_verify_async,
)
from campfire_server.routers.channels import ensure_channel_access, require_active_device
from campfire_server.routers.friends import ensure_dm_not_blocked
from campfire_server.routers.messages import _increment_unread_counts
from campfire_server.routers.rooms import get_channel_member_ids
from campfire_server.routers.schemas import PollOptionSummary, PollSummary
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    check_moderation_hierarchy,
    ensure_not_guest,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes, ensure_utc
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.polls")

router = APIRouter(prefix="/api/v1", tags=["polls"])

_MAX_QUESTION_CT_BYTES = 16 * 1024
_MAX_OPTION_CT_BYTES = 4 * 1024


class PollOptionInput(BaseModel):
    """Encrypted poll option input (rejects plaintext label fields)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    position: Annotated[int, Field(ge=0, le=99)]
    label_ciphertext: str
    label_nonce: str


class CreatePollRequest(BaseModel):
    """Strict ciphertext-only poll creation envelope (rejects unknown/plaintext fields)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    message_id: UUID
    sender_device_id: UUID
    epoch: Annotated[int, Field(ge=1)]
    question_ciphertext: str
    question_nonce: str
    sender_sig: str
    allows_multi_select: bool = False
    closes_at: datetime | None = None
    options: Annotated[list[PollOptionInput], Field(min_length=2, max_length=10)]


class VotePollRequest(BaseModel):
    """Opaque UUID poll vote payload."""

    model_config = ConfigDict(extra="forbid")

    option_id: UUID


async def load_polls_by_message_ids(
    db: AsyncSession,
    message_ids: list[UUID],
    viewer_user_id: UUID,
) -> dict[UUID, PollSummary]:
    """Batch-load encrypted poll summaries for ``message_ids`` in 3 flat IN queries."""
    if not message_ids:
        return {}

    polls = (
        await db.execute(select(Poll).where(Poll.message_id.in_(message_ids)))
    ).scalars().all()
    if not polls:
        return {}

    poll_ids = [p.id for p in polls]
    options = (
        await db.execute(
            select(PollOption)
            .where(PollOption.poll_id.in_(poll_ids))
            .order_by(PollOption.position.asc(), PollOption.id.asc())
        )
    ).scalars().all()
    counts_rows = (
        await db.execute(
            select(PollVote.poll_id, PollVote.option_id, func.count())
            .where(PollVote.poll_id.in_(poll_ids))
            .group_by(PollVote.poll_id, PollVote.option_id)
        )
    ).all()
    voter_totals_rows = (
        await db.execute(
            select(PollVote.poll_id, func.count(func.distinct(PollVote.user_id)))
            .where(PollVote.poll_id.in_(poll_ids))
            .group_by(PollVote.poll_id)
        )
    ).all()
    my_votes_rows = (
        await db.execute(
            select(PollVote.poll_id, PollVote.option_id).where(
                PollVote.poll_id.in_(poll_ids),
                PollVote.user_id == viewer_user_id,
            )
        )
    ).all()

    opts_by_poll: dict[UUID, list[PollOption]] = defaultdict(list)
    for opt in options:
        opts_by_poll[opt.poll_id].append(opt)

    counts_by_poll: dict[UUID, dict[UUID, int]] = defaultdict(dict)
    for poll_id, option_id, cnt in counts_rows:
        counts_by_poll[poll_id][option_id] = int(cnt)

    voter_totals_by_poll: dict[UUID, int] = {
        poll_id: int(total) for poll_id, total in voter_totals_rows
    }

    my_votes_by_poll: dict[UUID, list[UUID]] = defaultdict(list)
    for poll_id, option_id in my_votes_rows:
        my_votes_by_poll[poll_id].append(option_id)

    result: dict[UUID, PollSummary] = {}
    for p in polls:
        opt_counts = counts_by_poll.get(p.id, {})
        opt_summaries = [
            PollOptionSummary(
                id=opt.id,
                position=opt.position,
                label_ciphertext=b64_encode(opt.label_ciphertext),
                label_nonce=b64_encode(opt.label_nonce),
                vote_count=opt_counts.get(opt.id, 0),
            )
            for opt in opts_by_poll.get(p.id, [])
        ]
        result[p.message_id] = PollSummary(
            id=p.id,
            message_id=p.message_id,
            channel_id=p.channel_id,
            epoch=p.epoch,
            question_ciphertext=b64_encode(p.question_ciphertext),
            question_nonce=b64_encode(p.question_nonce),
            sender_device_id=p.sender_device_id,
            sender_sig=b64_encode(p.sender_sig),
            allows_multi_select=p.allows_multi_select,
            closes_at=p.closes_at,
            closed_by=p.closed_by,
            closed_at=p.closed_at,
            created_at=p.created_at,
            options=opt_summaries,
            total_voters=voter_totals_by_poll.get(p.id, 0),
            my_votes=my_votes_by_poll.get(p.id, []),
        )
    return result


async def _load_poll_summary(
    db: AsyncSession,
    poll: Poll,
    viewer_user_id: UUID,
) -> PollSummary:
    mapped = await load_polls_by_message_ids(db, [poll.message_id], viewer_user_id)
    summary = mapped.get(poll.message_id)
    if summary is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Poll not found",
        )
    return summary


def _poll_updated_payload(summary: PollSummary, action: str) -> dict[str, Any]:
    return {
        "channel_id": str(summary.channel_id),
        "poll_id": str(summary.id),
        "message_id": str(summary.message_id),
        "action": action,
        "counts": {str(opt.id): opt.vote_count for opt in summary.options},
        "total_voters": summary.total_voters,
        "closed_at": summary.closed_at.isoformat() if summary.closed_at else None,
    }


@router.post(
    "/channels/{channel_id}/polls",
    response_model=PollSummary,
    status_code=status.HTTP_201_CREATED,
)
async def create_poll(
    channel_id: UUID,
    payload: CreatePollRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PollSummary:
    ensure_not_guest(auth, "Guests cannot create polls")
    await acheck_rate_limit(
        request,
        "channel_poll",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type == "dm":
        dm_row = await db.get(DmThread, channel.id)
        if (
            dm_row is not None
            and not dm_row.is_group
            and dm_row.retention_mode == "delete_on_delivery"
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Polls are not supported in delete_on_delivery direct messages",
            )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot create polls yet",
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

    if payload.epoch > channel.current_key_epoch:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid poll epoch {payload.epoch} (> current {channel.current_key_epoch})",
        )
    if payload.epoch < channel.current_key_epoch:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Stale poll epoch {payload.epoch} "
                f"(current is {channel.current_key_epoch}); rotate/refresh CEK and retry"
            ),
        )
    epoch_row = await db.get(ChannelKeyEpoch, (channel.id, payload.epoch))
    if epoch_row is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Channel epoch {payload.epoch} does not exist",
        )

    now = datetime.now(UTC)
    closes_at_utc: datetime | None = None
    if payload.closes_at is not None:
        closes_at_utc = ensure_utc(payload.closes_at)
        if closes_at_utc <= now:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="closes_at must be in the future",
            )

    seen_opt_ids: set[UUID] = set()
    seen_positions: set[int] = set()
    decoded_options: list[tuple[UUID, int, bytes, bytes]] = []
    sig_options: list[tuple[str | bytes, int, bytes, bytes]] = []
    for opt in payload.options:
        if opt.id in seen_opt_ids:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Duplicate option IDs are not allowed",
            )
        if opt.position in seen_positions:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Duplicate option positions are not allowed",
            )
        seen_opt_ids.add(opt.id)
        seen_positions.add(opt.position)
        opt_nonce = decode_b64_bytes(
            opt.label_nonce, field_name="label_nonce", exact_len=AES256GCM_NONCE_LEN
        )
        opt_ct = decode_b64_bytes(
            opt.label_ciphertext,
            field_name="label_ciphertext",
            min_len=AES256GCM_TAG_LEN,
            max_len=_MAX_OPTION_CT_BYTES,
        )
        decoded_options.append((opt.id, opt.position, opt_nonce, opt_ct))
        sig_options.append((str(opt.id), opt.position, opt_nonce, opt_ct))

    question_nonce = decode_b64_bytes(
        payload.question_nonce,
        field_name="question_nonce",
        exact_len=AES256GCM_NONCE_LEN,
    )
    question_ct = decode_b64_bytes(
        payload.question_ciphertext,
        field_name="question_ciphertext",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_QUESTION_CT_BYTES,
    )
    sender_sig = decode_b64_bytes(
        payload.sender_sig, field_name="sender_sig", exact_len=HYBRID_SIG_LEN
    )

    closes_at_iso = (
        closes_at_utc.strftime("%Y-%m-%dT%H:%M:%SZ") if closes_at_utc is not None else ""
    )
    sig_payload = build_poll_sig_payload(
        str(channel.id),
        str(payload.id),
        str(payload.message_id),
        payload.epoch,
        question_nonce,
        question_ct,
        sig_options,
        allows_multi_select=payload.allows_multi_select,
        closes_at_iso=closes_at_iso,
    )
    if not await sig_verify_async(
        sender_key.ik_sig_pub,
        sig_payload,
        sender_sig,
        domain_prefix=POLL_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig signature over poll envelope",
        )

    if await db.get(Message, payload.message_id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Message ID already exists",
        )
    if await db.get(Poll, payload.id) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Poll ID already exists",
        )

    member_ids = await get_channel_member_ids(db, channel)
    excluded_ids = (
        await room_state.aexcluded_user_ids(channel.id)
        if room_state is not None and not channel.is_private
        else set()
    )

    msg = Message(
        id=payload.message_id,
        channel_id=channel.id,
        author_id=auth.user.id,
        sender_device_id=payload.sender_device_id,
        epoch=payload.epoch,
        reply_to_id=None,
        message_type="poll",
        nonce=question_nonce,
        ciphertext=question_ct,
        sender_sig=sender_sig,
    )
    poll = Poll(
        id=payload.id,
        message_id=payload.message_id,
        channel_id=channel.id,
        epoch=payload.epoch,
        question_ciphertext=question_ct,
        question_nonce=question_nonce,
        sender_device_id=payload.sender_device_id,
        sender_sig=sender_sig,
        allows_multi_select=payload.allows_multi_select,
        closes_at=closes_at_utc,
    )
    opt_rows = [
        PollOption(
            id=opt_id,
            poll_id=payload.id,
            label_ciphertext=opt_ct,
            label_nonce=opt_nonce,
            position=position,
        )
        for opt_id, position, opt_nonce, opt_ct in decoded_options
    ]
    db.add(msg)
    await db.flush()
    db.add(poll)
    await db.flush()
    db.add_all(opt_rows)
    await _increment_unread_counts(
        db,
        channel,
        auth.user.id,
        excluded_user_ids=excluded_ids,
        now=now,
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Poll ID or message ID already exists",
        ) from exc

    await db.refresh(msg)
    await db.refresh(poll)
    summary = await _load_poll_summary(db, poll, auth.user.id)
    msg_created_at_iso = msg.created_at.isoformat()
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            channel.id,
            member_ids,
            "message_created",
            {
                "id": str(summary.message_id),
                "channel_id": str(summary.channel_id),
                "author_id": str(auth.user.id),
                "sender_device_id": str(summary.sender_device_id),
                "epoch": summary.epoch,
                "reply_to_id": None,
                "message_type": "poll",
                "nonce": summary.question_nonce,
                "ciphertext": summary.question_ciphertext,
                "sender_sig": summary.sender_sig,
                "created_at": msg_created_at_iso,
                "poll": summary.model_dump(mode="json"),
            },
        )
        await ws_hub.broadcast_channel(
            channel.id,
            member_ids,
            "poll_updated",
            _poll_updated_payload(summary, "created"),
        )
    return summary


@router.post("/polls/{poll_id}/vote", response_model=PollSummary)
async def vote_poll(
    poll_id: UUID,
    payload: VotePollRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PollSummary:
    ensure_not_guest(auth, "Guests cannot vote on polls")
    await acheck_rate_limit(
        request,
        "poll_vote",
        limit=120,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    poll = await db.get(Poll, poll_id)
    if poll is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Poll not found",
        )
    channel = await ensure_channel_access(
        db, poll.channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot vote yet",
        )
    msg = await db.get(Message, poll.message_id)
    if msg is None or msg.deleted_at is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot vote on a deleted poll",
        )

    now = datetime.now(UTC)
    if poll.closed_at is not None or (
        poll.closes_at is not None and ensure_utc(poll.closes_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Poll is closed",
        )

    option = await db.get(PollOption, payload.option_id)
    if option is None or option.poll_id != poll.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Poll option not found",
        )

    member_ids = await get_channel_member_ids(db, channel)
    action: str
    try:
        if not poll.allows_multi_select:
            existing_votes = (
                await db.execute(
                    select(PollVote).where(
                        PollVote.poll_id == poll.id,
                        PollVote.user_id == auth.user.id,
                    )
                )
            ).scalars().all()
            existing_option_ids = {v.option_id for v in existing_votes}
            await db.execute(
                delete(PollVote).where(
                    PollVote.poll_id == poll.id,
                    PollVote.user_id == auth.user.id,
                )
            )
            if existing_option_ids == {payload.option_id}:
                action = "unvoted"
            else:
                await db.flush()
                db.add(
                    PollVote(
                        poll_id=poll.id,
                        option_id=payload.option_id,
                        user_id=auth.user.id,
                    )
                )
                action = "voted"
        else:
            existing = await db.get(PollVote, (poll.id, payload.option_id, auth.user.id))
            if existing is not None:
                await db.delete(existing)
                action = "unvoted"
            else:
                db.add(
                    PollVote(
                        poll_id=poll.id,
                        option_id=payload.option_id,
                        user_id=auth.user.id,
                    )
                )
                action = "voted"
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent vote conflict; please retry",
        ) from exc

    summary = await _load_poll_summary(db, poll, auth.user.id)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            channel.id,
            member_ids,
            "poll_updated",
            _poll_updated_payload(summary, action),
        )
    return summary


@router.post("/polls/{poll_id}/close", response_model=PollSummary)
async def close_poll(
    poll_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PollSummary:
    ensure_not_guest(auth, "Guests cannot close polls")
    poll = await db.get(Poll, poll_id)
    if poll is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Poll not found",
        )
    channel = await ensure_channel_access(
        db, poll.channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel.id, auth.user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot close polls yet",
        )
    msg = await db.get(Message, poll.message_id)
    if msg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Poll message not found",
        )

    is_author = msg.author_id == auth.user.id
    if not is_author:
        if auth.role not in STAFF_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the poll creator or staff may close this poll",
            )
        await ensure_staff_mfa_enrolled(db, auth)
        author = await db.get(User, msg.author_id)
        if author is not None:
            check_moderation_hierarchy(auth.role, author.role, "close polls of")

    if poll.closed_at is not None:
        summary = await _load_poll_summary(db, poll, auth.user.id)
        await db.close()
        return summary

    member_ids = await get_channel_member_ids(db, channel)
    poll.closed_by = auth.user.id
    poll.closed_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(poll)

    summary = await _load_poll_summary(db, poll, auth.user.id)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            channel.id,
            member_ids,
            "poll_updated",
            _poll_updated_payload(summary, "closed"),
        )
    return summary

"""Zero-plaintext 1:1 Direct Message thread endpoints (Phase 5.1).

DM channels are strictly private ``Channel(type='dm', is_private=True, max_occupants=2)``
rows accessible ONLY to the 2 participants (no admin override anywhere).
"""

from __future__ import annotations

from datetime import datetime
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict
from sqlalchemy import and_, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    ChannelMember,
    ChannelReadState,
    DmParticipant,
    DmThread,
    Friendship,
    Message,
    User,
    UserIdentityKey,
)
from campfire_server.routers.friends import (
    format_handle,
    is_pair_blocked,
    parse_canonical_handle,
)
from campfire_server.routers.schemas import ChannelDeviceKeyPublic
from campfire_server.security.deps import AuthContext, ensure_not_bot, get_current_auth, get_db
from campfire_server.security.rate_limit import check_rate_limit
from campfire_server.security.tokens import b64_encode
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/dms", tags=["dms"])


def make_dm_pair_key(user_a_id: UUID, user_b_id: UUID) -> str:
    """Return canonical order-independent DM pair key ``<low_uuid>:<high_uuid>``."""
    a, b = sorted((str(user_a_id).lower(), str(user_b_id).lower()))
    return f"{a}:{b}"


class CreateDmRequest(BaseModel):
    """Idempotent DM creation payload accepting ``peer_user_id`` or ``peer_handle``."""

    model_config = ConfigDict(extra="forbid")

    peer_user_id: UUID | None = None
    peer_handle: str | None = None


class DmPeerSummary(BaseModel):
    """Non-secret peer profile attached to DM thread listings."""

    id: UUID
    username: str
    handle: str
    display_name: str
    has_avatar: bool = False
    avatar_sha256: str | None = None
    presence: str | None = None


class DmThreadPublic(BaseModel):
    """DM thread summary enriched with peer profile, epoch, and caller read state."""

    dm_id: UUID
    channel_id: UUID
    peer: DmPeerSummary
    current_key_epoch: int
    unread_count: int = 0
    muted: bool = False
    last_message_at: datetime | None = None


def _build_dm_peer(peer: User, ws_hub: AppWsHub | None, *, hide_presence: bool) -> DmPeerSummary:
    has_avatar = bool(peer.avatar_sha256)
    presence: str | None = None
    if not hide_presence and peer.status == "active" and not peer.is_banned:
        presence = ws_hub.get_presence(peer.id) if ws_hub is not None else "offline"
    return DmPeerSummary(
        id=peer.id,
        username=peer.username,
        handle=format_handle(peer.username, peer.home_domain),
        display_name=peer.display_name,
        has_avatar=has_avatar,
        avatar_sha256=peer.avatar_sha256 if has_avatar else None,
        presence=presence,
    )


async def _load_blocked_peer_ids(
    db: AsyncSession,
    caller_id: UUID,
    peer_ids: list[UUID],
) -> set[UUID]:
    if not peer_ids:
        return set()
    rows = (
        await db.execute(
            select(Friendship.user_id, Friendship.peer_user_id).where(
                Friendship.status == "blocked",
                or_(
                    and_(
                        Friendship.user_id == caller_id,
                        Friendship.peer_user_id.in_(peer_ids),
                    ),
                    and_(
                        Friendship.user_id.in_(peer_ids),
                        Friendship.peer_user_id == caller_id,
                    ),
                ),
            )
        )
    ).all()
    blocked: set[UUID] = set()
    for uid, pid in rows:
        if uid == caller_id and pid is not None:
            blocked.add(pid)
        elif pid == caller_id:
            blocked.add(uid)
    return blocked


async def _load_dm_summary_for_user(
    db: AsyncSession,
    dm_id: UUID,
    caller_id: UUID,
    ws_hub: AppWsHub | None,
) -> DmThreadPublic:
    channel = await db.get(Channel, dm_id)
    assert channel is not None
    peer_part = (
        await db.execute(
            select(User)
            .join(DmParticipant, DmParticipant.user_id == User.id)
            .where(
                DmParticipant.dm_thread_id == dm_id,
                DmParticipant.user_id != caller_id,
            )
        )
    ).scalar_one()
    blocked = await is_pair_blocked(db, caller_id, peer_part.id)
    read_state = await db.get(ChannelReadState, (caller_id, dm_id))
    last_msg_at = (
        await db.execute(
            select(func.max(Message.created_at)).where(
                Message.channel_id == dm_id,
                Message.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    return DmThreadPublic(
        dm_id=dm_id,
        channel_id=dm_id,
        peer=_build_dm_peer(peer_part, ws_hub, hide_presence=blocked),
        current_key_epoch=channel.current_key_epoch,
        unread_count=read_state.unread_count if read_state is not None else 0,
        muted=read_state.muted if read_state is not None else False,
        last_message_at=last_msg_at,
    )


@router.get("", response_model=list[DmThreadPublic])
async def list_dms(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[DmThreadPublic]:
    """List the caller's active DM threads (hides peer presence when blocked)."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    rows = (
        await db.execute(
            select(DmThread.id, Channel.current_key_epoch, Channel.created_at)
            .join(DmParticipant, DmParticipant.dm_thread_id == DmThread.id)
            .join(Channel, Channel.id == DmThread.id)
            .where(
                DmParticipant.user_id == auth.user.id,
                Channel.type == "dm",
            )
        )
    ).all()
    if not rows:
        return []

    dm_ids = [r[0] for r in rows]
    epoch_by_dm = {r[0]: int(r[1]) for r in rows}
    created_by_dm = {r[0]: r[2] for r in rows}

    peer_rows = (
        await db.execute(
            select(DmParticipant.dm_thread_id, User)
            .join(User, User.id == DmParticipant.user_id)
            .where(
                DmParticipant.dm_thread_id.in_(dm_ids),
                DmParticipant.user_id != auth.user.id,
            )
        )
    ).all()
    peer_by_dm = {dm_id: peer for dm_id, peer in peer_rows}
    peer_ids = [peer.id for peer in peer_by_dm.values()]

    blocked_ids = await _load_blocked_peer_ids(db, auth.user.id, peer_ids)

    read_states = (
        await db.execute(
            select(ChannelReadState).where(
                ChannelReadState.user_id == auth.user.id,
                ChannelReadState.channel_id.in_(dm_ids),
            )
        )
    ).scalars().all()
    rs_by_dm = {rs.channel_id: rs for rs in read_states}

    last_msg_rows = (
        await db.execute(
            select(Message.channel_id, func.max(Message.created_at))
            .where(
                Message.channel_id.in_(dm_ids),
                Message.deleted_at.is_(None),
            )
            .group_by(Message.channel_id)
        )
    ).all()
    last_msg_by_dm = {cid: ts for cid, ts in last_msg_rows}

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    items: list[tuple[datetime, DmThreadPublic]] = []
    for dm_id in dm_ids:
        peer = peer_by_dm.get(dm_id)
        if peer is None:
            continue
        rs = rs_by_dm.get(dm_id)
        last_msg_at = last_msg_by_dm.get(dm_id)
        item = DmThreadPublic(
            dm_id=dm_id,
            channel_id=dm_id,
            peer=_build_dm_peer(peer, ws_hub, hide_presence=(peer.id in blocked_ids)),
            current_key_epoch=epoch_by_dm[dm_id],
            unread_count=rs.unread_count if rs is not None else 0,
            muted=rs.muted if rs is not None else False,
            last_message_at=last_msg_at,
        )
        sort_key = last_msg_at or created_by_dm[dm_id]
        items.append((sort_key, item))

    items.sort(key=lambda pair: pair[0], reverse=True)
    return [item for _, item in items]


@router.post("", response_model=DmThreadPublic, status_code=status.HTTP_201_CREATED)
async def create_or_get_dm(
    payload: CreateDmRequest,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmThreadPublic:
    """Idempotently create or fetch a 1:1 local E2EE DM thread."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    check_rate_limit(
        request,
        "dm_create",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.peer_user_id is None and payload.peer_handle is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Either peer_user_id or peer_handle is required",
        )

    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    peer: User | None = None

    if payload.peer_handle is not None:
        username, domain, _ = parse_canonical_handle(payload.peer_handle, local_domain)
        if domain != local_domain:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="federated_dms_not_enabled",
            )
        peer = (
            await db.execute(select(User).where(User.username == username))
        ).scalar_one_or_none()
        if peer is None or peer.status != "active" or peer.is_banned:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )
        if payload.peer_user_id is not None and peer.id != payload.peer_user_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="peer_user_id and peer_handle do not refer to the same user",
            )
    else:
        assert payload.peer_user_id is not None
        peer = await db.get(User, payload.peer_user_id)
        if peer is None or peer.status != "active" or peer.is_banned:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )

    if peer.id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot create a DM thread with yourself",
        )
    if peer.is_bot:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot create a DM thread with a bot account",
        )
    if await is_pair_blocked(db, auth.user.id, peer.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unable to interact with this user",
        )

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    pair_key = make_dm_pair_key(auth.user.id, peer.id)

    existing = (
        await db.execute(select(DmThread).where(DmThread.pair_key == pair_key))
    ).scalar_one_or_none()
    if existing is not None:
        response.status_code = status.HTTP_200_OK
        return await _load_dm_summary_for_user(db, existing.id, auth.user.id, ws_hub)

    caller = await db.get(User, auth.user.id)
    assert caller is not None
    caller_handle = format_handle(caller.username, caller.home_domain)
    peer_handle = format_handle(peer.username, peer.home_domain)
    dm_id = uuid4()
    short = pair_key.replace(":", "")[:12]

    channel = Channel(
        id=dm_id,
        name=f"dm-{short}",
        type="dm",
        position=0,
        is_private=True,
        federation_access="local_only",
        current_key_epoch=1,
        max_occupants=2,
    )
    dm_thread = DmThread(id=dm_id, pair_key=pair_key)
    newly_created = True
    try:
        db.add(channel)
        await db.flush()
        db.add(ChannelMember(channel_id=dm_id, user_id=caller.id))
        db.add(ChannelMember(channel_id=dm_id, user_id=peer.id))
        db.add(dm_thread)
        await db.flush()
        db.add(DmParticipant(dm_thread_id=dm_id, user_id=caller.id, peer_handle=peer_handle))
        db.add(DmParticipant(dm_thread_id=dm_id, user_id=peer.id, peer_handle=caller_handle))
        await db.commit()
    except IntegrityError:
        await db.rollback()
        existing = (
            await db.execute(select(DmThread).where(DmThread.pair_key == pair_key))
        ).scalar_one_or_none()
        if existing is None:
            raise
        dm_id = existing.id
        newly_created = False
        response.status_code = status.HTTP_200_OK

    caller_summary = await _load_dm_summary_for_user(db, dm_id, caller.id, ws_hub)
    peer_summary = (
        await _load_dm_summary_for_user(db, dm_id, peer.id, ws_hub)
        if newly_created
        else None
    )
    await db.close()

    if newly_created and ws_hub is not None and peer_summary is not None:
        await ws_hub.send_to_user(
            caller.id, "dm_thread_created", caller_summary.model_dump(mode="json")
        )
        await ws_hub.send_to_user(
            peer.id, "dm_thread_created", peer_summary.model_dump(mode="json")
        )
    return caller_summary


@router.get("/{dm_id}/keys", response_model=list[ChannelDeviceKeyPublic])
async def get_dm_keys(
    dm_id: UUID,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ChannelDeviceKeyPublic]:
    """Return active PQ device keys for the 2 DM participants (strictly no admin override)."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    channel = await db.get(Channel, dm_id)
    if channel is None or channel.type != "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM thread not found",
        )
    dm_part = await db.get(DmParticipant, (dm_id, auth.user.id))
    ch_member = await db.get(ChannelMember, (dm_id, auth.user.id))
    if dm_part is None or ch_member is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant in this DM thread",
        )

    rows = (
        await db.execute(
            select(UserIdentityKey, User.username, User.is_bot)
            .join(User, User.id == UserIdentityKey.user_id)
            .join(DmParticipant, DmParticipant.user_id == User.id)
            .where(
                DmParticipant.dm_thread_id == dm_id,
                User.is_banned.is_(False),
                User.status == "active",
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(User.username.asc(), UserIdentityKey.created_at.asc())
        )
    ).all()
    return [
        ChannelDeviceKeyPublic(
            user_id=key.user_id,
            username=username,
            device_id=key.device_id,
            ik_sig_pub=b64_encode(key.ik_sig_pub),
            dk_kem_pub=b64_encode(key.dk_kem_pub),
            device_self_sig=b64_encode(key.device_self_sig),
            fingerprint_sha384=key.fingerprint_sha384,
            is_bot=bool(is_bot),
        )
        for key, username, is_bot in rows
    ]

"""Zero-plaintext 1:1 and Group Direct Message thread endpoints (Phase 5.1 + Phase 6).

DM channels are strictly private ``Channel(type='dm', is_private=True)`` rows
accessible ONLY to current participants (no admin override anywhere).
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    ChannelMember,
    ChannelReadState,
    DmParticipant,
    DmThread,
    FederatedDmLease,
    FederatedPeer,
    Friendship,
    Message,
    ServerSettings,
    User,
    UserIdentityKey,
    effective_username,
    format_user_handle,
)
from campfire_server.federation.crypto import (
    make_federated_dm_id,
    make_federated_dm_pair_key,
)
from campfire_server.federation.service import (
    check_dm_domain_allowed,
    fetch_and_sync_remote_user,
)
from campfire_server.pqc import AES256GCM_NONCE_LEN, AES256GCM_TAG_LEN
from campfire_server.routers.friends import (
    format_handle,
    is_pair_blocked,
    parse_canonical_handle,
)
from campfire_server.routers.read_states import compute_unread_count
from campfire_server.routers.schemas import ChannelDeviceKeyPublic
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/dms", tags=["dms"])

_MAX_GROUP_DM_MEMBERS = 16
_MAX_GROUP_NAME_CIPHERTEXT_BYTES = 1024


def make_dm_pair_key(user_a_id: UUID, user_b_id: UUID) -> str:
    """Return canonical order-independent DM pair key ``<low_uuid>:<high_uuid>``."""
    a, b = sorted((str(user_a_id).lower(), str(user_b_id).lower()))
    return f"{a}:{b}"


class CreateDmRequest(BaseModel):
    """Idempotent DM creation payload accepting ``peer_user_id`` or ``peer_handle``."""

    model_config = ConfigDict(extra="forbid")

    peer_user_id: UUID | None = None
    peer_handle: str | None = None
    intro_token: str | None = Field(default=None, max_length=256)


class CreateGroupDmRequest(BaseModel):
    """Zero-plaintext E2EE Group DM creation payload (3..16 total members)."""

    model_config = ConfigDict(extra="forbid")

    member_user_ids: Annotated[list[UUID], Field(min_length=2, max_length=15)]
    name_ciphertext_b64: str | None = None
    name_nonce_b64: str | None = None


class AddGroupDmMemberRequest(BaseModel):
    """Add a local active non-bot member to an existing E2EE Group DM."""

    model_config = ConfigDict(extra="forbid")

    user_id: UUID


class UpdateGroupDmRequest(BaseModel):
    """Update encrypted group DM name (owner only)."""

    model_config = ConfigDict(extra="forbid")

    name_ciphertext_b64: str | None = None
    name_nonce_b64: str | None = None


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
    """DM thread summary enriched with peer/participants, epoch, and caller read state."""

    dm_id: UUID
    channel_id: UUID
    is_group: bool = False
    owner_id: UUID | None = None
    name_ciphertext_b64: str | None = None
    name_nonce_b64: str | None = None
    peer: DmPeerSummary | None = None
    participants: list[DmPeerSummary] = Field(default_factory=list)
    current_key_epoch: int
    disappearing_ttl_seconds: int | None = None
    retention_mode: str = "archive"
    unread_count: int = 0
    muted: bool = False
    last_message_at: datetime | None = None
    peer_trust_tier: Literal["local", "peered", "constellation", "lease", "open"] = "local"
    is_peered_domain: bool = True


async def _resolve_dm_trust_info(
    db: AsyncSession,
    caller_id: UUID,
    peer_user: User | None,
    *,
    is_group: bool,
    peered_domains_cache: set[str] | None = None,
    active_leases_cache: set[str] | None = None,
    policy_cache: str | None = None,
    allow_cc_dms_cache: bool | None = None,
) -> tuple[Literal["local", "peered", "constellation", "lease", "open"], bool]:
    if is_group or peer_user is None or not peer_user.is_remote:
        return "local", True
    dom = peer_user.home_domain.strip().lower()
    if peered_domains_cache is not None:
        if dom in peered_domains_cache:
            return "peered", True
    else:
        fp = await db.get(FederatedPeer, dom)
        if fp is not None and fp.status == "peered":
            return "peered", True
    if policy_cache is None or allow_cc_dms_cache is None:
        s_cfg = await db.get(ServerSettings, 1)
        policy = (
            policy_cache
            if policy_cache is not None
            else (s_cfg.dm_federation_policy if s_cfg is not None else "peered_only").lower()
        )
        allow_cc = (
            allow_cc_dms_cache
            if allow_cc_dms_cache is not None
            else bool(s_cfg is not None and s_cfg.allow_contact_card_dms)
        )
    else:
        policy = policy_cache
        allow_cc = allow_cc_dms_cache
    handle = format_user_handle(peer_user).strip().lower()
    has_lease = False
    if policy != "local_only":
        if active_leases_cache is not None:
            has_lease = handle in active_leases_cache
        else:
            now_dt = datetime.now(UTC)
            lease_id = (
                await db.execute(
                    select(FederatedDmLease.id)
                    .where(
                        FederatedDmLease.local_user_id == caller_id,
                        FederatedDmLease.peer_handle == handle,
                        or_(
                            FederatedDmLease.expires_at.is_(None),
                            FederatedDmLease.expires_at > now_dt,
                        ),
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
            has_lease = lease_id is not None
    # Mark unused parameter cleanly for linters.
    _ = allow_cc
    # Lease precedence: report exact pair-scoped lease tier before policy fallback.
    if has_lease:
        return "lease", False
    if policy == "constellation":
        return "constellation", False
    return "open", False


def _decode_optional_group_name(
    name_ct_b64: str | None,
    name_nonce_b64: str | None,
) -> tuple[bytes | None, bytes | None]:
    if name_ct_b64 is None and name_nonce_b64 is None:
        return None, None
    if name_ct_b64 is None or name_nonce_b64 is None:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="name_ciphertext_b64 and name_nonce_b64 must both be provided or both omitted",
        )
    name_ct = decode_b64_bytes(
        name_ct_b64,
        field_name="name_ciphertext_b64",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_GROUP_NAME_CIPHERTEXT_BYTES,
    )
    name_nonce = decode_b64_bytes(
        name_nonce_b64,
        field_name="name_nonce_b64",
        exact_len=AES256GCM_NONCE_LEN,
    )
    return name_ct, name_nonce


def _build_dm_peer(peer: User, ws_hub: AppWsHub | None, *, hide_presence: bool) -> DmPeerSummary:
    has_avatar = bool(peer.avatar_sha256)
    presence: str | None = None
    if not hide_presence and peer.status == "active" and not peer.is_banned:
        presence = ws_hub.get_presence(peer.id) if ws_hub is not None else "offline"
    return DmPeerSummary(
        id=peer.id,
        username=effective_username(peer),
        handle=format_user_handle(peer),
        display_name=peer.display_name,
        has_avatar=has_avatar,
        avatar_sha256=peer.avatar_sha256 if has_avatar else None,
        presence=presence if not peer.is_remote else None,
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


async def _any_pair_blocked(db: AsyncSession, user_ids: list[UUID]) -> bool:
    """Return ``True`` if any distinct pair inside ``user_ids`` has a block edge."""
    if len(user_ids) < 2:
        return False
    row = (
        await db.execute(
            select(Friendship.id)
            .where(
                Friendship.status == "blocked",
                Friendship.user_id.in_(user_ids),
                Friendship.peer_user_id.in_(user_ids),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    return row is not None


async def _load_dm_summaries_for_users(
    db: AsyncSession,
    dm_id: UUID,
    user_ids: Sequence[UUID],
    ws_hub: AppWsHub | None,
) -> dict[UUID, DmThreadPublic]:
    """Load ``DmThreadPublic`` summaries for multiple users in a constant number of SQL queries."""
    target_ids = list(dict.fromkeys(user_ids))
    if not target_ids:
        return {}

    channel = await db.get(Channel, dm_id)
    dm_thread = await db.get(DmThread, dm_id)
    assert channel is not None and dm_thread is not None

    member_users = (
        await db.execute(
            select(User)
            .join(DmParticipant, DmParticipant.user_id == User.id)
            .where(DmParticipant.dm_thread_id == dm_id)
            .order_by(DmParticipant.joined_at.asc(), DmParticipant.user_id.asc())
        )
    ).scalars().all()

    all_involved_ids = list(dict.fromkeys([*target_ids, *(u.id for u in member_users)]))
    blocked_by_user: dict[UUID, set[UUID]] = {uid: set() for uid in all_involved_ids}
    if len(all_involved_ids) >= 2:
        block_rows = (
            await db.execute(
                select(Friendship.user_id, Friendship.peer_user_id).where(
                    Friendship.status == "blocked",
                    Friendship.user_id.in_(all_involved_ids),
                    Friendship.peer_user_id.in_(all_involved_ids),
                )
            )
        ).all()
        for uid, pid in block_rows:
            if pid is None:
                continue
            blocked_by_user.setdefault(uid, set()).add(pid)
            blocked_by_user.setdefault(pid, set()).add(uid)

    rs_rows = (
        await db.execute(
            select(ChannelReadState).where(
                ChannelReadState.channel_id == dm_id,
                ChannelReadState.user_id.in_(target_ids),
            )
        )
    ).scalars().all()
    rs_by_user = {rs.user_id: rs for rs in rs_rows}

    last_msg_at = (
        await db.execute(
            select(func.max(Message.created_at)).where(
                Message.channel_id == dm_id,
                Message.deleted_at.is_(None),
            )
        )
    ).scalar_one_or_none()

    channel_seq = int(channel.last_message_seq)
    current_epoch = int(channel.current_key_epoch)
    disappearing_ttl_seconds = (
        channel.disappearing_ttl_seconds
        if channel.disappearing_ttl_seconds is not None
        else dm_thread.disappearing_ttl_seconds
    )
    retention_mode = dm_thread.retention_mode or "archive"
    is_group = bool(dm_thread.is_group)
    owner_id = dm_thread.owner_id
    name_ct_b64 = (
        b64_encode(dm_thread.name_ciphertext) if dm_thread.name_ciphertext is not None else None
    )
    name_nonce_b64 = (
        b64_encode(dm_thread.name_nonce) if dm_thread.name_nonce is not None else None
    )

    summaries: dict[UUID, DmThreadPublic] = {}
    for uid in target_ids:
        blocked_ids = blocked_by_user.get(uid, set())
        participants = [
            _build_dm_peer(u, ws_hub, hide_presence=(u.id in blocked_ids)) for u in member_users
        ]
        other_users = [u for u in member_users if u.id != uid]
        peer_summary: DmPeerSummary | None = None
        trust_tier: Literal["local", "peered", "constellation", "lease", "open"] = "local"
        is_peered_dom = True
        if not is_group and other_users:
            peer_summary = _build_dm_peer(
                other_users[0],
                ws_hub,
                hide_presence=(other_users[0].id in blocked_ids),
            )
            trust_tier, is_peered_dom = await _resolve_dm_trust_info(
                db, uid, other_users[0], is_group=False
            )
        rs = rs_by_user.get(uid)
        summaries[uid] = DmThreadPublic(
            dm_id=dm_id,
            channel_id=dm_id,
            is_group=is_group,
            owner_id=owner_id,
            name_ciphertext_b64=name_ct_b64,
            name_nonce_b64=name_nonce_b64,
            peer=peer_summary,
            participants=participants,
            current_key_epoch=current_epoch,
            disappearing_ttl_seconds=disappearing_ttl_seconds,
            retention_mode=retention_mode,
            unread_count=compute_unread_count(channel_seq, rs),
            muted=rs.muted if rs is not None else False,
            last_message_at=last_msg_at,
            peer_trust_tier=trust_tier,
            is_peered_domain=is_peered_dom,
        )
    return summaries


async def _load_dm_summary_for_user(
    db: AsyncSession,
    dm_id: UUID,
    caller_id: UUID,
    ws_hub: AppWsHub | None,
) -> DmThreadPublic:
    summaries = await _load_dm_summaries_for_users(db, dm_id, [caller_id], ws_hub)
    return summaries[caller_id]


@router.get("", response_model=list[DmThreadPublic])
async def list_dms(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[DmThreadPublic]:
    """List the caller's active 1:1 and Group DM threads (hides blocked peer presence)."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    ensure_not_guest(auth, "Guests cannot use direct message endpoints")
    rows = (
        await db.execute(
            select(
                DmThread.id,
                DmThread.is_group,
                DmThread.owner_id,
                DmThread.name_ciphertext,
                DmThread.name_nonce,
                Channel.current_key_epoch,
                Channel.last_message_seq,
                Channel.created_at,
                Channel.disappearing_ttl_seconds,
                DmThread.disappearing_ttl_seconds,
                DmThread.retention_mode,
            )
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
    meta_by_dm = {r[0]: r for r in rows}

    part_rows = (
        await db.execute(
            select(DmParticipant.dm_thread_id, User)
            .join(User, User.id == DmParticipant.user_id)
            .where(DmParticipant.dm_thread_id.in_(dm_ids))
            .order_by(DmParticipant.joined_at.asc(), DmParticipant.user_id.asc())
        )
    ).all()
    members_by_dm: dict[UUID, list[User]] = {dm_id: [] for dm_id in dm_ids}
    all_other_ids: set[UUID] = set()
    for dm_id, user in part_rows:
        members_by_dm.setdefault(dm_id, []).append(user)
        if user.id != auth.user.id:
            all_other_ids.add(user.id)

    blocked_ids = await _load_blocked_peer_ids(db, auth.user.id, list(all_other_ids))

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
    # Batch-prefetch peering, active leases & DM policy once to eliminate N+1 queries.
    remote_domains = {
        u.home_domain.strip().lower()
        for users in members_by_dm.values()
        for u in users
        if u.is_remote and u.id != auth.user.id
    }
    peered_domains_cache: set[str] = set()
    active_leases_cache: set[str] = set()
    policy_cache = "peered_only"
    allow_cc_dms_cache = False
    if remote_domains:
        peered_rows = (
            await db.execute(
                select(FederatedPeer.domain).where(
                    FederatedPeer.domain.in_(remote_domains),
                    FederatedPeer.status == "peered",
                )
            )
        ).scalars().all()
        peered_domains_cache = {str(d).strip().lower() for d in peered_rows}
        now_dt = datetime.now(UTC)
        lease_rows = (
            await db.execute(
                select(FederatedDmLease.peer_handle).where(
                    FederatedDmLease.local_user_id == auth.user.id,
                    or_(
                        FederatedDmLease.expires_at.is_(None),
                        FederatedDmLease.expires_at > now_dt,
                    ),
                )
            )
        ).scalars().all()
        active_leases_cache = {str(h).strip().lower() for h in lease_rows}
        s_cfg_row = await db.get(ServerSettings, 1)
        if s_cfg_row is not None:
            if s_cfg_row.dm_federation_policy:
                policy_cache = s_cfg_row.dm_federation_policy.strip().lower()
            allow_cc_dms_cache = bool(s_cfg_row.allow_contact_card_dms)
    items: list[tuple[datetime, DmThreadPublic]] = []
    for dm_id in dm_ids:
        (
            _,
            is_group,
            owner_id,
            name_ct,
            name_nonce,
            epoch,
            last_seq,
            created_at,
            ch_ttl,
            dm_ttl,
            dm_retention_mode,
        ) = meta_by_dm[dm_id]
        member_users = members_by_dm.get(dm_id, [])
        other_users = [u for u in member_users if u.id != auth.user.id]
        if not is_group and not other_users:
            continue
        participants = [
            _build_dm_peer(u, ws_hub, hide_presence=(u.id in blocked_ids)) for u in member_users
        ]
        peer_summary = (
            _build_dm_peer(
                other_users[0], ws_hub, hide_presence=(other_users[0].id in blocked_ids)
            )
            if (not is_group and other_users)
            else None
        )
        rs = rs_by_dm.get(dm_id)
        last_msg_at = last_msg_by_dm.get(dm_id)
        trust_tier, is_peered_dom = await _resolve_dm_trust_info(
            db,
            auth.user.id,
            other_users[0] if (not is_group and other_users) else None,
            is_group=bool(is_group),
            peered_domains_cache=peered_domains_cache,
            active_leases_cache=active_leases_cache,
            policy_cache=policy_cache,
            allow_cc_dms_cache=allow_cc_dms_cache,
        )
        item = DmThreadPublic(
            dm_id=dm_id,
            channel_id=dm_id,
            is_group=bool(is_group),
            owner_id=owner_id,
            name_ciphertext_b64=b64_encode(name_ct) if name_ct is not None else None,
            name_nonce_b64=b64_encode(name_nonce) if name_nonce is not None else None,
            peer=peer_summary,
            participants=participants,
            current_key_epoch=int(epoch),
            disappearing_ttl_seconds=ch_ttl if ch_ttl is not None else dm_ttl,
            retention_mode=dm_retention_mode or "archive",
            unread_count=compute_unread_count(int(last_seq), rs),
            muted=rs.muted if rs is not None else False,
            last_message_at=last_msg_at,
            peer_trust_tier=trust_tier,
            is_peered_domain=is_peered_dom,
        )
        sort_key = last_msg_at or created_at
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
    ensure_not_guest(auth, "Guests cannot use direct message endpoints")
    await acheck_rate_limit(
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
        username, domain, peer_handle_norm = parse_canonical_handle(
            payload.peer_handle, local_domain
        )
        if domain != local_domain:
            allowed, deny_reason = await check_dm_domain_allowed(
                db,
                domain,
                local_user_id=auth.user.id,
                peer_handle=peer_handle_norm,
            )
            if not allowed:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=deny_reason or "federated_dms_disabled",
                )
            peer, _ = await fetch_and_sync_remote_user(
                request,
                db,
                remote_username=username,
                remote_domain=domain,
            )
            if payload.peer_user_id is not None and peer.id != payload.peer_user_id:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="peer_user_id and peer_handle do not refer to the same user",
                )
        else:
            peer = (
                await db.execute(
                    select(User).where(User.username == username, User.is_remote.is_(False))
                )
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

    if not peer.is_remote:
        dm_friend_edge = (
            await db.execute(
                select(Friendship).where(
                    Friendship.user_id == auth.user.id,
                    Friendship.peer_user_id == peer.id,
                    Friendship.status == "accepted",
                )
            )
        ).scalar_one_or_none()
        from campfire_server.routers.portals_party import check_inbound_reachability

        reach_ok, reach_reason = await check_inbound_reachability(
            db,
            peer,
            caller_is_remote=False,
            caller_is_peered=True,
            already_friends=dm_friend_edge is not None,
            intro_token=payload.intro_token,
        )
        if not reach_ok:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=reach_reason or "reachability_denied",
            )

    is_federated_dm = bool(peer.is_remote)
    if is_federated_dm:
        allowed, deny_reason = await check_dm_domain_allowed(
            db,
            peer.home_domain,
            local_user_id=auth.user.id,
            peer_handle=format_user_handle(peer),
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=deny_reason or "federated_dms_disabled",
            )
        # Anti-spam gate: require accepted friendship or existing pending edge.
        peer_canonical = format_user_handle(peer)
        friend_edge = (
            await db.execute(
                select(Friendship).where(
                    Friendship.user_id == auth.user.id,
                    Friendship.peer_handle == peer_canonical,
                )
            )
        ).scalar_one_or_none()
        if friend_edge is None or friend_edge.status != "accepted":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="friend_acceptance_required",
            )

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    caller = await db.get(User, auth.user.id)
    assert caller is not None
    caller_handle = format_handle(caller.username, caller.home_domain)
    peer_handle = format_user_handle(peer)
    if is_federated_dm:
        pair_key = make_federated_dm_pair_key(caller_handle, peer_handle)
        dm_id = make_federated_dm_id(caller_handle, peer_handle)
    else:
        pair_key = make_dm_pair_key(auth.user.id, peer.id)
        dm_id = uuid4()

    existing = (
        await db.execute(select(DmThread).where(DmThread.pair_key == pair_key))
    ).scalar_one_or_none()
    if existing is not None:
        response.status_code = status.HTTP_200_OK
        return await _load_dm_summary_for_user(db, existing.id, auth.user.id, ws_hub)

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
    dm_thread = DmThread(id=dm_id, pair_key=pair_key, is_group=False)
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


@router.post("/group", response_model=DmThreadPublic, status_code=status.HTTP_201_CREATED)
async def create_group_dm(
    payload: CreateGroupDmRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmThreadPublic:
    """Create a zero-plaintext E2EE Group DM thread with 3..16 local active members."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    ensure_not_guest(auth, "Guests cannot use direct message endpoints")
    await acheck_rate_limit(
        request,
        "group_dm_create",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    name_ct, name_nonce = _decode_optional_group_name(
        payload.name_ciphertext_b64, payload.name_nonce_b64
    )

    unique_other_ids: list[UUID] = list(dict.fromkeys(payload.member_user_ids))
    if auth.user.id in unique_other_ids:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Caller must not be included in member_user_ids",
        )
    if len(unique_other_ids) < 2 or len(unique_other_ids) > (_MAX_GROUP_DM_MEMBERS - 1):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Group DM requires between 2 and 15 other members (3..16 total)",
        )

    other_users = (
        await db.execute(select(User).where(User.id.in_(unique_other_ids)))
    ).scalars().all()
    if len(other_users) != len(unique_other_ids):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="One or more users were not found",
        )
    for u in other_users:
        if u.status != "active" or u.is_banned:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="One or more users are inactive or banned",
            )
        if u.is_bot:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Cannot add bot accounts to a group DM",
            )
        if u.is_remote:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="federated_group_dms_not_supported",
            )

    all_ids = [auth.user.id, *unique_other_ids]
    if await _any_pair_blocked(db, all_ids):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unable to interact with one or more users",
        )

    dm_id = uuid4()
    short = dm_id.hex[:12]
    channel = Channel(
        id=dm_id,
        name=f"dm-group-{short}",
        type="dm",
        position=0,
        is_private=True,
        federation_access="local_only",
        current_key_epoch=1,
        max_occupants=_MAX_GROUP_DM_MEMBERS,
    )
    dm_thread = DmThread(
        id=dm_id,
        pair_key=None,
        is_group=True,
        owner_id=auth.user.id,
        name_ciphertext=name_ct,
        name_nonce=name_nonce,
    )
    db.add(channel)
    await db.flush()
    db.add(dm_thread)
    await db.flush()
    for uid in all_ids:
        db.add(ChannelMember(channel_id=dm_id, user_id=uid))
        db.add(DmParticipant(dm_thread_id=dm_id, user_id=uid, peer_handle=None))
    await db.commit()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    summaries = await _load_dm_summaries_for_users(db, dm_id, all_ids, ws_hub)
    await db.close()

    if ws_hub is not None:
        for uid, summary in summaries.items():
            await ws_hub.send_to_user(uid, "dm_thread_created", summary.model_dump(mode="json"))
    return summaries[auth.user.id]


@router.post("/{dm_id}/members", response_model=DmThreadPublic)
async def add_group_dm_member(
    dm_id: UUID,
    payload: AddGroupDmMemberRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmThreadPublic:
    """Add a member to an E2EE Group DM (owner only, max 16, triggers CEK rotation)."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    ensure_not_guest(auth, "Guests cannot use direct message endpoints")
    channel = await db.get(Channel, dm_id)
    dm_thread = (
        await db.execute(select(DmThread).where(DmThread.id == dm_id).with_for_update())
    ).scalar_one_or_none()
    if channel is None or channel.type != "dm" or dm_thread is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM thread not found",
        )
    caller_part = await db.get(DmParticipant, (dm_id, auth.user.id))
    if caller_part is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant in this DM thread",
        )
    if not dm_thread.is_group:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot add members to a 1:1 DM thread",
        )
    if dm_thread.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the group DM owner can add members",
        )

    existing_ids = (
        await db.execute(
            select(DmParticipant.user_id).where(DmParticipant.dm_thread_id == dm_id)
        )
    ).scalars().all()
    if payload.user_id in existing_ids:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="User is already a member of this group DM",
        )
    if len(existing_ids) >= _MAX_GROUP_DM_MEMBERS:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Group DM is full (max {_MAX_GROUP_DM_MEMBERS} members)",
        )

    target = await db.get(User, payload.user_id)
    if target is None or target.status != "active" or target.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.is_bot:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot add bot accounts to a group DM",
        )
    if target.is_remote:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="federated_group_dms_not_supported",
        )
    if await _load_blocked_peer_ids(db, payload.user_id, list(existing_ids)):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unable to add user due to a block edge",
        )

    db.add(ChannelMember(channel_id=dm_id, user_id=target.id))
    db.add(DmParticipant(dm_thread_id=dm_id, user_id=target.id, peer_handle=None))
    channel.cek_rotation_pending = True
    current_epoch = int(channel.current_key_epoch)
    await db.commit()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    all_member_ids = [*existing_ids, target.id]
    summaries = await _load_dm_summaries_for_users(db, dm_id, all_member_ids, ws_hub)
    await db.close()

    if ws_hub is not None:
        member_id_strs = {str(uid).lower() for uid in all_member_ids}
        await ws_hub.send_to_user(
            target.id, "dm_thread_created", summaries[target.id].model_dump(mode="json")
        )
        for uid in all_member_ids:
            await ws_hub.send_to_user(
                uid, "dm_members_updated", summaries[uid].model_dump(mode="json")
            )
        await ws_hub.broadcast_channel(
            dm_id,
            member_id_strs,
            "cek_rotation_required",
            {
                "channel_id": str(dm_id),
                "current_epoch": current_epoch,
                "next_epoch": current_epoch + 1,
                "reason": "group_dm_member_added",
                "excluded_user_id": None,
                "excluded_device_id": None,
            },
        )
    return summaries[auth.user.id]


@router.delete(
    "/{dm_id}/members/{target_user_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def remove_group_dm_member(
    dm_id: UUID,
    target_user_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Leave a group DM (self) or kick a member (owner only); transfers ownership if needed."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    ensure_not_guest(auth, "Guests cannot use direct message endpoints")
    channel = await db.get(Channel, dm_id)
    dm_thread = (
        await db.execute(select(DmThread).where(DmThread.id == dm_id).with_for_update())
    ).scalar_one_or_none()
    if channel is None or channel.type != "dm" or dm_thread is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM thread not found",
        )
    caller_part = await db.get(DmParticipant, (dm_id, auth.user.id))
    if caller_part is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant in this DM thread",
        )
    if not dm_thread.is_group:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot remove members from a 1:1 DM thread",
        )
    is_self = target_user_id == auth.user.id
    if not is_self and dm_thread.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the group DM owner can remove other members",
        )

    target_part = await db.get(DmParticipant, (dm_id, target_user_id))
    if target_part is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user is not a member of this group DM",
        )

    await db.execute(
        delete(DmParticipant).where(
            DmParticipant.dm_thread_id == dm_id,
            DmParticipant.user_id == target_user_id,
        )
    )
    await db.execute(
        delete(ChannelMember).where(
            ChannelMember.channel_id == dm_id,
            ChannelMember.user_id == target_user_id,
        )
    )
    await db.flush()

    remaining_ids = (
        await db.execute(
            select(DmParticipant.user_id)
            .where(DmParticipant.dm_thread_id == dm_id)
            .order_by(DmParticipant.joined_at.asc(), DmParticipant.user_id.asc())
        )
    ).scalars().all()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if not remaining_ids:
        await db.delete(channel)
        await db.commit()
        await db.close()
        if ws_hub is not None:
            ws_hub.clear_channel_subscription(target_user_id, dm_id)
            await ws_hub.send_to_user(
                target_user_id,
                "dm_removed",
                {"dm_id": str(dm_id), "channel_id": str(dm_id)},
            )
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    if dm_thread.owner_id == target_user_id:
        dm_thread.owner_id = remaining_ids[0]
    channel.cek_rotation_pending = True
    current_epoch = int(channel.current_key_epoch)
    await db.commit()

    if ws_hub is not None:
        ws_hub.clear_channel_subscription(target_user_id, dm_id)

    summaries = await _load_dm_summaries_for_users(db, dm_id, remaining_ids, ws_hub)
    await db.close()

    dm_calls_mgr = getattr(request.app.state, "dm_calls", None)
    if dm_calls_mgr is not None:
        from campfire_server.rooms.dm_calls import DmCallManager
        from campfire_server.routers.dm_calls import (
            cleanup_ended_dm_call,
            evict_users_from_dm_room,
        )

        updated_call, call_ended = await dm_calls_mgr.remove_user(dm_id, target_user_id)
        if updated_call is not None:
            if call_ended:
                session_factory = getattr(request.app.state, "db_session_factory", None)
                await cleanup_ended_dm_call(
                    request.app.state,
                    session_factory,
                    updated_call,
                    local_user_ids=[target_user_id, *remaining_ids],
                    reason="member_removed",
                    actor_id=auth.user.id,
                    notify_remote=False,
                )
            else:
                await evict_users_from_dm_room(request.app.state, dm_id, [target_user_id])
                if ws_hub is not None:
                    await ws_hub.send_to_user(
                        target_user_id,
                        "dm_call_end",
                        {
                            **DmCallManager.to_public_dict(updated_call),
                            "ended": True,
                            "reason": "member_removed",
                            "actor_id": str(auth.user.id),
                        },
                    )
                    if remaining_ids:
                        await ws_hub.send_to_users(
                            list(remaining_ids),
                            "dm_call_end",
                            {
                                **DmCallManager.to_public_dict(updated_call),
                                "ended": False,
                                "reason": "member_removed",
                                "actor_id": str(auth.user.id),
                            },
                        )

    if ws_hub is not None:
        await ws_hub.send_to_user(
            target_user_id,
            "dm_removed",
            {"dm_id": str(dm_id), "channel_id": str(dm_id)},
        )
        for uid, summary in summaries.items():
            await ws_hub.send_to_user(
                uid, "dm_members_updated", summary.model_dump(mode="json")
            )
        await ws_hub.broadcast_channel(
            dm_id,
            {str(uid).lower() for uid in remaining_ids},
            "cek_rotation_required",
            {
                "channel_id": str(dm_id),
                "current_epoch": current_epoch,
                "next_epoch": current_epoch + 1,
                "reason": "group_dm_member_left" if is_self else "group_dm_member_removed",
                "excluded_user_id": str(target_user_id),
                "excluded_device_id": None,
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.patch("/{dm_id}", response_model=DmThreadPublic)
async def update_group_dm(
    dm_id: UUID,
    payload: UpdateGroupDmRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmThreadPublic:
    """Update encrypted group DM name (owner only)."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    ensure_not_guest(auth, "Guests cannot use direct message endpoints")
    channel = await db.get(Channel, dm_id)
    dm_thread = await db.get(DmThread, dm_id)
    if channel is None or channel.type != "dm" or dm_thread is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM thread not found",
        )
    caller_part = await db.get(DmParticipant, (dm_id, auth.user.id))
    if caller_part is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant in this DM thread",
        )
    if not dm_thread.is_group:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot rename a 1:1 DM thread",
        )
    if dm_thread.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the group DM owner can update this group DM",
        )

    name_ct, name_nonce = _decode_optional_group_name(
        payload.name_ciphertext_b64, payload.name_nonce_b64
    )
    dm_thread.name_ciphertext = name_ct
    dm_thread.name_nonce = name_nonce
    await db.commit()

    member_ids = (
        await db.execute(
            select(DmParticipant.user_id).where(DmParticipant.dm_thread_id == dm_id)
        )
    ).scalars().all()
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    summaries = await _load_dm_summaries_for_users(db, dm_id, member_ids, ws_hub)
    await db.close()

    if ws_hub is not None:
        for uid, summary in summaries.items():
            await ws_hub.send_to_user(
                uid, "dm_members_updated", summary.model_dump(mode="json")
            )
    return summaries[auth.user.id]


@router.get("/{dm_id}/keys", response_model=list[ChannelDeviceKeyPublic])
async def get_dm_keys(
    dm_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ChannelDeviceKeyPublic]:
    """Return active PQ device keys for DM participants (strictly no admin override)."""
    ensure_not_bot(auth, "Bots cannot use direct message endpoints")
    ensure_not_guest(auth, "Guests cannot use direct message endpoints")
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

    # Refresh remote participant device keys via S2S when possible.
    remote_parts = (
        await db.execute(
            select(User)
            .join(DmParticipant, DmParticipant.user_id == User.id)
            .where(
                DmParticipant.dm_thread_id == dm_id,
                User.is_remote.is_(True),
            )
        )
    ).scalars().all()
    for rp in remote_parts:
        try:
            await fetch_and_sync_remote_user(
                request,
                db,
                remote_username=effective_username(rp),
                remote_domain=rp.home_domain,
            )
            await db.commit()
        except HTTPException:
            await db.rollback()

    rows = (
        await db.execute(
            select(UserIdentityKey, User)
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

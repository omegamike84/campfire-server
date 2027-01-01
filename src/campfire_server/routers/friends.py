"""Local friendship & block graph endpoints (Phase 5.1)."""

from __future__ import annotations

import logging
import re
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Body, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    ChannelMember,
    DmParticipant,
    DmThread,
    FederatedDmLease,
    FederatedDomainRule,
    FederatedGuestGrant,
    FederatedPeer,
    FederationSpamSignal,
    Friendship,
    ModerationLog,
    ServerSettings,
    User,
    UserIdentityKey,
    effective_username,
    format_user_handle,
)
from campfire_server.federation.service import (
    check_dm_domain_allowed,
    enqueue_federation_outbox,
    fetch_and_sync_remote_user,
    flush_federation_outbox,
)
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/friends", tags=["friends"])

FriendshipStatus = Literal["pending_in", "pending_out", "accepted", "blocked"]

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$|^[a-z0-9]{2}$")
_DOMAIN_RE = re.compile(r"^[a-z0-9](?:[a-z0-9.-]{0,253}[a-z0-9])?$")
_BLOCKED_GENERIC_DETAIL = "Unable to interact with this user"
logger = logging.getLogger("campfire_server.routers.friends")


def format_handle(username: str, home_domain: str) -> str:
    """Return canonical lowercase ``username@home_domain`` handle."""
    return f"{username.lower()}@{home_domain.lower()}"


def parse_canonical_handle(raw: str, local_domain: str) -> tuple[str, str, str]:
    """Parse ``username`` or ``username@domain`` into ``(username, domain, handle)``.

    Raises HTTP 422 on malformed handles.
    """
    cleaned = raw.strip().lower()
    if not cleaned:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Handle cannot be empty",
        )
    if cleaned.count("@") > 1:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid handle format",
        )
    if "@" in cleaned:
        username, domain = cleaned.split("@", 1)
    else:
        username, domain = cleaned, local_domain.strip().lower()

    if not _USERNAME_RE.fullmatch(username):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid username in handle",
        )
    if not domain or len(domain) > 255 or ".." in domain or not _DOMAIN_RE.fullmatch(domain):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid domain in handle",
        )
    return username, domain, f"{username}@{domain}"


async def is_pair_blocked(db: AsyncSession, user_a_id: UUID, user_b_id: UUID) -> bool:
    """Return ``True`` if either user has blocked the other."""
    row = (
        await db.execute(
            select(Friendship.id)
            .where(
                Friendship.status == "blocked",
                or_(
                    and_(Friendship.user_id == user_a_id, Friendship.peer_user_id == user_b_id),
                    and_(Friendship.user_id == user_b_id, Friendship.peer_user_id == user_a_id),
                ),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    return row is not None


async def ensure_dm_not_blocked(db: AsyncSession, channel: Channel, user_id: UUID) -> None:
    """Raise HTTP 403 when ``channel`` is a 1:1 DM and either participant blocked the other."""
    if channel.type != "dm":
        return
    is_one_to_one = (
        await db.execute(
            select(DmThread.id).where(
                DmThread.id == channel.id,
                DmThread.is_group.is_(False),
            )
        )
    ).scalar_one_or_none()
    if is_one_to_one is None:
        return
    peer_ids = (
        await db.execute(
            select(ChannelMember.user_id).where(
                ChannelMember.channel_id == channel.id,
                ChannelMember.user_id != user_id,
            )
        )
    ).scalars().all()
    for peer_id in peer_ids:
        if await is_pair_blocked(db, user_id, peer_id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=_BLOCKED_GENERIC_DETAIL,
            )


class FriendRequestInput(BaseModel):
    """Strict friend request payload accepting ``username`` or ``username@domain``."""

    model_config = ConfigDict(extra="forbid")

    handle: str
    intro_token: str | None = Field(default=None, max_length=256)


class BlockUserRequest(BaseModel):
    """Optional block payload allowing 1-click spam flagging of remote requests."""

    model_config = ConfigDict(extra="forbid")

    report_spam: bool = False


class FriendshipPublic(BaseModel):
    """Enriched friendship row; ``presence`` is ``None`` for blocked rows and remote peers."""

    id: UUID
    peer_user_id: UUID | None = None
    peer_handle: str
    peer_domain: str
    username: str | None = None
    display_name: str | None = None
    has_avatar: bool = False
    avatar_sha256: str | None = None
    presence: str | None = None
    activity: dict[str, Any] | None = None
    status: FriendshipStatus
    intro_trust_tier: Literal["local", "peered", "contact_card", "constellation", "open"] = "local"
    is_quarantined: bool = False
    issuer_nexus_id: str | None = None
    created_at: datetime
    updated_at: datetime


def _build_friendship_public(
    row: Friendship,
    peer: User | None,
    ws_hub: AppWsHub | None,
) -> FriendshipPublic:
    is_blocked = row.status == "blocked"
    has_avatar = bool(peer and peer.avatar_sha256)
    presence: str | None = None
    activity: dict[str, Any] | None = None
    if (
        not is_blocked
        and peer is not None
        and not peer.is_remote
        and peer.status == "active"
        and not peer.is_banned
    ):
        presence = ws_hub.get_presence(peer.id) if ws_hub is not None else "offline"
        if row.status == "accepted" and ws_hub is not None:
            activity = ws_hub.get_activity_for_viewer(
                peer.id,
                row.user_id,
                is_friend=True,
                is_blocked=False,
            )
    return FriendshipPublic(
        id=row.id,
        peer_user_id=row.peer_user_id,
        peer_handle=row.peer_handle,
        peer_domain=row.peer_domain,
        username=effective_username(peer) if peer is not None else None,
        display_name=peer.display_name if peer is not None else None,
        has_avatar=has_avatar,
        avatar_sha256=peer.avatar_sha256 if (peer is not None and has_avatar) else None,
        presence=presence,
        activity=activity,
        status=row.status,  # type: ignore[arg-type]
        intro_trust_tier=(getattr(row, "intro_trust_tier", None) or "local"),  # type: ignore[arg-type]
        is_quarantined=bool(getattr(row, "is_quarantined", False)),
        issuer_nexus_id=getattr(row, "issuer_nexus_id", None),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _ws_friendship_payload(item: FriendshipPublic) -> dict[str, object]:
    return item.model_dump(mode="json")


@router.get("", response_model=list[FriendshipPublic])
async def list_friends(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[FriendshipPublic]:
    """Return caller's friendship and block rows (never leaks presence on blocked rows)."""
    ensure_not_bot(auth, "Bots cannot use friends endpoints")
    ensure_not_guest(auth, "Guests cannot use friends endpoints")
    rows = (
        await db.execute(
            select(Friendship, User)
            .outerjoin(User, User.id == Friendship.peer_user_id)
            .where(Friendship.user_id == auth.user.id)
            .order_by(Friendship.updated_at.desc(), Friendship.peer_handle.asc())
        )
    ).all()
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    return [_build_friendship_public(row, peer, ws_hub) for row, peer in rows]


@router.post("/request", response_model=FriendshipPublic, status_code=status.HTTP_201_CREATED)
async def send_friend_request(
    payload: FriendRequestInput,
    request: Request,
    response: Response,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> FriendshipPublic:
    """Send a local friend request (or auto-accept if a reverse pending request exists)."""
    ensure_not_bot(auth, "Bots cannot use friends endpoints")
    ensure_not_guest(auth, "Guests cannot use friends endpoints")
    await acheck_rate_limit(
        request,
        "friend_request",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    username, domain, peer_handle = parse_canonical_handle(payload.handle, local_domain)
    if domain != local_domain:
        allowed, deny_reason = await check_dm_domain_allowed(
            db,
            domain,
            local_user_id=auth.user.id,
            peer_handle=peer_handle,
            has_intro_token=bool(payload.intro_token and payload.intro_token.strip()),
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=deny_reason or "federated_friends_not_allowed",
            )
        caller = await db.get(User, auth.user.id)
        assert caller is not None
        caller_handle = format_handle(caller.username, caller.home_domain)
        now = datetime.now(UTC)
        ws_hub = getattr(request.app.state, "ws_hub", None)

        caller_row = (
            await db.execute(
                select(Friendship).where(
                    Friendship.user_id == caller.id,
                    Friendship.peer_handle == peer_handle,
                )
            )
        ).scalar_one_or_none()
        if caller_row is not None and caller_row.status == "blocked":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=_BLOCKED_GENERIC_DETAIL,
            )

        remote_user, _ = await fetch_and_sync_remote_user(
            request,
            db,
            remote_username=username,
            remote_domain=domain,
            intro_token=payload.intro_token,
        )
        if caller_row is not None:
            if caller_row.status == "accepted":
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="Already friends with this user",
                )
            if caller_row.status == "pending_out":
                response.status_code = status.HTTP_200_OK
                return _build_friendship_public(caller_row, remote_user, ws_hub)
            if caller_row.status == "pending_in":
                caller_row.status = "accepted"
                caller_row.peer_user_id = remote_user.id
                caller_row.updated_at = now
                action = "accept"
                response.status_code = status.HTTP_200_OK
                from campfire_server.federation.constellation import upsert_dm_lease

                await upsert_dm_lease(
                    db,
                    caller.id,
                    peer_handle,
                    domain,
                    source="mutual_friend",
                )
            else:
                action = "request"
        else:
            caller_row = Friendship(
                id=uuid4(),
                user_id=caller.id,
                peer_user_id=remote_user.id,
                peer_handle=peer_handle,
                peer_domain=domain,
                status="pending_out",
                created_at=now,
                updated_at=now,
            )
            db.add(caller_row)
            action = "request"

        if action == "request" and payload.intro_token and payload.intro_token.strip():
            s_cfg = await db.get(ServerSettings, 1)
            fp_row = await db.get(FederatedPeer, domain)
            is_peered = fp_row is not None and fp_row.status == "peered"
            from campfire_server.federation.constellation import (
                is_contact_card_intro_allowed,
                upsert_dm_lease,
            )

            if is_contact_card_intro_allowed(s_cfg) and not is_peered:
                await upsert_dm_lease(
                    db,
                    caller.id,
                    peer_handle,
                    domain,
                    source="contact_card",
                )

        caller_keys = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == caller.id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalars().all()
        ob_row = await enqueue_federation_outbox(
            db,
            target_domain=domain,
            endpoint_path="/api/v1/federation/friend-requests",
            payload={
                "action": action,
                "from_user_id": str(caller.id),
                "from_username": caller.username.lower(),
                "from_domain": local_domain,
                "from_display_name": caller.display_name,
                "avatar_sha256": caller.avatar_sha256,
                "to_username": username,
                **({"intro_token": payload.intro_token} if payload.intro_token else {}),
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
            },
        )
        ob_id = ob_row.id
        await db.commit()
        await db.refresh(caller_row)
        caller_pub = _build_friendship_public(caller_row, remote_user, ws_hub)
        caller_id = caller.id
        await db.close()

        if getattr(request.app.state, "db_session_factory", None):
            try:
                await flush_federation_outbox(
                    request.app.state,
                    request.app.state.db_session_factory,
                    only_ids={ob_id},
                )
            except Exception as exc:
                logger.debug(
                    "best-effort federated friend S2S flush deferred",
                    extra={"error": type(exc).__name__},
                )
        if ws_hub is not None:
            await ws_hub.send_to_user(
                caller_id, "friend_updated", _ws_friendship_payload(caller_pub)
            )
        return caller_pub
    if username == auth.user.username.lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot send a friend request to yourself",
        )

    target = (
        await db.execute(
            select(User).where(User.username == username, User.is_remote.is_(False))
        )
    ).scalar_one_or_none()
    if target is None or target.status != "active" or target.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.is_bot:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot send a friend request to a bot account",
        )
    if await is_pair_blocked(db, auth.user.id, target.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_BLOCKED_GENERIC_DETAIL,
        )

    existing_mutual = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == auth.user.id,
                Friendship.peer_handle == peer_handle,
            )
        )
    ).scalar_one_or_none()
    is_already_friends_or_reply = existing_mutual is not None and existing_mutual.status in (
        "accepted",
        "pending_in",
    )
    from campfire_server.routers.portals_party import check_inbound_reachability

    reach_ok, reach_reason = await check_inbound_reachability(
        db,
        target,
        caller_is_remote=False,
        caller_is_peered=True,
        already_friends=is_already_friends_or_reply,
        intro_token=payload.intro_token,
    )
    if not reach_ok:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=reach_reason or "reachability_denied",
        )

    caller = await db.get(User, auth.user.id)
    assert caller is not None
    caller_handle = format_handle(caller.username, caller.home_domain)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    now = datetime.now(UTC)

    caller_row = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == caller.id,
                Friendship.peer_handle == peer_handle,
            )
        )
    ).scalar_one_or_none()
    target_row = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == target.id,
                Friendship.peer_handle == caller_handle,
            )
        )
    ).scalar_one_or_none()

    if caller_row is not None:
        if caller_row.status == "accepted":
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Already friends with this user",
            )
        if caller_row.status == "pending_out":
            response.status_code = status.HTTP_200_OK
            return _build_friendship_public(caller_row, target, ws_hub)
        if caller_row.status == "pending_in":
            # Auto-accept mutual request.
            caller_row.status = "accepted"
            caller_row.is_quarantined = False
            caller_row.peer_user_id = target.id
            caller_row.updated_at = now
            if target_row is None:
                target_row = Friendship(
                    id=uuid4(),
                    user_id=target.id,
                    peer_user_id=caller.id,
                    peer_handle=caller_handle,
                    peer_domain=caller.home_domain.lower(),
                    status="accepted",
                    created_at=now,
                    updated_at=now,
                )
                db.add(target_row)
            else:
                target_row.status = "accepted"
                target_row.peer_user_id = caller.id
                target_row.updated_at = now
            await db.commit()
            await db.refresh(caller_row)
            await db.refresh(target_row)
            caller_pub = _build_friendship_public(caller_row, target, ws_hub)
            target_pub = _build_friendship_public(target_row, caller, ws_hub)
            await db.close()
            if ws_hub is not None:
                await ws_hub.send_to_user(
                    caller.id, "friend_updated", _ws_friendship_payload(caller_pub)
                )
                await ws_hub.send_to_user(
                    target.id, "friend_updated", _ws_friendship_payload(target_pub)
                )
            response.status_code = status.HTTP_200_OK
            return caller_pub

    caller_row = Friendship(
        id=uuid4(),
        user_id=caller.id,
        peer_user_id=target.id,
        peer_handle=peer_handle,
        peer_domain=domain,
        status="pending_out",
        created_at=now,
        updated_at=now,
    )
    db.add(caller_row)
    if target_row is None:
        target_row = Friendship(
            id=uuid4(),
            user_id=target.id,
            peer_user_id=caller.id,
            peer_handle=caller_handle,
            peer_domain=caller.home_domain.lower(),
            status="pending_in",
            created_at=now,
            updated_at=now,
        )
        db.add(target_row)
    else:
        target_row.peer_user_id = caller.id
        target_row.status = "pending_in"
        target_row.updated_at = now

    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Friend request already exists",
        ) from exc

    await db.refresh(caller_row)
    await db.refresh(target_row)
    caller_pub = _build_friendship_public(caller_row, target, ws_hub)
    target_pub = _build_friendship_public(target_row, caller, ws_hub)
    await db.close()

    if ws_hub is not None:
        await ws_hub.send_to_user(
            target.id, "friend_request_received", _ws_friendship_payload(target_pub)
        )
        await ws_hub.send_to_user(
            caller.id, "friend_updated", _ws_friendship_payload(caller_pub)
        )
    return caller_pub


@router.post("/{peer_user_id}/accept", response_model=FriendshipPublic)
async def accept_friend_request(
    peer_user_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> FriendshipPublic:
    """Accept an incoming pending friend request."""
    ensure_not_bot(auth, "Bots cannot use friends endpoints")
    ensure_not_guest(auth, "Guests cannot use friends endpoints")
    await acheck_rate_limit(
        request,
        "friend_accept",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    caller_row = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == auth.user.id,
                Friendship.peer_user_id == peer_user_id,
            )
        )
    ).scalar_one_or_none()
    if caller_row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Friend request not found",
        )
    if caller_row.status != "pending_in":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="No incoming pending friend request from this user",
        )
    if await is_pair_blocked(db, auth.user.id, peer_user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_BLOCKED_GENERIC_DETAIL,
        )

    peer = await db.get(User, peer_user_id)
    if peer is None or peer.status != "active" or peer.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    caller = await db.get(User, auth.user.id)
    assert caller is not None
    caller_handle = format_handle(caller.username, caller.home_domain)
    now = datetime.now(UTC)

    caller_row.status = "accepted"
    caller_row.is_quarantined = False
    caller_row.updated_at = now

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if peer.is_remote:
        from campfire_server.federation.constellation import upsert_dm_lease

        await upsert_dm_lease(
            db,
            caller.id,
            format_user_handle(peer),
            peer.home_domain.lower(),
            source="mutual_friend",
        )
        caller_keys = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == caller.id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalars().all()
        ob_row = await enqueue_federation_outbox(
            db,
            target_domain=peer.home_domain.lower(),
            endpoint_path="/api/v1/federation/friend-requests",
            payload={
                "action": "accept",
                "from_user_id": str(caller.id),
                "from_username": caller.username.lower(),
                "from_domain": caller.home_domain.lower(),
                "from_display_name": caller.display_name,
                "avatar_sha256": caller.avatar_sha256,
                "to_username": effective_username(peer).lower(),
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
            },
        )
        ob_id = ob_row.id
        await db.commit()
        await db.refresh(caller_row)
        caller_pub = _build_friendship_public(caller_row, peer, ws_hub)
        await db.close()
        if getattr(request.app.state, "db_session_factory", None):
            try:
                await flush_federation_outbox(
                    request.app.state,
                    request.app.state.db_session_factory,
                    only_ids={ob_id},
                )
            except Exception as exc:
                logger.debug(
                    "best-effort federated friend S2S flush deferred",
                    extra={"error": type(exc).__name__},
                )
        if ws_hub is not None:
            await ws_hub.send_to_user(
                caller.id, "friend_updated", _ws_friendship_payload(caller_pub)
            )
        return caller_pub

    target_row = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == peer.id,
                Friendship.peer_handle == caller_handle,
            )
        )
    ).scalar_one_or_none()
    if target_row is None:
        target_row = Friendship(
            id=uuid4(),
            user_id=peer.id,
            peer_user_id=caller.id,
            peer_handle=caller_handle,
            peer_domain=caller.home_domain.lower(),
            status="accepted",
            created_at=now,
            updated_at=now,
        )
        db.add(target_row)
    else:
        target_row.peer_user_id = caller.id
        target_row.status = "accepted"
        target_row.updated_at = now

    await db.commit()
    await db.refresh(caller_row)
    await db.refresh(target_row)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    caller_pub = _build_friendship_public(caller_row, peer, ws_hub)
    target_pub = _build_friendship_public(target_row, caller, ws_hub)
    await db.close()

    if ws_hub is not None:
        await ws_hub.send_to_user(
            caller.id, "friend_updated", _ws_friendship_payload(caller_pub)
        )
        await ws_hub.send_to_user(
            peer.id, "friend_updated", _ws_friendship_payload(target_pub)
        )
    return caller_pub


@router.delete("/{peer_user_id}", status_code=status.HTTP_204_NO_CONTENT)
async def remove_friend(
    peer_user_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Remove a pending or accepted friendship without ever deleting the other user's block."""
    ensure_not_bot(auth, "Bots cannot use friends endpoints")
    ensure_not_guest(auth, "Guests cannot use friends endpoints")
    await acheck_rate_limit(
        request,
        "friend_remove",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    peer_user = await db.get(User, peer_user_id)
    caller_del = await db.execute(
        delete(Friendship).where(
            Friendship.user_id == auth.user.id,
            Friendship.peer_user_id == peer_user_id,
            Friendship.status != "blocked",
        )
    )
    target_del = await db.execute(
        delete(Friendship).where(
            Friendship.user_id == peer_user_id,
            Friendship.peer_user_id == auth.user.id,
            Friendship.status != "blocked",
        )
    )
    caller_removed = (caller_del.rowcount or 0) > 0
    target_removed = (target_del.rowcount or 0) > 0
    if not caller_removed:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Friendship not found",
        )

    ob_id: UUID | None = None
    if peer_user is not None and peer_user.is_remote:
        await db.execute(
            delete(FederatedDmLease).where(
                FederatedDmLease.local_user_id == auth.user.id,
                FederatedDmLease.peer_handle == format_user_handle(peer_user).strip().lower(),
            )
        )
        ob_row = await enqueue_federation_outbox(
            db,
            target_domain=peer_user.home_domain.lower(),
            endpoint_path="/api/v1/federation/friend-requests",
            payload={
                "action": "remove",
                "from_username": auth.user.username.lower(),
                "from_domain": auth.user.home_domain.lower(),
                "to_username": effective_username(peer_user).lower(),
            },
        )
        ob_id = ob_row.id

    await db.commit()
    caller_id = auth.user.id
    await db.close()

    if ob_id is not None and getattr(request.app.state, "db_session_factory", None):
        try:
            await flush_federation_outbox(
                request.app.state,
                request.app.state.db_session_factory,
                only_ids={ob_id},
            )
        except Exception as exc:
            logger.debug(
                "best-effort federated friend remove S2S flush deferred",
                extra={"error": type(exc).__name__},
            )

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.send_to_user(
            caller_id,
            "friend_removed",
            {"peer_user_id": str(peer_user_id)},
        )
        if target_removed:
            await ws_hub.send_to_user(
                peer_user_id,
                "friend_removed",
                {"peer_user_id": str(caller_id)},
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/{peer_user_id}/block", response_model=FriendshipPublic)
async def block_user(
    peer_user_id: UUID,
    request: Request,
    payload: BlockUserRequest | None = Body(default=None),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> FriendshipPublic:
    """Block a user (replaces caller's row, deletes target's non-blocked row silently)."""
    ensure_not_bot(auth, "Bots cannot use friends endpoints")
    ensure_not_guest(auth, "Guests cannot use friends endpoints")
    await acheck_rate_limit(
        request,
        "friend_block",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if peer_user_id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot block yourself",
        )
    target = await db.get(User, peer_user_id)
    if target is None or target.status == "deleted":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    target_handle = format_user_handle(target)
    now = datetime.now(UTC)

    caller_row = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == auth.user.id,
                Friendship.peer_handle == target_handle,
            )
        )
    ).scalar_one_or_none()
    prior_issuer_nexus_id: str | None = (
        getattr(caller_row, "issuer_nexus_id", None) if caller_row is not None else None
    )
    if caller_row is None:
        caller_row = Friendship(
            id=uuid4(),
            user_id=auth.user.id,
            peer_user_id=target.id,
            peer_handle=target_handle,
            peer_domain=target.home_domain.lower(),
            status="blocked",
            is_quarantined=False,
            created_at=now,
            updated_at=now,
        )
        db.add(caller_row)
    else:
        caller_row.peer_user_id = target.id
        caller_row.status = "blocked"
        caller_row.is_quarantined = False
        caller_row.updated_at = now

    target_del = await db.execute(
        delete(Friendship).where(
            Friendship.user_id == target.id,
            Friendship.peer_user_id == auth.user.id,
            Friendship.status != "blocked",
        )
    )
    target_had_non_blocked = (target_del.rowcount or 0) > 0
    if target.is_remote:
        await db.execute(
            delete(FederatedDmLease).where(
                FederatedDmLease.local_user_id == auth.user.id,
                FederatedDmLease.peer_handle == target_handle.strip().lower(),
            )
        )

    # Find any 1:1 DM threads shared by caller and blocked target to terminate active calls.
    shared_dm_rows = (
        await db.execute(
            select(Channel)
            .join(DmThread, DmThread.id == Channel.id)
            .join(DmParticipant, DmParticipant.dm_thread_id == DmThread.id)
            .where(
                DmThread.is_group.is_(False),
                DmParticipant.user_id == auth.user.id,
                DmThread.id.in_(
                    select(DmParticipant.dm_thread_id).where(
                        DmParticipant.user_id == target.id
                    )
                ),
            )
        )
    ).scalars().all()
    # Unconditionally revoke FederatedGuestGrant rows on shared 1:1 DMs regardless of call state.
    revoked_grant_pairs: list[tuple[UUID, UUID]] = []
    shared_dm_ids = [dm_ch.id for dm_ch in shared_dm_rows]
    if shared_dm_ids:
        grant_rows = (
            await db.execute(
                select(FederatedGuestGrant.user_id, FederatedGuestGrant.channel_id).where(
                    FederatedGuestGrant.channel_id.in_(shared_dm_ids)
                )
            )
        ).all()
        revoked_grant_pairs = [(uid, cid) for uid, cid in grant_rows]
        if revoked_grant_pairs:
            await db.execute(
                delete(FederatedGuestGrant).where(
                    FederatedGuestGrant.channel_id.in_(shared_dm_ids)
                )
            )

    dm_calls_mgr = getattr(request.app.state, "dm_calls", None)
    blocked_call_rotations: list[tuple[UUID, int, bool, str, str, str]] = []
    if dm_calls_mgr is not None:
        caller_handle = format_user_handle(auth.user)
        for dm_ch in shared_dm_rows:
            if await dm_calls_mgr.aget_call(dm_ch.id) is not None:
                dm_ch.cek_rotation_pending = True
                blocked_call_rotations.append(
                    (
                        dm_ch.id,
                        int(dm_ch.current_key_epoch),
                        bool(target.is_remote),
                        target.home_domain.strip().lower(),
                        caller_handle,
                        effective_username(target).lower(),
                    )
                )

    # Phase 29 (CF-8): 1-click "Block & Flag Spam" signal + local domain circuit breaker.
    breaker_triggered = False
    breaker_purged: list[tuple[UUID, UUID | None]] = []
    admin_ids: list[UUID] = []
    target_domain_norm = target.home_domain.strip().lower()
    if payload is not None and payload.report_spam and target.is_remote:
        from campfire_server.security.server_secrets import encrypt_mod_log_note
        from campfire_server.security.tokens import ensure_utc

        existing_sig = (
            await db.execute(
                select(FederationSpamSignal).where(
                    FederationSpamSignal.origin_domain == target_domain_norm,
                    FederationSpamSignal.reporter_user_id == auth.user.id,
                )
            )
        ).scalar_one_or_none()
        if existing_sig is None:
            db.add(
                FederationSpamSignal(
                    id=uuid4(),
                    origin_domain=target_domain_norm,
                    reporter_user_id=auth.user.id,
                    issuer_nexus_id=prior_issuer_nexus_id,
                    created_at=now,
                )
            )
        else:
            existing_sig.created_at = now
            if not existing_sig.issuer_nexus_id and prior_issuer_nexus_id:
                existing_sig.issuer_nexus_id = prior_issuer_nexus_id
        await db.flush()

        peer_row = await db.get(FederatedPeer, target_domain_norm)
        is_peered = peer_row is not None and peer_row.status == "peered"
        server_cfg = await db.get(ServerSettings, 1)
        threshold = int(
            getattr(server_cfg, "spam_circuit_breaker_unique_users", 3)
            if server_cfg is not None
            and getattr(server_cfg, "spam_circuit_breaker_unique_users", None) is not None
            else 3
        )
        cooldown_days = int(getattr(server_cfg, "spam_circuit_breaker_cooldown_days", 7) or 7)
        if not is_peered and threshold > 0:
            cutoff_24h = now - timedelta(hours=24)
            unique_reporters = int(
                (
                    await db.execute(
                        select(func.count(func.distinct(FederationSpamSignal.reporter_user_id))).where(
                            FederationSpamSignal.origin_domain == target_domain_norm,
                            FederationSpamSignal.created_at >= cutoff_24h,
                        )
                    )
                ).scalar_one()
                or 0
            )
            if unique_reporters >= threshold:
                dom_rule = await db.get(FederatedDomainRule, target_domain_norm)
                skip_rule = False
                if dom_rule is not None:
                    r_exp = getattr(dom_rule, "expires_at", None)
                    r_active = r_exp is None or ensure_utc(r_exp) > now
                    if r_active and (
                        dom_rule.rule == "allow"
                        or (dom_rule.rule == "block" and r_exp is None)
                    ):
                        skip_rule = True
                if not skip_rule:
                    cfg: Settings = request.app.state.settings
                    reason_enc = encrypt_mod_log_note(
                        cfg.secret_key_bytes, "auto_quarantine:spam_threshold"
                    )
                    cooldown_exp = now + timedelta(days=cooldown_days)
                    if dom_rule is None:
                        db.add(
                            FederatedDomainRule(
                                domain=target_domain_norm,
                                rule="block",
                                reason_encrypted=reason_enc,
                                expires_at=cooldown_exp,
                                created_by=None,
                                created_at=now,
                                updated_at=now,
                            )
                        )
                    else:
                        dom_rule.rule = "block"
                        dom_rule.reason_encrypted = reason_enc
                        dom_rule.expires_at = cooldown_exp
                        dom_rule.updated_at = now
                    breaker_triggered = True

                    # Purge remaining quarantined pending_in requests from the offending domain.
                    q_rows = (
                        await db.execute(
                            select(Friendship).where(
                                Friendship.peer_domain == target_domain_norm,
                                Friendship.status == "pending_in",
                                Friendship.is_quarantined.is_(True),
                            )
                        )
                    ).scalars().all()
                    for qr in q_rows:
                        breaker_purged.append((qr.user_id, qr.peer_user_id))
                        await db.delete(qr)

                    db.add(
                        ModerationLog(
                            id=uuid4(),
                            action="federation_spam_circuit_breaker",
                            actor_id=None,
                            target_user_id=None,
                            notes_encrypted=encrypt_mod_log_note(
                                cfg.secret_key_bytes,
                                {
                                    "domain": target_domain_norm,
                                    "unique_reporters_24h": unique_reporters,
                                    "cooldown_days": cooldown_days,
                                    "purged_requests": len(breaker_purged),
                                },
                            ),
                        )
                    )
                    admin_ids = list(
                        (
                            await db.execute(
                                select(User.id).where(
                                    User.role.in_(("owner", "admin")),
                                    User.status == "active",
                                    User.is_banned.is_(False),
                                    User.is_remote.is_(False),
                                )
                            )
                        )
                        .scalars()
                        .all()
                    )

    await db.commit()
    await db.refresh(caller_row)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if breaker_triggered:
        from campfire_server.federation.constellation import invalidate_voucher_sessions

        invalidate_voucher_sessions(request.app.state, domain=target_domain_norm)
    if ws_hub is not None and revoked_grant_pairs:
        for g_uid, g_ch_id in revoked_grant_pairs:
            ws_hub.revoke_guest_channel(g_uid, g_ch_id)
    caller_pub = _build_friendship_public(caller_row, target, ws_hub)
    caller_id = auth.user.id
    target_id = target.id
    target_is_remote = bool(target.is_remote)
    await db.close()

    if blocked_call_rotations and dm_calls_mgr is not None:
        from campfire_server.rooms.dm_calls import DmCallManager
        from campfire_server.routers.dm_calls import cleanup_ended_dm_call

        session_factory = getattr(request.app.state, "db_session_factory", None)
        for dm_id, cur_epoch, is_rem, rem_dom, from_h, to_u in blocked_call_rotations:
            ended_call = await dm_calls_mgr.force_end_call(dm_id)
            if ended_call is not None:
                await cleanup_ended_dm_call(
                    request.app.state,
                    session_factory,
                    ended_call,
                    local_user_ids=[],
                    remote_peer_info=(rem_dom, from_h, to_u) if is_rem else None,
                    reason="ended",
                    s2s_action="end",
                    s2s_reason="ended",
                    actor_id=None,
                    notify_remote=is_rem,
                )
                if ws_hub is not None:
                    base_payload = {
                        **DmCallManager.to_public_dict(ended_call),
                        "ended": True,
                    }
                    await ws_hub.send_to_user(
                        caller_id,
                        "dm_call_end",
                        {**base_payload, "reason": "blocked", "actor_id": str(caller_id)},
                    )
                    if not target_is_remote:
                        await ws_hub.send_to_user(
                            target_id,
                            "dm_call_end",
                            {**base_payload, "reason": "ended", "actor_id": None},
                        )
            if ws_hub is not None:
                await ws_hub.broadcast_channel(
                    dm_id,
                    {str(caller_id).lower()},
                    "cek_rotation_required",
                    {
                        "channel_id": str(dm_id),
                        "current_epoch": cur_epoch,
                        "next_epoch": cur_epoch + 1,
                        "reason": "user_blocked",
                        "excluded_user_id": str(target_id),
                        "excluded_device_id": None,
                    },
                )

    if ws_hub is not None:
        caller_had_target = ws_hub.remove_from_activity_audience(target_id, caller_id)
        target_had_caller = ws_hub.remove_from_activity_audience(caller_id, target_id)
        await ws_hub.send_to_user(
            caller_id, "friend_updated", _ws_friendship_payload(caller_pub)
        )
        if caller_had_target:
            await ws_hub.send_to_user(
                caller_id,
                "activity_updated",
                {"user_id": str(target_id), "activity": None},
            )
        if target_had_caller and not target_is_remote:
            await ws_hub.send_to_user(
                target_id,
                "activity_updated",
                {"user_id": str(caller_id), "activity": None},
            )
        if target_had_non_blocked:
            await ws_hub.send_to_user(
                target_id,
                "friend_removed",
                {"peer_user_id": str(caller_id)},
            )
        if breaker_triggered:
            for q_uid, q_peer_uid in breaker_purged:
                if q_peer_uid is not None:
                    await ws_hub.send_to_user(
                        q_uid,
                        "friend_removed",
                        {"peer_user_id": str(q_peer_uid)},
                    )
            alert_payload = {
                "kind": "spam_circuit_breaker",
                "domain": target_domain_norm,
                "purged_requests": len(breaker_purged),
            }
            for admin_uid in admin_ids:
                await ws_hub.send_to_user(
                    admin_uid,
                    "admin_federation_alert",
                    alert_payload,
                )
    return caller_pub


@router.delete("/{peer_user_id}/block", status_code=status.HTTP_204_NO_CONTENT)
async def unblock_user(
    peer_user_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Remove the caller's block entry for ``peer_user_id``."""
    ensure_not_bot(auth, "Bots cannot use friends endpoints")
    ensure_not_guest(auth, "Guests cannot use friends endpoints")
    await acheck_rate_limit(
        request,
        "friend_unblock",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    del_res = await db.execute(
        delete(Friendship).where(
            Friendship.user_id == auth.user.id,
            Friendship.peer_user_id == peer_user_id,
            Friendship.status == "blocked",
        )
    )
    if (del_res.rowcount or 0) == 0:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Block entry not found",
        )
    await db.commit()
    caller_id = auth.user.id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.send_to_user(
            caller_id,
            "friend_removed",
            {"peer_user_id": str(peer_user_id)},
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

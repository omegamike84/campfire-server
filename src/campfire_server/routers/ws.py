"""Realtime App WebSocket endpoint with strict first-frame JWT authentication.

SECURITY INVARIANT:
- JWT access tokens are NEVER permitted in WebSocket query strings.
- Clients must send ``{"type": "auth", "token": "<access_jwt>"}`` within 5 seconds.
- Unauthenticated, expired, banned, or revoked connections are closed with ``4401``.
"""

from __future__ import annotations

import asyncio
import json
import logging
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import jwt
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from sqlalchemy import or_, select

from campfire_server.config import Settings
from campfire_server.db.models import (
    BotChannelGrant,
    BotToken,
    Channel,
    ChannelMember,
    DmParticipant,
    FederatedGuestGrant,
    Friendship,
    Session,
    User,
    UserIdentityKey,
)
from campfire_server.rooms.livekit_service import build_room_name
from campfire_server.rooms.state import VALID_POSTURES, NotInRoomError
from campfire_server.security.rate_limit import (
    acheck_not_limited,
    acheck_rate_limit,
    arecord_rate_limit_hit,
    get_client_ip,
)
from campfire_server.security.tokens import (
    BOT_TOKEN_PREFIX,
    ensure_utc,
    hash_opaque_token,
    verify_access_token,
)
from campfire_server.ws_hub import (
    VALID_ACTIVITY_VISIBILITIES,
    VALID_PRESENCE_STATES,
    AppWsHub,
    WsConnection,
    WsConnectionLimitError,
)

router = APIRouter(tags=["ws"])

logger = logging.getLogger("campfire_server.routers.ws")

WS_AUTH_TIMEOUT_SECONDS = 5.0
WS_CLOSE_UNAUTHORIZED = 4401
WS_CLOSE_TOO_MANY_CONNECTIONS = 4429
WS_PREAUTH_CONNECT_LIMIT = 60
WS_PREAUTH_CONNECT_WINDOW_SECONDS = 60
WS_PREAUTH_FAILED_LIMIT = 15
WS_PREAUTH_FAILED_WINDOW_SECONDS = 60
WS_MAX_PREAUTH_PER_IP = 20
_FORBIDDEN_QUERY_PARAMS = ("token", "access_token", "jwt", "auth")
_CONTROL_CHARS_RE = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_MAX_ACTIVITY_APP_ID = 2_147_483_647
_MAX_ACTIVITY_TITLE_LEN = 128


_BOT_MAX_WS_SESSION_SECONDS = 24 * 3600


async def _authenticate_token(
    app: object,
    token: str,
) -> tuple[UUID, UUID, str, float, bool, bool, str | None, set[UUID]] | None:
    """Verify an access JWT or ``cfb_`` bot token and confirm active DB state."""
    state = app.state  # type: ignore[attr-defined]
    settings: Settings = state.settings
    cleaned = token.strip()
    session_factory = getattr(state, "db_session_factory", None)
    if session_factory is None:
        return None

    now = datetime.now(UTC)
    if cleaned.startswith(BOT_TOKEN_PREFIX):
        token_hash = hash_opaque_token(cleaned)
        async with session_factory() as db:
            row = (
                await db.execute(
                    select(
                        BotToken.id,
                        BotToken.bot_user_id,
                        BotToken.device_id,
                        BotToken.revoked_at,
                        BotToken.expires_at,
                        User.is_bot,
                        User.is_banned,
                        User.status,
                        UserIdentityKey.id,
                        UserIdentityKey.revoked_at,
                    )
                    .join(User, User.id == BotToken.bot_user_id)
                    .outerjoin(
                        UserIdentityKey,
                        (UserIdentityKey.user_id == User.id)
                        & (UserIdentityKey.device_id == BotToken.device_id),
                    )
                    .where(BotToken.token_hash == token_hash)
                )
            ).first()
            if row is None:
                return None
            (
                bot_token_id,
                user_id,
                device_id,
                tok_revoked_at,
                tok_expires_at,
                is_bot,
                is_banned,
                user_status,
                key_id,
                key_revoked_at,
            ) = row
            if (
                not is_bot
                or is_banned
                or user_status != "active"
                or tok_revoked_at is not None
                or (tok_expires_at is not None and ensure_utc(tok_expires_at) <= now)
                or key_id is None
                or key_revoked_at is not None
            ):
                return None
            granted_rows = (
                await db.execute(
                    select(BotChannelGrant.channel_id).where(
                        BotChannelGrant.bot_user_id == user_id
                    )
                )
            ).scalars().all()
            max_exp_ts = now.timestamp() + _BOT_MAX_WS_SESSION_SECONDS
            exp_ts = (
                min(ensure_utc(tok_expires_at).timestamp(), max_exp_ts)
                if tok_expires_at is not None
                else max_exp_ts
            )
            return (
                user_id,
                device_id,
                f"bot:{bot_token_id}",
                exp_ts,
                True,
                False,
                None,
                set(granted_rows),
            )

    try:
        claims = verify_access_token(
            secret_key_bytes=settings.secret_key_bytes,
            token=cleaned,
        )
        user_id = UUID(str(claims["sub"]))
        device_id = UUID(str(claims["did"]))
        session_id = UUID(str(claims["sid"]))
        jti = str(claims["jti"])
        exp_ts = float(claims["exp"])
        raw_gch = claims.get("gch")
        scoped_channel_id: UUID | None = None
        if raw_gch is not None and str(raw_gch).strip():
            scoped_channel_id = UUID(str(raw_gch))
    except (jwt.PyJWTError, ValueError, KeyError, TypeError):
        return None

    async with session_factory() as db:
        row = (
            await db.execute(
                select(
                    User.is_bot,
                    User.is_remote,
                    User.role,
                    User.home_domain,
                    User.is_banned,
                    User.status,
                    Session.id,
                    Session.revoked_at,
                    Session.expires_at,
                    UserIdentityKey.id,
                    UserIdentityKey.revoked_at,
                )
                .outerjoin(
                    Session,
                    (Session.id == session_id)
                    & (Session.user_id == User.id)
                    & (Session.device_id == device_id),
                )
                .outerjoin(
                    UserIdentityKey,
                    (UserIdentityKey.user_id == User.id)
                    & (UserIdentityKey.device_id == device_id),
                )
                .where(User.id == user_id)
            )
        ).first()
        if row is None:
            return None
        (
            is_bot,
            is_remote,
            user_role,
            user_home_domain,
            is_banned,
            user_status,
            sess_id,
            sess_revoked_at,
            sess_expires_at,
            key_id,
            key_revoked_at,
        ) = row
        if (
            is_bot
            or is_banned
            or user_status != "active"
            or sess_id is None
            or sess_revoked_at is not None
            or sess_expires_at is None
            or ensure_utc(sess_expires_at) <= now
            or key_id is None
            or key_revoked_at is not None
        ):
            return None
        is_guest = bool(is_remote or user_role == "guest")
        guest_grants: set[UUID] = set()
        if is_guest:
            g_stmt = (
                select(FederatedGuestGrant.channel_id)
                .join(Channel, Channel.id == FederatedGuestGrant.channel_id)
                .where(
                    FederatedGuestGrant.user_id == user_id,
                    FederatedGuestGrant.expires_at > now,
                    Channel.current_key_epoch >= FederatedGuestGrant.min_epoch,
                )
            )
            if scoped_channel_id is not None:
                g_stmt = g_stmt.where(FederatedGuestGrant.channel_id == scoped_channel_id)
            g_rows = (await db.execute(g_stmt)).scalars().all()
            guest_grants = set(g_rows)

    return user_id, device_id, jti, exp_ts, False, is_guest, user_home_domain, guest_grants


def _extract_scoped_channel_id(app: object, token: str) -> UUID | None:
    """Return the passport ``gch`` claim from an already-verified JWT, if present."""
    cleaned = token.strip()
    if cleaned.startswith(BOT_TOKEN_PREFIX):
        return None
    settings: Settings = app.state.settings  # type: ignore[attr-defined]
    try:
        claims = verify_access_token(
            secret_key_bytes=settings.secret_key_bytes,
            token=cleaned,
        )
        raw_gch = claims.get("gch")
        if raw_gch is not None and str(raw_gch).strip():
            return UUID(str(raw_gch))
    except (jwt.PyJWTError, ValueError, KeyError, TypeError):
        return None
    return None


async def _authenticate_ws(
    websocket: WebSocket,
) -> tuple[UUID, UUID, str, float, bool, bool, str | None, set[UUID], UUID | None] | None:
    """Wait up to 5s for the first-frame auth message and verify token + session state."""
    try:
        raw_text = await asyncio.wait_for(
            websocket.receive_text(),
            timeout=WS_AUTH_TIMEOUT_SECONDS,
        )
    except (TimeoutError, WebSocketDisconnect, RuntimeError):
        return None

    try:
        msg = json.loads(raw_text)
    except json.JSONDecodeError:
        return None

    if not isinstance(msg, dict) or msg.get("type") != "auth":
        return None

    token = msg.get("token")
    if not isinstance(token, str) or not token.strip():
        return None

    auth_res = await _authenticate_token(websocket.app, token)
    if auth_res is None:
        return None
    scoped_ch_id = _extract_scoped_channel_id(websocket.app, token)
    return (*auth_res, scoped_ch_id)


async def _can_subscribe_channel(
    app: object,
    hub: AppWsHub,
    user_id: UUID,
    channel_id: UUID,
    *,
    is_bot: bool,
    is_guest: bool,
) -> bool:
    """Verify ``user_id`` may subscribe to presence updates for ``channel_id``."""
    session_factory = getattr(app.state, "db_session_factory", None)  # type: ignore[attr-defined]
    if session_factory is None:
        return False
    now = datetime.now(UTC)
    async with session_factory() as db:
        channel = await db.get(Channel, channel_id)
        if channel is None:
            return False
        if is_bot:
            if channel.type == "dm":
                return False
            grant = await db.get(BotChannelGrant, (user_id, channel_id))
            return grant is not None
        if is_guest:
            if not hub.has_guest_channel_grant(user_id, channel_id):
                return False
            g_row = (
                await db.execute(
                    select(FederatedGuestGrant.user_id).where(
                        FederatedGuestGrant.user_id == user_id,
                        FederatedGuestGrant.channel_id == channel_id,
                        FederatedGuestGrant.expires_at > now,
                        FederatedGuestGrant.min_epoch <= channel.current_key_epoch,
                    )
                )
            ).scalar_one_or_none()
            return g_row is not None
        if channel.type == "dm":
            # DmThread.id is a 1:1 PK FK to channels.id; PK is (dm_thread_id, user_id).
            dm_part = await db.get(DmParticipant, (channel_id, user_id))
            return dm_part is not None
        if channel.is_private:
            member = await db.get(ChannelMember, (channel_id, user_id))
            return member is not None
        return True


async def _load_presence_relationships(
    app: object,
    user_id: UUID,
) -> tuple[set[str], set[str]]:
    """Return ``(related_user_ids, blocked_user_ids)`` for scoped presence fanout."""
    session_factory = getattr(app.state, "db_session_factory", None)  # type: ignore[attr-defined]
    if session_factory is None:
        return set(), set()

    related: set[str] = set()
    blocked: set[str] = set()
    async with session_factory() as db:
        friend_rows = (
            await db.execute(
                select(
                    Friendship.user_id,
                    Friendship.peer_user_id,
                    Friendship.status,
                ).where(
                    Friendship.status.in_(("accepted", "blocked")),
                    or_(
                        Friendship.user_id == user_id,
                        Friendship.peer_user_id == user_id,
                    ),
                )
            )
        ).all()
        for uid, pid, f_status in friend_rows:
            other: UUID | None = None
            if uid == user_id and pid is not None:
                other = pid
            elif pid == user_id:
                other = uid
            if other is None:
                continue
            okey = str(other).lower()
            if f_status == "blocked":
                blocked.add(okey)
            elif f_status == "accepted":
                related.add(okey)

        dm_ids_subq = select(DmParticipant.dm_thread_id).where(
            DmParticipant.user_id == user_id
        )
        dm_peers = (
            await db.execute(
                select(DmParticipant.user_id).where(
                    DmParticipant.dm_thread_id.in_(dm_ids_subq),
                    DmParticipant.user_id != user_id,
                )
            )
        ).scalars().all()
        related.update(str(uid).lower() for uid in dm_peers)

        priv_ids_subq = (
            select(ChannelMember.channel_id)
            .join(Channel, Channel.id == ChannelMember.channel_id)
            .where(
                ChannelMember.user_id == user_id,
                Channel.is_private.is_(True),
                Channel.type != "dm",
            )
        )
        priv_peers = (
            await db.execute(
                select(ChannelMember.user_id).where(
                    ChannelMember.channel_id.in_(priv_ids_subq),
                    ChannelMember.user_id != user_id,
                )
            )
        ).scalars().all()
        related.update(str(uid).lower() for uid in priv_peers)

    return related, blocked


async def _broadcast_presence_update(
    app: object,
    hub: AppWsHub,
    user_id: UUID,
    status_val: str,
) -> None:
    if not hub.should_broadcast_presence(user_id, status_val):
        return
    ukey = str(user_id).lower()
    related, blocked = await _load_presence_relationships(app, user_id)

    room_peers: set[str] = set()
    room_state = getattr(app.state, "room_state", None)  # type: ignore[attr-defined]
    if room_state is not None:
        for ch_key in await room_state.aactive_channel_ids_for_user(user_id):
            room_peers.update(await room_state.aoccupant_ids(ch_key))

    channel_peers = hub.channel_peer_user_ids(user_id)

    candidates: set[str] = {ukey}
    candidates.update(related)
    candidates.update(room_peers)
    candidates.update(channel_peers)
    candidates.difference_update(blocked)

    # Never send presence updates to bots; guests only see active room co-occupants.
    candidates.difference_update(hub.bot_user_ids())
    for gkey in hub.guest_user_ids():
        if gkey in candidates and gkey not in room_peers:
            candidates.discard(gkey)

    connected = set(hub.online_user_ids())
    recipients = candidates & connected
    if not recipients:
        return
    await hub.send_to_users(
        recipients,
        "presence_update",
        {"user_id": str(user_id), "status": status_val},
    )


async def _load_activity_relationships(
    app: object,
    user_id: UUID,
) -> tuple[set[str], set[str], set[str]]:
    """Return ``(accepted_friends, related_user_ids, blocked_user_ids)`` for activity fanout."""
    session_factory = getattr(app.state, "db_session_factory", None)  # type: ignore[attr-defined]
    if session_factory is None:
        return set(), set(), set()

    accepted_friends: set[str] = set()
    related: set[str] = set()
    blocked: set[str] = set()
    async with session_factory() as db:
        friend_rows = (
            await db.execute(
                select(
                    Friendship.user_id,
                    Friendship.peer_user_id,
                    Friendship.status,
                ).where(
                    Friendship.status.in_(("accepted", "blocked")),
                    or_(
                        Friendship.user_id == user_id,
                        Friendship.peer_user_id == user_id,
                    ),
                )
            )
        ).all()
        for uid, pid, f_status in friend_rows:
            other: UUID | None = None
            if uid == user_id and pid is not None:
                other = pid
            elif pid == user_id:
                other = uid
            if other is None:
                continue
            okey = str(other).lower()
            if f_status == "blocked":
                blocked.add(okey)
            elif f_status == "accepted":
                accepted_friends.add(okey)
                related.add(okey)

        dm_ids_subq = select(DmParticipant.dm_thread_id).where(
            DmParticipant.user_id == user_id
        )
        dm_peers = (
            await db.execute(
                select(DmParticipant.user_id).where(
                    DmParticipant.dm_thread_id.in_(dm_ids_subq),
                    DmParticipant.user_id != user_id,
                )
            )
        ).scalars().all()
        related.update(str(uid).lower() for uid in dm_peers)

        priv_ids_subq = (
            select(ChannelMember.channel_id)
            .join(Channel, Channel.id == ChannelMember.channel_id)
            .where(
                ChannelMember.user_id == user_id,
                Channel.is_private.is_(True),
                Channel.type != "dm",
            )
        )
        priv_peers = (
            await db.execute(
                select(ChannelMember.user_id).where(
                    ChannelMember.channel_id.in_(priv_ids_subq),
                    ChannelMember.user_id != user_id,
                )
            )
        ).scalars().all()
        related.update(str(uid).lower() for uid in priv_peers)

    return accepted_friends, related, blocked


async def _broadcast_activity_cleared(
    app: object,
    hub: AppWsHub,
    user_id: UUID,
    *,
    prev_audience: set[str] | None = None,
) -> None:
    audience = (
        set(prev_audience) if prev_audience is not None else hub.pop_activity_audience(user_id)
    )
    if not audience:
        return
    _, _, blocked = await _load_activity_relationships(app, user_id)
    targets = set(audience)
    targets.difference_update(blocked)
    targets.difference_update(hub.bot_user_ids())
    connected = set(hub.online_user_ids())
    recipients = targets & connected
    if not recipients:
        return
    await hub.send_to_users(
        recipients,
        "activity_updated",
        {"user_id": str(user_id), "activity": None},
    )


async def _broadcast_activity_update(
    app: object,
    hub: AppWsHub,
    user_id: UUID,
    public_activity: dict[str, Any],
    visibility: str,
) -> None:
    ukey = str(user_id).lower()
    accepted_friends, related, blocked = await _load_activity_relationships(app, user_id)
    prev_audience = hub.get_activity_audience(user_id)

    candidates: set[str] = {ukey}
    if visibility == "friends_only":
        candidates.update(accepted_friends)
        candidates.difference_update(blocked)
        candidates.difference_update(hub.bot_user_ids())
        candidates.difference_update(hub.guest_user_ids())
    else:
        room_peers: set[str] = set()
        room_state = getattr(app.state, "room_state", None)  # type: ignore[attr-defined]
        if room_state is not None:
            for ch_key in await room_state.aactive_channel_ids_for_user(user_id):
                room_peers.update(await room_state.aoccupant_ids(ch_key))
        channel_peers = hub.channel_peer_user_ids(user_id)
        candidates.update(related)
        candidates.update(room_peers)
        candidates.update(channel_peers)
        candidates.difference_update(blocked)
        candidates.difference_update(hub.bot_user_ids())
        for gkey in hub.guest_user_ids():
            if gkey in candidates and gkey not in room_peers:
                candidates.discard(gkey)

    connected = set(hub.online_user_ids())
    new_recipients = candidates & connected
    lost_recipients = (prev_audience - new_recipients) - blocked - hub.bot_user_ids()
    lost_connected = lost_recipients & connected

    hub.set_activity_audience(user_id, candidates)

    if new_recipients:
        await hub.send_to_users(
            new_recipients,
            "activity_updated",
            {"user_id": str(user_id), "activity": public_activity},
        )
    if lost_connected:
        await hub.send_to_users(
            lost_connected,
            "activity_updated",
            {"user_id": str(user_id), "activity": None},
        )


def _validate_activity_payload(raw_activity: Any) -> tuple[dict[str, Any] | None, str | None]:
    if not isinstance(raw_activity, dict):
        return None, "activity must be an object or null"
    raw_title = raw_activity.get("title")
    if not isinstance(raw_title, str):
        return None, "activity.title must be a string"
    clean_title = _CONTROL_CHARS_RE.sub("", raw_title).strip()
    if not (1 <= len(clean_title) <= _MAX_ACTIVITY_TITLE_LEN):
        return None, f"activity.title must be 1..{_MAX_ACTIVITY_TITLE_LEN} characters"
    raw_app_id = raw_activity.get("app_id")
    if isinstance(raw_app_id, bool) or not isinstance(raw_app_id, int):
        return None, "activity.app_id must be an integer"
    if not (1 <= raw_app_id <= _MAX_ACTIVITY_APP_ID):
        return None, f"activity.app_id must be between 1 and {_MAX_ACTIVITY_APP_ID}"
    raw_started_at = raw_activity.get("started_at")
    if raw_started_at is None:
        started_at = datetime.now(UTC).isoformat()
    elif isinstance(raw_started_at, str) and raw_started_at.strip():
        candidate = raw_started_at.strip()
        try:
            parsed_dt = datetime.fromisoformat(candidate.replace("Z", "+00:00"))
        except ValueError:
            return None, "activity.started_at must be a valid ISO-8601 timestamp"
        if parsed_dt.tzinfo is None:
            parsed_dt = parsed_dt.replace(tzinfo=UTC)
        started_at = parsed_dt.isoformat()
    else:
        return None, "activity.started_at must be an ISO-8601 string or null"
    return {"title": clean_title, "app_id": raw_app_id, "started_at": started_at}, None


def _parse_activity_kill_switch_frame(
    raw: str,
    *,
    raw_size: int,
    is_bot: bool,
    is_guest: bool,
    hub: AppWsHub,
    user_id: UUID,
) -> dict[str, Any] | None:
    """Parse ``raw`` only when rate-limited to allow an active user's kill switch through."""
    if is_bot or is_guest or raw_size > 4096 or hub.get_activity(user_id) is None:
        return None
    try:
        parsed = json.loads(raw)
    except json.JSONDecodeError:
        return None
    if (
        isinstance(parsed, dict)
        and parsed.get("type") == "set_activity"
        and "activity" in parsed
        and parsed["activity"] is None
    ):
        return parsed
    return None


@router.websocket("/api/v1/ws")
async def app_websocket(websocket: WebSocket) -> None:
    """Authenticated realtime event channel (ciphertext messages, presence, rooms)."""
    # Reject query-string tokens immediately before accepting the auth session.
    for param in _FORBIDDEN_QUERY_PARAMS:
        if param in websocket.query_params:
            await websocket.accept()
            await websocket.close(
                code=WS_CLOSE_UNAUTHORIZED,
                reason="Query-string tokens are forbidden; send first-frame auth",
            )
            return

    # Per-IP pre-auth rate limits and concurrent pending-socket cap BEFORE accept().
    try:
        await acheck_rate_limit(
            websocket,
            "ws_auth_connect",
            limit=WS_PREAUTH_CONNECT_LIMIT,
            window_seconds=WS_PREAUTH_CONNECT_WINDOW_SECONDS,
        )
        await acheck_not_limited(
            websocket,
            "ws_auth_failed",
            limit=WS_PREAUTH_FAILED_LIMIT,
            window_seconds=WS_PREAUTH_FAILED_WINDOW_SECONDS,
        )
    except HTTPException:
        await websocket.close(code=WS_CLOSE_TOO_MANY_CONNECTIONS, reason="Rate limit exceeded")
        return

    preauth_counts: dict[str, int] | None = getattr(
        websocket.app.state, "ws_preauth_inflight", None
    )
    if preauth_counts is None:
        preauth_counts = {}
        websocket.app.state.ws_preauth_inflight = preauth_counts
    client_ip = get_client_ip(websocket)
    if preauth_counts.get(client_ip, 0) >= WS_MAX_PREAUTH_PER_IP:
        await websocket.close(
            code=WS_CLOSE_TOO_MANY_CONNECTIONS,
            reason="Too many pending connections",
        )
        return

    preauth_counts[client_ip] = preauth_counts.get(client_ip, 0) + 1
    try:
        await websocket.accept()
        auth_result = await _authenticate_ws(websocket)
    finally:
        remaining_preauth = preauth_counts.get(client_ip, 1) - 1
        if remaining_preauth <= 0:
            preauth_counts.pop(client_ip, None)
        else:
            preauth_counts[client_ip] = remaining_preauth

    if auth_result is None:
        await arecord_rate_limit_hit(
            websocket,
            "ws_auth_failed",
            window_seconds=WS_PREAUTH_FAILED_WINDOW_SECONDS,
        )
        try:
            await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Unauthorized")
        except Exception as exc:
            logger.debug(
                "websocket already closed on unauthorized reject",
                extra={"error": type(exc).__name__},
            )
        return

    (
        user_id,
        device_id,
        jti,
        exp_ts,
        is_bot,
        is_guest,
        home_domain,
        granted_channels,
        scoped_channel_id,
    ) = auth_result
    hub: AppWsHub = websocket.app.state.ws_hub
    if is_bot:
        if hasattr(hub, "aset_bot_channels"):
            await hub.aset_bot_channels(user_id, granted_channels)
        else:
            hub.set_bot_channels(user_id, granted_channels)
    if is_guest:
        if hasattr(hub, "aset_guest_channels"):
            await hub.aset_guest_channels(user_id, home_domain or "", granted_channels)
        else:
            hub.set_guest_channels(user_id, home_domain or "", granted_channels)
    conn: WsConnection
    try:
        conn, became_online = hub.register(
            websocket,
            user_id,
            device_id,
            jti,
            is_bot=is_bot,
            is_guest=is_guest,
            home_domain=home_domain,
        )
    except WsConnectionLimitError:
        await websocket.close(
            code=WS_CLOSE_TOO_MANY_CONNECTIONS,
            reason="Too many concurrent connections",
        )
        return

    try:
        hub.enqueue_json(
            conn,
            {
                "type": "auth_ok",
                "user_id": str(user_id),
                "device_id": str(device_id),
                "presence": hub.get_presence(user_id),
            },
        )
        if became_online and not is_guest:
            await _broadcast_presence_update(websocket.app, hub, user_id, "online")

        while True:
            remaining = exp_ts - datetime.now(UTC).timestamp()
            if remaining <= 0:
                await hub.close_connection(conn, drain=True)
                await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Token expired")
                return
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=remaining)
            except TimeoutError:
                await hub.close_connection(conn, drain=True)
                await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Token expired")
                return
            raw_size = len(raw.encode("utf-8"))
            limiter = getattr(websocket.app.state, "rate_limiter", None)
            if limiter is not None:
                try:
                    limiter.check(
                        f"ws_control:{str(user_id).lower()}",
                        limit=30,
                        window_seconds=60,
                    )
                except HTTPException:
                    kill_switch_frame = _parse_activity_kill_switch_frame(
                        raw,
                        raw_size=raw_size,
                        is_bot=is_bot,
                        is_guest=is_guest,
                        hub=hub,
                        user_id=user_id,
                    )
                    if kill_switch_frame is None:
                        hub.enqueue_json(
                            conn,
                            {
                                "type": "error",
                                "code": "rate_limited",
                                "detail": "Rate limit exceeded; please retry shortly",
                            },
                        )
                        continue
                    hub.clear_activity(user_id)
                    await _broadcast_activity_cleared(websocket.app, hub, user_id)
                    continue
            if raw_size > 4096:
                hub.enqueue_json(
                    conn,
                    {
                        "type": "error",
                        "code": "frame_too_large",
                        "detail": "Frame exceeds 4096 bytes",
                    },
                )
                continue
            try:
                parsed = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(parsed, dict):
                continue
            frame = parsed

            frame_type = frame.get("type")
            if frame_type == "ping":
                hub.enqueue_json(
                    conn,
                    {"type": "pong", "ts": datetime.now(UTC).isoformat()},
                )
            elif frame_type == "reauth":
                new_token = frame.get("token")
                reauth_result = (
                    await _authenticate_token(websocket.app, new_token)
                    if isinstance(new_token, str) and new_token.strip()
                    else None
                )
                if (
                    reauth_result is None
                    or reauth_result[0] != user_id
                    or reauth_result[1] != device_id
                ):
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "reauth_failed",
                            "detail": "Re-authentication failed",
                        },
                    )
                    await hub.close_connection(conn, drain=True)
                    await websocket.close(
                        code=WS_CLOSE_UNAUTHORIZED,
                        reason="Re-authentication failed",
                    )
                    return
                (
                    _,
                    _,
                    new_jti,
                    new_exp_ts,
                    reauth_is_bot,
                    reauth_is_guest,
                    reauth_domain,
                    reauth_grants,
                ) = reauth_result
                if reauth_is_bot:
                    if hasattr(hub, "aset_bot_channels"):
                        await hub.aset_bot_channels(user_id, reauth_grants)
                    else:
                        hub.set_bot_channels(user_id, reauth_grants)
                if reauth_is_guest:
                    if hasattr(hub, "aset_guest_channels"):
                        await hub.aset_guest_channels(user_id, reauth_domain or "", reauth_grants)
                    else:
                        hub.set_guest_channels(user_id, reauth_domain or "", reauth_grants)
                scoped_channel_id = _extract_scoped_channel_id(websocket.app, new_token)
                jti = new_jti
                conn.session_jti = new_jti
                exp_ts = new_exp_ts
                hub.enqueue_json(
                    conn,
                    {"type": "reauth_ok", "expires_at": new_exp_ts},
                )
            elif frame_type == "subscribe_channel":
                raw_ch = frame.get("channel_id")
                if raw_ch is None or (isinstance(raw_ch, str) and not raw_ch.strip()):
                    hub.subscribe_channel(conn, None)
                    hub.enqueue_json(conn, {"type": "subscribed", "channel_id": None})
                else:
                    try:
                        sub_cid = UUID(str(raw_ch).strip())
                    except (ValueError, TypeError):
                        hub.enqueue_json(
                            conn,
                            {
                                "type": "error",
                                "code": "forbidden",
                                "detail": "Cannot subscribe to channel",
                            },
                        )
                        continue
                    allowed = await _can_subscribe_channel(
                        websocket.app,
                        hub,
                        user_id,
                        sub_cid,
                        is_bot=is_bot,
                        is_guest=is_guest,
                    )
                    if not allowed:
                        hub.enqueue_json(
                            conn,
                            {
                                "type": "error",
                                "code": "forbidden",
                                "detail": "Cannot subscribe to channel",
                            },
                        )
                        continue
                    hub.subscribe_channel(conn, sub_cid)
                    hub.enqueue_json(
                        conn,
                        {"type": "subscribed", "channel_id": str(sub_cid)},
                    )
            elif frame_type == "presence":
                if is_guest:
                    continue
                status_val = frame.get("status")
                if (
                    isinstance(status_val, str)
                    and status_val in VALID_PRESENCE_STATES
                    and hub.set_presence(user_id, status_val)
                ):
                    await _broadcast_presence_update(websocket.app, hub, user_id, status_val)
            elif frame_type == "set_activity":
                if is_bot or is_guest:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "forbidden",
                            "detail": "Bots and guests cannot set activity",
                        },
                    )
                    continue
                if "activity" in frame and frame["activity"] is None:
                    # Instant kill switch — always permitted even when rate-limited.
                    hub.clear_activity(user_id)
                    await _broadcast_activity_cleared(websocket.app, hub, user_id)
                    continue
                raw_activity = frame.get("activity")
                if limiter is not None:
                    try:
                        limiter.check(
                            f"ws_activity:{str(user_id).lower()}",
                            limit=10,
                            window_seconds=30,
                        )
                    except HTTPException:
                        hub.enqueue_json(
                            conn,
                            {
                                "type": "error",
                                "code": "rate_limited",
                                "detail": (
                                    "Activity update rate limit exceeded; please retry shortly"
                                ),
                            },
                        )
                        continue
                visibility = frame.get("visibility", "friends_only")
                if not isinstance(visibility, str) or visibility not in VALID_ACTIVITY_VISIBILITIES:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "invalid_visibility",
                            "detail": "visibility must be 'friends_only' or 'all_communities'",
                        },
                    )
                    continue
                validated, err_detail = _validate_activity_payload(raw_activity)
                if validated is None:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "invalid_activity",
                            "detail": err_detail or "Invalid activity payload",
                        },
                    )
                    continue
                public_activity = hub.set_activity(user_id, validated, visibility)
                await _broadcast_activity_update(
                    websocket.app,
                    hub,
                    user_id,
                    public_activity,
                    visibility,
                )
            elif frame_type == "set_posture":
                if is_bot:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "forbidden",
                            "detail": "Bots cannot set room postures",
                        },
                    )
                    continue
                raw_ch = frame.get("channel_id")
                posture_val = frame.get("posture")
                if not isinstance(posture_val, str) or posture_val not in VALID_POSTURES:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "invalid_posture",
                            "detail": "posture must be one of: open, listening, heads_down",
                        },
                    )
                    continue
                try:
                    posture_cid = UUID(str(raw_ch).strip())
                except (ValueError, TypeError):
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "invalid_channel_id",
                            "detail": "channel_id must be a valid UUID",
                        },
                    )
                    continue
                room_state = getattr(websocket.app.state, "room_state", None)
                if room_state is None:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "not_in_room",
                            "detail": "Room state unavailable",
                        },
                    )
                    continue
                session_factory = getattr(websocket.app.state, "db_session_factory", None)
                if session_factory is None:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "forbidden",
                            "detail": "Unable to verify channel access",
                        },
                    )
                    continue
                if is_guest and scoped_channel_id is not None and posture_cid != scoped_channel_id:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "forbidden",
                            "detail": "passport_channel_scope_mismatch",
                        },
                    )
                    continue
                member_ids: set[str] | None = None
                now_utc = datetime.now(UTC)
                async with session_factory() as db_sess:
                    ch_row = await db_sess.get(Channel, posture_cid)
                    if ch_row is None:
                        hub.enqueue_json(
                            conn,
                            {
                                "type": "error",
                                "code": "forbidden",
                                "detail": "Channel not found or inaccessible",
                            },
                        )
                        continue
                    if ch_row.type != "campfire":
                        hub.enqueue_json(
                            conn,
                            {
                                "type": "error",
                                "code": "invalid_channel_type",
                                "detail": (
                                    "Presence postures are only supported in campfire channels"
                                ),
                            },
                        )
                        continue
                    if is_guest:
                        if not hub.has_guest_channel_grant(user_id, posture_cid):
                            hub.enqueue_json(
                                conn,
                                {
                                    "type": "error",
                                    "code": "forbidden",
                                    "detail": "Active guest grant required",
                                },
                            )
                            continue
                        g_row = (
                            await db_sess.execute(
                                select(FederatedGuestGrant.user_id).where(
                                    FederatedGuestGrant.user_id == user_id,
                                    FederatedGuestGrant.channel_id == posture_cid,
                                    FederatedGuestGrant.expires_at > now_utc,
                                    FederatedGuestGrant.min_epoch <= ch_row.current_key_epoch,
                                )
                            )
                        ).scalar_one_or_none()
                        if g_row is None:
                            hub.enqueue_json(
                                conn,
                                {
                                    "type": "error",
                                    "code": "forbidden",
                                    "detail": "Active guest grant required",
                                },
                            )
                            continue
                    if ch_row.is_private:
                        member_row = await db_sess.get(ChannelMember, (ch_row.id, user_id))
                        if member_row is None:
                            hub.enqueue_json(
                                conn,
                                {
                                    "type": "error",
                                    "code": "forbidden",
                                    "detail": "Not a member of this channel",
                                },
                            )
                            continue
                        m_rows = (
                            await db_sess.execute(
                                select(ChannelMember.user_id).where(
                                    ChannelMember.channel_id == ch_row.id
                                )
                            )
                        ).scalars().all()
                        member_ids = {str(uid).lower() for uid in m_rows}
                try:
                    updated_posture = await room_state.set_posture(
                        posture_cid, user_id, posture_val
                    )
                except NotInRoomError:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "not_in_room",
                            "detail": "You must join this channel before setting posture",
                        },
                    )
                    continue
                finally:
                    pruned_booth_exits = await room_state.drain_pruned_booth_exits(posture_cid)
                    for exited_booth in pruned_booth_exits:
                        await hub.broadcast_channel(
                            posture_cid,
                            member_ids,
                            "booth_state_changed",
                            exited_booth,
                        )
                lk_service = getattr(websocket.app.state, "livekit_service", None)
                if lk_service is not None:
                    try:
                        await lk_service.update_participant_attributes(
                            build_room_name(posture_cid),
                            str(user_id).lower(),
                            {"posture": updated_posture},
                        )
                    except Exception as exc:
                        logger.warning(
                            "failed updating LiveKit posture attribute over WS",
                            extra={
                                "channel_id": str(posture_cid),
                                "error": type(exc).__name__,
                            },
                        )
                await hub.broadcast_channel(
                    posture_cid,
                    member_ids,
                    "posture_updated",
                    {
                        "channel_id": str(posture_cid),
                        "user_id": str(user_id),
                        "posture": updated_posture,
                    },
                )
    except WebSocketDisconnect:
        pass
    except RuntimeError:
        pass
    finally:
        went_offline = hub.unregister(conn)
        await hub.close_connection(conn, drain=False)
        if went_offline:
            hub.clear_activity(user_id)
            if not is_guest:
                await _broadcast_activity_cleared(websocket.app, hub, user_id)
                await _broadcast_presence_update(websocket.app, hub, user_id, "offline")
            else:
                hub.pop_activity_audience(user_id)

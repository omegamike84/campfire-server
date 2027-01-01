"""DM LiveKit calling, ring/accept/decline/end signaling, P2P file signaling & ICE config.

All endpoints enforce active ``DmParticipant`` membership (zero admin override),
``ensure_not_bot``, ``ensure_not_guest``, and ``ensure_dm_not_blocked`` for 1:1 DMs.
P2P signaling payloads are verified with Hybrid ``Ed25519 + ML-DSA-65`` signatures
and relayed purely ephemerally (never persisted to DB).
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import hashlib
import hmac
import json
import logging
import secrets
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Literal
from urllib.parse import urlsplit, urlunsplit
from uuid import UUID

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Request,
    WebSocket,
    WebSocketDisconnect,
    status,
)
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, delete, or_, select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    DmParticipant,
    DmThread,
    FederatedGuestGrant,
    FederatedPeer,
    Friendship,
    ServerSettings,
    User,
    effective_username,
    format_user_handle,
)
from campfire_server.federation.crypto import PASSPORT_MAX_TTL_SECONDS, mint_guest_passport
from campfire_server.federation.service import (
    GUEST_GRANT_TTL_SECONDS,
    check_dm_domain_allowed,
    signed_s2s_call,
)
from campfire_server.federation.transport import FederationTransportError
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    P2P_SIG_DOMAIN,
    build_p2p_signal_aad,
    sig_verify_async,
)
from campfire_server.rooms.dm_calls import (
    CallStatus,
    CallType,
    DmCall,
    DmCallConflictError,
    DmCallForbiddenError,
    DmCallManager,
    DmCallNotFoundError,
)
from campfire_server.rooms.livekit_service import LiveKitServiceProtocol, build_room_name
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.channels import require_active_device
from campfire_server.routers.friends import ensure_dm_not_blocked, is_pair_blocked
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.dm_calls")

router = APIRouter(prefix="/api/v1", tags=["dm-calls"])

P2pSignalType = Literal[
    "offer",
    "accept",
    "decline",
    "cancel",
    "sdp_offer",
    "sdp_answer",
    "ice_candidate",
]
_MIN_P2P_CIPHERTEXT_BYTES = AES256GCM_TAG_LEN  # 16 B
_MAX_P2P_CIPHERTEXT_BYTES = 32 * 1024  # 32 KiB
_CALL_WS_RELAY_TTL_SECONDS = 60.0
_CALL_WS_RELAY_MAX_ENTRIES = 256


class DmCallStatePublic(BaseModel):
    call_id: UUID
    dm_id: UUID
    initiator_id: UUID
    initiator_handle: str
    call_type: CallType
    status: CallStatus
    host_domain: str
    host_api_base_url: str
    is_federated: bool
    is_group: bool
    ring_expires_in_seconds: float
    ringing_user_ids: list[UUID]
    accepted_user_ids: list[UUID]
    declined_user_ids: list[UUID]
    created_at: datetime


class DmCallRingRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_type: CallType = "audio"


class DmCallAcceptRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: UUID


class IceServerEntry(BaseModel):
    urls: list[str]
    username: str | None = None
    credential: str | None = None


class IceServersResponse(BaseModel):
    ice_servers: list[IceServerEntry]


class FederatedCallJoinInfo(BaseModel):
    host_domain: str
    host_api_base_url: str
    passport: str = ""
    dm_id: UUID
    relay_only: bool = False
    proxied_join: dict[str, Any] | None = None
    relay_ice_servers: list[IceServerEntry] = Field(default_factory=list)
    proxied_ws_path: str | None = None


class DmCallAcceptResponse(BaseModel):
    call: DmCallStatePublic
    federated_join: FederatedCallJoinInfo | None = None


class DmCallDeclineRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: UUID
    reason: str | None = Field(default=None, max_length=64)


class DmCallEndRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    call_id: UUID | None = None


class DmCallActionResponse(BaseModel):
    call: DmCallStatePublic
    ended: bool
    reason: str | None = None


class DmP2pSignalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    transfer_id: UUID
    target_user_id: UUID
    target_device_id: UUID | None = None
    signal_type: P2pSignalType
    epoch: int = Field(ge=1)
    sender_device_id: UUID
    nonce: str = Field(min_length=1, max_length=64)
    ciphertext: str = Field(min_length=1, max_length=65536)
    sender_sig: str = Field(min_length=1, max_length=8192)


class DmP2pSignalResponse(BaseModel):
    ok: bool = True
    relayed: Literal["local", "federated"]


def _build_turn_only_ice_servers(cfg: Settings, user_id: UUID) -> list[IceServerEntry]:
    """Mint TURN/TURNS-only coturn HMAC-SHA1 ICE entries; empty if TURN is unconfigured."""
    raw_turn_urls = _split_csv_urls(cfg.p2p_turn_urls)
    turn_urls = [u for u in raw_turn_urls if u.lower().startswith(("turn:", "turns:"))]
    turn_secret = cfg.p2p_turn_secret.get_secret_value().strip()
    if not turn_urls or not turn_secret:
        return []
    exp = int(time.time()) + int(cfg.p2p_turn_ttl_seconds)
    username = f"{exp}:{user_id}"
    mac = hmac.new(
        turn_secret.encode("utf-8"),
        username.encode("utf-8"),
        hashlib.sha1,
    ).digest()
    credential = base64.b64encode(mac).decode("ascii")
    return [IceServerEntry(urls=turn_urls, username=username, credential=credential)]


def _validate_remote_livekit_ws_url(
    raw_url: str,
    *,
    allowlist: tuple[str, ...],
    resolve_dns: bool = False,
) -> tuple[str, tuple[str, ...]]:
    """Validate a remote LiveKit ``wss://`` (or allowlisted ``ws://``) URL via SSRF guard."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise SsrfValidationError("Remote LiveKit URL cannot be empty")
    parsed = urlsplit(cleaned)
    ws_scheme = parsed.scheme.lower()
    if ws_scheme not in ("ws", "wss"):
        raise SsrfValidationError("Remote LiveKit URL must use wss:// (or allowlisted ws://)")
    http_scheme = "https" if ws_scheme == "wss" else "http"
    mapped = urlunsplit((http_scheme, parsed.netloc, parsed.path, parsed.query, parsed.fragment))
    norm_http, resolved_ips = validate_and_resolve_federation_url(
        mapped,
        allowlist=allowlist,
        resolve_dns=resolve_dns,
    )
    norm_parsed = urlsplit(norm_http)
    norm_ws = urlunsplit(
        (ws_scheme, norm_parsed.netloc, norm_parsed.path.rstrip("/"), "", "")
    )
    return norm_ws, resolved_ips


def _build_safe_relay_target_url(base_ws_url: str, subpath: str, query: str) -> str:
    """Safely join LiveKit WS ``subpath`` and ``query`` without changing origin."""
    raw_sub = (subpath or "").lstrip("/")
    if (
        "\\" in raw_sub
        or ".." in raw_sub.split("/")
        or "@" in raw_sub
        or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in raw_sub)
    ):
        raise ValueError("Invalid WebSocket relay subpath")
    if query and any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in query):
        raise ValueError("Invalid WebSocket relay query")
    base = urlsplit(base_ws_url)
    base_path = base.path.rstrip("/")
    joined_path = f"{base_path}/{raw_sub}" if raw_sub else (base_path or "/")
    target = urlunsplit((base.scheme, base.netloc, joined_path, query, ""))
    check = urlsplit(target)
    if (
        check.scheme.lower() != base.scheme.lower()
        or (check.hostname or "").lower() != (base.hostname or "").lower()
        or check.port != base.port
    ):
        raise ValueError("WebSocket relay origin mismatch")
    return target


@dataclass
class CallWsRelayEntry:
    relay_id: str
    dm_id: UUID
    call_id: UUID
    user_id: UUID
    remote_ws_url: str
    host_domain: str
    expires_at: float
    used: bool = False
    active_sockets: set[Any] = field(default_factory=set)


class CallWsRelayRegistry:
    """In-memory single-use LiveKit WS relay tickets for non-peered federated 1:1 DM calls."""

    def __init__(
        self,
        *,
        ttl_seconds: float = _CALL_WS_RELAY_TTL_SECONDS,
        max_entries: int = _CALL_WS_RELAY_MAX_ENTRIES,
    ) -> None:
        self._ttl_seconds = ttl_seconds
        self._max_entries = max_entries
        self._max_per_user = 2
        self._entries: dict[str, CallWsRelayEntry] = {}

    def _prune_expired(self, now: float) -> None:
        expired = [
            rid
            for rid, entry in self._entries.items()
            if entry.expires_at <= now and not entry.active_sockets
        ]
        for rid in expired:
            self._entries.pop(rid, None)

    def register(
        self,
        *,
        dm_id: UUID,
        call_id: UUID,
        user_id: UUID,
        remote_ws_url: str,
        host_domain: str,
    ) -> CallWsRelayEntry:
        now = time.monotonic()
        self._prune_expired(now)
        if len(self._entries) >= self._max_entries:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="WebSocket relay capacity reached",
            )
        user_active = sum(1 for e in self._entries.values() if e.user_id == user_id)
        if user_active >= self._max_per_user:
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Per-user WebSocket relay limit reached",
            )
        relay_id = secrets.token_urlsafe(32)
        entry = CallWsRelayEntry(
            relay_id=relay_id,
            dm_id=dm_id,
            call_id=call_id,
            user_id=user_id,
            remote_ws_url=remote_ws_url,
            host_domain=host_domain,
            expires_at=now + self._ttl_seconds,
        )
        self._entries[relay_id] = entry
        return entry

    def claim(self, relay_id: str, dm_id: UUID) -> CallWsRelayEntry | None:
        now = time.monotonic()
        entry = self._entries.get(relay_id)
        if entry is None:
            return None
        if entry.dm_id != dm_id or entry.used or entry.expires_at <= now:
            if entry.expires_at <= now and not entry.active_sockets:
                self._entries.pop(relay_id, None)
            return None
        entry.used = True
        return entry

    def discard(self, relay_id: str) -> None:
        self._entries.pop(relay_id, None)

    def purge_dm(self, dm_id: UUID) -> list[CallWsRelayEntry]:
        removed: list[CallWsRelayEntry] = []
        for rid in [k for k, v in self._entries.items() if v.dm_id == dm_id]:
            removed.append(self._entries.pop(rid))
        return removed


def get_call_ws_relay_registry(app_state: Any) -> CallWsRelayRegistry:
    reg = getattr(app_state, "call_ws_relays", None)
    if reg is None:
        reg = CallWsRelayRegistry()
        app_state.call_ws_relays = reg
    return reg


def _public_api_base(cfg: Settings) -> str:
    if cfg.public_base_url and cfg.public_base_url.strip():
        return cfg.public_base_url.strip().rstrip("/")
    domain = cfg.home_domain.strip().lower()
    scheme = "http" if domain in cfg.federation_allowlist_hosts else "https"
    return f"{scheme}://{domain}"


def get_dm_calls_manager(app_state: Any) -> DmCallManager:
    mgr = getattr(app_state, "dm_calls", None)
    if mgr is None:
        mgr = DmCallManager()
        app_state.dm_calls = mgr
    return mgr


async def _load_dm_context(
    db: AsyncSession,
    dm_id: UUID,
    user_id: UUID,
) -> tuple[Channel, DmThread, list[User]]:
    """Verify DM exists, caller is an active DmParticipant (no admin override), not blocked."""
    channel = await db.get(Channel, dm_id)
    dm_thread = await db.get(DmThread, dm_id)
    if channel is None or channel.type != "dm" or dm_thread is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM thread not found",
        )
    caller_part = await db.get(DmParticipant, (dm_id, user_id))
    if caller_part is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant in this DM thread",
        )
    await ensure_dm_not_blocked(db, channel, user_id)
    members = list(
        (
            await db.execute(
                select(User)
                .join(DmParticipant, DmParticipant.user_id == User.id)
                .where(DmParticipant.dm_thread_id == dm_id)
                .order_by(DmParticipant.joined_at.asc(), DmParticipant.user_id.asc())
            )
        )
        .scalars()
        .all()
    )
    return channel, dm_thread, members


async def _are_accepted_friends(db: AsyncSession, user_a_id: UUID, user_b_id: UUID) -> bool:
    """Return True iff ``user_a_id`` and ``user_b_id`` have an accepted friendship edge."""
    if await is_pair_blocked(db, user_a_id, user_b_id):
        return False
    row = (
        await db.execute(
            select(Friendship.id)
            .where(
                Friendship.status == "accepted",
                or_(
                    and_(
                        Friendship.user_id == user_a_id,
                        Friendship.peer_user_id == user_b_id,
                    ),
                    and_(
                        Friendship.user_id == user_b_id,
                        Friendship.peer_user_id == user_a_id,
                    ),
                ),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    return row is not None


async def revoke_dm_guest_grants(
    db: AsyncSession,
    dm_id: UUID,
    *,
    ws_hub: AppWsHub | None = None,
) -> list[UUID]:
    """Delete all ``FederatedGuestGrant`` rows scoped to ``dm_id`` and return affected users."""
    rows = list(
        (
            await db.execute(
                select(FederatedGuestGrant.user_id).where(
                    FederatedGuestGrant.channel_id == dm_id
                )
            )
        )
        .scalars()
        .all()
    )
    if rows:
        await db.execute(
            delete(FederatedGuestGrant).where(FederatedGuestGrant.channel_id == dm_id)
        )
        if ws_hub is not None:
            for uid in rows:
                ws_hub.revoke_guest_channel(uid, dm_id)
    return rows


async def evict_users_from_dm_room(
    app_state: Any,
    dm_id: UUID,
    user_ids: list[UUID] | set[UUID],
) -> None:
    """Remove users from ``room_state`` and LiveKit for ``dm_id`` (best-effort)."""
    room_state: RoomStateManager | None = getattr(app_state, "room_state", None)
    lk_service: LiveKitServiceProtocol | None = getattr(app_state, "livekit_service", None)
    room_name = build_room_name(dm_id)
    for uid in user_ids:
        if room_state is not None:
            await room_state.mark_left(dm_id, uid)
        if lk_service is not None:
            try:
                await lk_service.remove_participant(room_name, str(uid).lower())
            except Exception as exc:
                logger.warning(
                    "failed removing participant from DM LiveKit room",
                    extra={
                        "room_name": room_name,
                        "user_id": str(uid),
                        "error": type(exc).__name__,
                    },
                )


async def send_federated_dm_call_signal(
    app_state: Any,
    db: AsyncSession,
    *,
    target_domain: str,
    payload: dict[str, Any],
) -> Any:
    """Send a PQ-signed S2S DM call signaling event."""
    raw_body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    return await signed_s2s_call(
        app_state,
        db,
        target_domain=target_domain,
        method="POST",
        endpoint_path="/api/v1/federation/dm/call/signal",
        body_bytes=raw_body,
    )


async def cleanup_ended_dm_call(
    app_state: Any,
    session_factory: Any,
    call: DmCall,
    *,
    local_user_ids: list[UUID],
    remote_peer_info: tuple[str, str, str] | None = None,
    event_type: str = "dm_call_end",
    extra_event_types: list[str] | None = None,
    reason: str = "ended",
    s2s_action: str | None = None,
    s2s_reason: str | None = None,
    actor_id: UUID | None = None,
    notify_remote: bool = False,
) -> None:
    """Revoke guest grants, close WS relays, evict LiveKit + emit WS end events & optional S2S."""
    relay_reg: CallWsRelayRegistry | None = getattr(app_state, "call_ws_relays", None)
    if relay_reg is not None:
        for entry in relay_reg.purge_dm(call.dm_id):
            for sock in list(entry.active_sockets):
                with contextlib.suppress(Exception):
                    await sock.close(code=1000)
            entry.active_sockets.clear()
    ws_hub: AppWsHub | None = getattr(app_state, "ws_hub", None)
    evict_ids = set(call.accepted_user_ids) | set(call.ringing_user_ids) | set(local_user_ids)
    await evict_users_from_dm_room(app_state, call.dm_id, evict_ids)

    if call.is_federated and session_factory is not None:
        async with session_factory() as db:
            revoked_uids = await revoke_dm_guest_grants(db, call.dm_id, ws_hub=ws_hub)
            if revoked_uids:
                await db.commit()
            if notify_remote and remote_peer_info is not None:
                remote_domain, from_handle, to_username = remote_peer_info
                if s2s_action is not None:
                    wire_action = s2s_action
                elif reason in ("decline", "declined"):
                    wire_action = "decline"
                elif reason == "timeout":
                    wire_action = "timeout"
                else:
                    wire_action = "end"
                wire_reason = s2s_reason if s2s_reason is not None else reason
                try:
                    await send_federated_dm_call_signal(
                        app_state,
                        db,
                        target_domain=remote_domain,
                        payload={
                            "action": wire_action,
                            "dm_id": str(call.dm_id),
                            "call_id": str(call.call_id),
                            "call_type": call.call_type,
                            "from_handle": from_handle,
                            "to_username": to_username,
                            "host_domain": call.host_domain,
                            "host_api_base_url": call.host_api_base_url,
                            "reason": wire_reason,
                        },
                    )
                except Exception as exc:
                    logger.debug(
                        "best-effort federated DM call end S2S failed",
                        extra={"dm_id": str(call.dm_id), "error": type(exc).__name__},
                    )

    if ws_hub is not None and local_user_ids:
        event_payload = {
            **DmCallManager.to_public_dict(call),
            "ended": True,
            "reason": reason,
            "actor_id": str(actor_id) if actor_id is not None else None,
        }
        for evt in extra_event_types or []:
            await ws_hub.send_to_users(local_user_ids, evt, event_payload)
        await ws_hub.send_to_users(local_user_ids, event_type, event_payload)


def _split_csv_urls(raw: str) -> list[str]:
    return [item.strip() for item in raw.split(",") if item.strip()]


def _to_state_public(call: DmCall) -> DmCallStatePublic:
    return DmCallStatePublic.model_validate(DmCallManager.to_public_dict(call))


# ---------------------------------------------------------------------------
# DM Call REST Endpoints
# ---------------------------------------------------------------------------


@router.get("/dms/{dm_id}/call", response_model=DmCallStatePublic | None)
async def get_dm_call(
    dm_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmCallStatePublic | None:
    """Return the current ringing/active call state for a DM thread, or ``None``."""
    ensure_not_bot(auth, "Bots cannot access DM calls")
    ensure_not_guest(auth, "Guests cannot access DM calls")
    await _load_dm_context(db, dm_id, auth.user.id)
    dm_calls = get_dm_calls_manager(request.app.state)
    call = await dm_calls.aget_call(dm_id)
    return _to_state_public(call) if call is not None else None


@router.post("/dms/{dm_id}/call/ring", response_model=DmCallStatePublic)
async def ring_dm_call(
    dm_id: UUID,
    payload: DmCallRingRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmCallStatePublic:
    """Start ringing a 1:1 (local or federated) or Group DM call."""
    ensure_not_bot(auth, "Bots cannot start DM calls")
    ensure_not_guest(auth, "Guests cannot start DM calls")
    await acheck_rate_limit(
        request,
        "dm_call_ring",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel, dm_thread, members = await _load_dm_context(db, dm_id, auth.user.id)
    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    host_api_base = _public_api_base(cfg)
    caller_handle = format_user_handle(auth.user)
    local_member_ids = [m.id for m in members if not m.is_remote]
    other_members = [m for m in members if m.id != auth.user.id]
    remote_peer = (
        other_members[0]
        if (not dm_thread.is_group and len(other_members) == 1 and other_members[0].is_remote)
        else None
    )
    is_federated = remote_peer is not None
    current_epoch = int(channel.current_key_epoch)
    prev_grant_expires: datetime | None = None
    prev_grant_min_epoch: int | None = None
    remote_domain = ""
    remote_username = ""
    remote_uid: UUID | None = None

    if remote_peer is not None:
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is None or not server_cfg.federation_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="federation_disabled",
            )
        remote_domain = remote_peer.home_domain.strip().lower()
        remote_username = effective_username(remote_peer).lower()
        remote_uid = remote_peer.id
        allowed, deny_reason = await check_dm_domain_allowed(
            db,
            remote_domain,
            local_user_id=auth.user.id,
            peer_handle=format_user_handle(remote_peer),
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=deny_reason or "federation_denied",
            )
        peer = await db.get(FederatedPeer, remote_domain)
        is_peered = peer is not None and peer.status == "peered"
        if not is_peered and not _build_turn_only_ice_servers(cfg, auth.user.id):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="relayed_calls_require_turn_relay",
            )
        now = datetime.now(UTC)
        existing_grant = await db.get(FederatedGuestGrant, (remote_peer.id, dm_id))
        if existing_grant is not None:
            prev_grant_expires = existing_grant.expires_at
            prev_grant_min_epoch = existing_grant.min_epoch
            existing_grant.min_epoch = max(int(existing_grant.min_epoch), current_epoch)
            existing_grant.expires_at = now + timedelta(seconds=GUEST_GRANT_TTL_SECONDS)
        else:
            db.add(
                FederatedGuestGrant(
                    user_id=remote_peer.id,
                    channel_id=dm_id,
                    peer_domain=remote_domain,
                    min_epoch=current_epoch,
                    granted_at=now,
                    expires_at=now + timedelta(seconds=GUEST_GRANT_TTL_SECONDS),
                )
            )
        await db.commit()

    dm_calls = get_dm_calls_manager(request.app.state)
    try:
        call = await dm_calls.start_call(
            dm_id=dm_id,
            initiator_id=auth.user.id,
            initiator_handle=caller_handle,
            call_type=payload.call_type,
            host_domain=local_domain,
            host_api_base_url=host_api_base,
            ringing_user_ids={m.id for m in other_members},
            is_federated=is_federated,
            is_group=bool(dm_thread.is_group),
        )
    except DmCallConflictError as exc:
        if remote_uid is not None:
            if prev_grant_expires is None:
                await db.execute(
                    delete(FederatedGuestGrant).where(
                        FederatedGuestGrant.user_id == remote_uid,
                        FederatedGuestGrant.channel_id == dm_id,
                    )
                )
            else:
                existing_grant = await db.get(FederatedGuestGrant, (remote_uid, dm_id))
                if existing_grant is not None:
                    existing_grant.expires_at = prev_grant_expires
                    existing_grant.min_epoch = (
                        int(prev_grant_min_epoch)
                        if prev_grant_min_epoch is not None
                        else current_epoch
                    )
            await db.commit()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc

    # Release DB connection before outbound S2S or WS fan-out.
    await db.close()

    if is_federated and remote_uid is not None:
        session_factory = getattr(request.app.state, "db_session_factory", None)
        s2s_ok = False
        s2s_err = "Remote server rejected call signal"
        try:
            async with session_factory() as s2s_db:
                resp = await send_federated_dm_call_signal(
                    request.app.state,
                    s2s_db,
                    target_domain=remote_domain,
                    payload={
                        "action": "ring",
                        "dm_id": str(dm_id),
                        "call_id": str(call.call_id),
                        "call_type": call.call_type,
                        "from_handle": caller_handle,
                        "to_username": remote_username,
                        "host_domain": local_domain,
                        "host_api_base_url": host_api_base,
                    },
                )
            if 200 <= resp.status_code < 300:
                s2s_ok = True
            else:
                s2s_err = f"Remote peer returned HTTP {resp.status_code}"
        except FederationTransportError as exc:
            s2s_err = f"Failed contacting remote peer: {type(exc).__name__}"
        except Exception as exc:
            s2s_err = f"Failed delivering federated call ring: {type(exc).__name__}"

        if not s2s_ok:
            await dm_calls.force_end_call(dm_id, expected_call_id=call.call_id)
            async with session_factory() as rb_db:
                if prev_grant_expires is None:
                    await rb_db.execute(
                        delete(FederatedGuestGrant).where(
                            FederatedGuestGrant.user_id == remote_uid,
                            FederatedGuestGrant.channel_id == dm_id,
                        )
                    )
                else:
                    existing_grant = await rb_db.get(FederatedGuestGrant, (remote_uid, dm_id))
                    if existing_grant is not None:
                        existing_grant.expires_at = prev_grant_expires
                        existing_grant.min_epoch = (
                            int(prev_grant_min_epoch)
                            if prev_grant_min_epoch is not None
                            else current_epoch
                        )
                await rb_db.commit()
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=s2s_err,
            )

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and local_member_ids:
        await ws_hub.send_to_users(
            local_member_ids,
            "dm_call_ring",
            DmCallManager.to_public_dict(call),
        )
    session_factory = getattr(request.app.state, "db_session_factory", None)
    callee_ids = [uid for uid in local_member_ids if uid != auth.user.id]
    if session_factory is not None and callee_ids:
        from campfire_server.security.webpush import schedule_push_wakeups

        schedule_push_wakeups(
            request.app.state,
            session_factory,
            target_user_ids=callee_ids,
            channel_id=dm_id,
            trigger_kind="dm_call",
            actor_user_id=auth.user.id,
        )
    return _to_state_public(call)


@router.post("/dms/{dm_id}/call/accept", response_model=DmCallAcceptResponse)
async def accept_dm_call(
    dm_id: UUID,
    payload: DmCallAcceptRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmCallAcceptResponse:
    """Accept an incoming DM call; mints a scoped Guest Passport if remote-hosted."""
    ensure_not_bot(auth, "Bots cannot accept DM calls")
    ensure_not_guest(auth, "Guests cannot accept DM calls")
    await acheck_rate_limit(
        request,
        "dm_call_accept",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    _channel, _dm_thread, members = await _load_dm_context(db, dm_id, auth.user.id)
    local_member_ids = [m.id for m in members if not m.is_remote]
    other_remote = next((m for m in members if m.is_remote and m.id != auth.user.id), None)
    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    caller_handle = format_user_handle(auth.user)

    dm_calls = get_dm_calls_manager(request.app.state)
    current = await dm_calls.aget_call(dm_id)
    if current is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No active or ringing call on this DM",
        )
    if current.call_id != payload.call_id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="call_id does not match the current DM call",
        )

    federated_join: FederatedCallJoinInfo | None = None
    is_remote_hosted = current.is_federated and current.host_domain != local_domain
    is_relayed_call = False
    relay_ice_servers: list[IceServerEntry] = []
    proxy_join_body: dict[str, Any] | None = None
    remote_target_domain = ""
    remote_to_username = ""
    if is_remote_hosted:
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is None or not server_cfg.federation_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="federation_disabled",
            )
        allowed, deny_reason = await check_dm_domain_allowed(
            db,
            current.host_domain,
            local_user_id=auth.user.id,
            peer_handle=format_user_handle(other_remote) if other_remote is not None else None,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=deny_reason or "federation_denied",
            )
        peer = await db.get(FederatedPeer, current.host_domain)
        is_peered = peer is not None and peer.status == "peered"
        device_key = await require_active_device(db, auth.user.id, auth.device_id)
        remote_target_domain = current.host_domain
        if other_remote is not None:
            remote_to_username = effective_username(other_remote).lower()
        if is_peered:
            passport_token, _iat, _exp, _jti = await mint_guest_passport(
                server_sig_priv=request.app.state.server_identity.private_key,
                server_sig_fp_hex=request.app.state.server_sig_fingerprint_sha384,
                iss=local_domain,
                aud=current.host_domain,
                sub=auth.user.id,
                username=auth.user.username,
                display_name=auth.user.display_name,
                device_id=device_key.device_id,
                ik_sig_pub=device_key.ik_sig_pub,
                dk_kem_pub=device_key.dk_kem_pub,
                device_self_sig=device_key.device_self_sig,
                fingerprint_sha384=device_key.fingerprint_sha384,
                ttl_seconds=PASSPORT_MAX_TTL_SECONDS,
                channel_id=dm_id,
            )
            federated_join = FederatedCallJoinInfo(
                host_domain=current.host_domain,
                host_api_base_url=current.host_api_base_url,
                passport=passport_token,
                dm_id=dm_id,
            )
        else:
            relay_ice_servers = _build_turn_only_ice_servers(cfg, auth.user.id)
            if not relay_ice_servers:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="relayed_calls_require_turn_relay",
                )
            is_relayed_call = True
            proxy_join_body = {
                "dm_id": str(dm_id),
                "call_id": str(current.call_id),
                "from_handle": caller_handle,
                "to_username": remote_to_username,
                "user_id": str(auth.user.id),
                "username": auth.user.username,
                "display_name": auth.user.display_name,
                "device_id": str(device_key.device_id),
                "ik_sig_pub": b64_encode(device_key.ik_sig_pub),
                "dk_kem_pub": b64_encode(device_key.dk_kem_pub),
                "device_self_sig": b64_encode(device_key.device_self_sig),
                "fingerprint_sha384": device_key.fingerprint_sha384,
            }
    elif current.is_federated and other_remote is not None:
        remote_target_domain = other_remote.home_domain.strip().lower()
        remote_to_username = effective_username(other_remote).lower()

    try:
        call, prev_call = await dm_calls.accept_call_with_prev(
            dm_id, auth.user.id, call_id=payload.call_id
        )
    except DmCallNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DmCallConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await db.close()

    if remote_target_domain:
        session_factory = getattr(request.app.state, "db_session_factory", None)
        s2s_error_status: int | None = None
        s2s_error_detail: str = "Failed relaying federated DM call accept"
        if session_factory is None:
            if is_remote_hosted:
                s2s_error_status = status.HTTP_503_SERVICE_UNAVAILABLE
                s2s_error_detail = "Database session factory unavailable"
        else:
            try:
                async with session_factory() as s2s_db:
                    resp = await send_federated_dm_call_signal(
                        request.app.state,
                        s2s_db,
                        target_domain=remote_target_domain,
                        payload={
                            "action": "accept",
                            "dm_id": str(dm_id),
                            "call_id": str(call.call_id),
                            "call_type": call.call_type,
                            "from_handle": caller_handle,
                            "to_username": remote_to_username,
                            "host_domain": call.host_domain,
                            "host_api_base_url": call.host_api_base_url,
                        },
                    )
                if not (200 <= resp.status_code < 300):
                    if resp.status_code in (404, 409):
                        s2s_error_status = resp.status_code
                    else:
                        s2s_error_status = status.HTTP_502_BAD_GATEWAY
                    s2s_error_detail = (
                        f"Remote host rejected call accept (HTTP {resp.status_code})"
                    )
            except Exception as exc:
                logger.warning(
                    "failed relaying federated DM call accept",
                    extra={"dm_id": str(dm_id), "error": type(exc).__name__},
                )
                if is_remote_hosted:
                    s2s_error_status = status.HTTP_502_BAD_GATEWAY
                    s2s_error_detail = (
                        f"Failed contacting remote call host: {type(exc).__name__}"
                    )

        if is_remote_hosted and s2s_error_status is not None:
            await dm_calls.revert_accept(dm_id, auth.user.id, prev=prev_call)
            raise HTTPException(
                status_code=s2s_error_status,
                detail=s2s_error_detail,
            )

        if is_relayed_call and proxy_join_body is not None:
            try:
                async with session_factory() as s2s_db:
                    proxy_bytes = json.dumps(proxy_join_body, separators=(",", ":")).encode("utf-8")
                    proxy_resp = await signed_s2s_call(
                        request.app.state,
                        s2s_db,
                        target_domain=remote_target_domain,
                        method="POST",
                        endpoint_path="/api/v1/federation/dm/call/join-proxy",
                        body_bytes=proxy_bytes,
                    )
                if not (200 <= proxy_resp.status_code < 300):
                    err_code = (
                        proxy_resp.status_code
                        if proxy_resp.status_code in (403, 404, 409)
                        else status.HTTP_502_BAD_GATEWAY
                    )
                    raise HTTPException(
                        status_code=err_code,
                        detail=(
                            "Remote host rejected proxied call join "
                            f"(HTTP {proxy_resp.status_code})"
                        ),
                    )
                remote_join = json.loads(proxy_resp.content.decode("utf-8"))
                remote_lk_url = str(remote_join.get("livekit_url") or "").strip()
                norm_remote_lk, _ = _validate_remote_livekit_ws_url(
                    remote_lk_url,
                    allowlist=cfg.federation_allowlist_hosts,
                    resolve_dns=False,
                )
                if not str(remote_join.get("token") or "").strip():
                    raise ValueError("Missing LiveKit token from remote join-proxy")
            except HTTPException:
                await dm_calls.revert_accept(dm_id, auth.user.id, prev=prev_call)
                raise
            except (SsrfValidationError, ValueError, json.JSONDecodeError) as exc:
                await dm_calls.revert_accept(dm_id, auth.user.id, prev=prev_call)
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Invalid remote join-proxy response: {exc}",
                ) from exc
            except Exception as exc:
                await dm_calls.revert_accept(dm_id, auth.user.id, prev=prev_call)
                raise HTTPException(
                    status_code=status.HTTP_502_BAD_GATEWAY,
                    detail=f"Failed contacting remote join-proxy: {type(exc).__name__}",
                ) from exc

            relay_entry = get_call_ws_relay_registry(request.app.state).register(
                dm_id=dm_id,
                call_id=call.call_id,
                user_id=auth.user.id,
                remote_ws_url=norm_remote_lk,
                host_domain=current.host_domain,
            )
            proxied_ws_path = f"/api/v1/dms/{dm_id}/call/ws-relay/{relay_entry.relay_id}"
            relay_ice_dicts = [e.model_dump() for e in relay_ice_servers]
            sanitized_join = {
                **remote_join,
                "livekit_url": "",
                "relay_only": True,
                "relay_ice_servers": relay_ice_dicts,
                "proxied_ws_path": proxied_ws_path,
            }
            federated_join = FederatedCallJoinInfo(
                host_domain=current.host_domain,
                host_api_base_url=current.host_api_base_url,
                passport="",
                dm_id=dm_id,
                relay_only=True,
                proxied_join=sanitized_join,
                relay_ice_servers=relay_ice_servers,
                proxied_ws_path=proxied_ws_path,
            )

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and local_member_ids:
        await ws_hub.send_to_users(
            local_member_ids,
            "dm_call_accept",
            {
                **DmCallManager.to_public_dict(call),
                "actor_id": str(auth.user.id),
            },
        )
    return DmCallAcceptResponse(call=_to_state_public(call), federated_join=federated_join)


@router.post("/dms/{dm_id}/call/decline", response_model=DmCallActionResponse)
async def decline_dm_call(
    dm_id: UUID,
    payload: DmCallDeclineRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmCallActionResponse:
    """Decline a ringing DM call; ends the call for 1:1 DMs or when < 2 remain."""
    ensure_not_bot(auth, "Bots cannot decline DM calls")
    ensure_not_guest(auth, "Guests cannot decline DM calls")
    await acheck_rate_limit(
        request,
        "dm_call_decline",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    _channel, _dm_thread, members = await _load_dm_context(db, dm_id, auth.user.id)
    local_member_ids = [m.id for m in members if not m.is_remote]
    other_remote = next((m for m in members if m.is_remote and m.id != auth.user.id), None)
    caller_handle = format_user_handle(auth.user)
    remote_info = (
        (
            other_remote.home_domain.strip().lower(),
            caller_handle,
            effective_username(other_remote).lower(),
        )
        if other_remote is not None
        else None
    )

    dm_calls = get_dm_calls_manager(request.app.state)
    try:
        call, ended = await dm_calls.decline_call(dm_id, auth.user.id, call_id=payload.call_id)
    except DmCallNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DmCallForbiddenError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except DmCallConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and local_member_ids:
        await ws_hub.send_to_users(
            local_member_ids,
            "dm_call_decline",
            {
                **DmCallManager.to_public_dict(call),
                "actor_id": str(auth.user.id),
                "reason": payload.reason or "declined",
            },
        )

    session_factory = getattr(request.app.state, "db_session_factory", None)
    if ended:
        await cleanup_ended_dm_call(
            request.app.state,
            session_factory,
            call,
            local_user_ids=local_member_ids,
            remote_peer_info=remote_info,
            reason="declined",
            s2s_action="decline",
            actor_id=auth.user.id,
            notify_remote=call.is_federated and remote_info is not None,
        )
    elif call.is_federated and remote_info is not None and session_factory is not None:
        try:
            async with session_factory() as s2s_db:
                await send_federated_dm_call_signal(
                    request.app.state,
                    s2s_db,
                    target_domain=remote_info[0],
                    payload={
                        "action": "decline",
                        "dm_id": str(dm_id),
                        "call_id": str(call.call_id),
                        "call_type": call.call_type,
                        "from_handle": remote_info[1],
                        "to_username": remote_info[2],
                        "host_domain": call.host_domain,
                        "host_api_base_url": call.host_api_base_url,
                        "reason": payload.reason or "declined",
                    },
                )
        except Exception as exc:
            logger.debug(
                "best-effort federated DM call decline S2S failed",
                extra={"dm_id": str(dm_id), "error": type(exc).__name__},
            )

    return DmCallActionResponse(
        call=_to_state_public(call),
        ended=ended,
        reason=payload.reason or "declined",
    )


@router.post("/dms/{dm_id}/call/end", response_model=DmCallActionResponse)
async def end_dm_call(
    dm_id: UUID,
    request: Request,
    payload: DmCallEndRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmCallActionResponse:
    """Leave or end an active/ringing DM call."""
    ensure_not_bot(auth, "Bots cannot end DM calls")
    ensure_not_guest(auth, "Guests cannot end DM calls")
    await acheck_rate_limit(
        request,
        "dm_call_end",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    _channel, _dm_thread, members = await _load_dm_context(db, dm_id, auth.user.id)
    local_member_ids = [m.id for m in members if not m.is_remote]
    other_remote = next((m for m in members if m.is_remote and m.id != auth.user.id), None)
    caller_handle = format_user_handle(auth.user)
    remote_info = (
        (
            other_remote.home_domain.strip().lower(),
            caller_handle,
            effective_username(other_remote).lower(),
        )
        if other_remote is not None
        else None
    )

    req_call_id = payload.call_id if payload is not None else None
    dm_calls = get_dm_calls_manager(request.app.state)
    try:
        call, ended = await dm_calls.leave_or_end_call(dm_id, auth.user.id, call_id=req_call_id)
    except DmCallNotFoundError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    except DmCallForbiddenError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except DmCallConflictError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    await db.close()

    session_factory = getattr(request.app.state, "db_session_factory", None)
    if ended:
        await cleanup_ended_dm_call(
            request.app.state,
            session_factory,
            call,
            local_user_ids=local_member_ids,
            remote_peer_info=remote_info,
            reason="ended",
            actor_id=auth.user.id,
            notify_remote=call.is_federated and remote_info is not None,
        )
    else:
        await evict_users_from_dm_room(request.app.state, dm_id, [auth.user.id])
        ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
        if ws_hub is not None and local_member_ids:
            await ws_hub.send_to_users(
                local_member_ids,
                "dm_call_end",
                {
                    **DmCallManager.to_public_dict(call),
                    "ended": False,
                    "reason": "left",
                    "actor_id": str(auth.user.id),
                },
            )
    return DmCallActionResponse(
        call=_to_state_public(call),
        ended=ended,
        reason="ended" if ended else "left",
    )


# ---------------------------------------------------------------------------
# Ephemeral E2EE P2P File Transfer Signaling
# ---------------------------------------------------------------------------


@router.post("/dms/{dm_id}/p2p-signal", response_model=DmP2pSignalResponse)
async def relay_p2p_signal(
    dm_id: UUID,
    payload: DmP2pSignalRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DmP2pSignalResponse:
    """Verify and ephemerally relay an E2EE Hybrid PQ-signed P2P file signal."""
    ensure_not_bot(auth, "Bots cannot send P2P signaling frames")
    ensure_not_guest(auth, "Guests cannot send P2P signaling frames")
    await acheck_rate_limit(
        request,
        "dm_p2p_signal",
        limit=120,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.target_user_id == auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot send a P2P signal to yourself",
        )
    _channel, _dm_thread, members = await _load_dm_context(db, dm_id, auth.user.id)
    target_user = next((m for m in members if m.id == payload.target_user_id), None)
    if target_user is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target user is not a participant in this DM thread",
        )
    if not await _are_accepted_friends(db, auth.user.id, target_user.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="P2P signaling requires an accepted friendship",
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

    nonce = decode_b64_bytes(
        payload.nonce, field_name="nonce", exact_len=AES256GCM_NONCE_LEN
    )
    ciphertext = decode_b64_bytes(
        payload.ciphertext,
        field_name="ciphertext",
        min_len=_MIN_P2P_CIPHERTEXT_BYTES,
        max_len=_MAX_P2P_CIPHERTEXT_BYTES,
    )
    sender_sig = decode_b64_bytes(
        payload.sender_sig, field_name="sender_sig", exact_len=HYBRID_SIG_LEN
    )

    aad = build_p2p_signal_aad(
        str(dm_id),
        str(payload.transfer_id),
        str(auth.user.id),
        payload.epoch,
    )
    if not await sig_verify_async(
        sender_key.ik_sig_pub,
        aad + b"|" + nonce + ciphertext,
        sender_sig,
        domain_prefix=P2P_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig over P2P signal",
        )

    event_payload = {
        "dm_id": str(dm_id),
        "transfer_id": str(payload.transfer_id),
        "sender_user_id": str(auth.user.id),
        "sender_device_id": str(payload.sender_device_id),
        "target_user_id": str(payload.target_user_id),
        "target_device_id": str(payload.target_device_id) if payload.target_device_id else None,
        "signal_type": payload.signal_type,
        "epoch": payload.epoch,
        "nonce": b64_encode(nonce),
        "ciphertext": b64_encode(ciphertext),
        "sender_sig": b64_encode(sender_sig),
    }

    if target_user.is_remote:
        remote_domain = target_user.home_domain.strip().lower()
        remote_username = effective_username(target_user).lower()
        allowed, deny_reason = await check_dm_domain_allowed(
            db,
            remote_domain,
            local_user_id=auth.user.id,
            peer_handle=format_user_handle(target_user),
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=deny_reason or "federation_denied",
            )
        caller_handle = format_user_handle(auth.user)
        sender_device_bundle = {
            "device_id": str(sender_key.device_id),
            "ik_sig_pub": b64_encode(sender_key.ik_sig_pub),
            "dk_kem_pub": b64_encode(sender_key.dk_kem_pub),
            "device_self_sig": b64_encode(sender_key.device_self_sig),
            "fingerprint_sha384": sender_key.fingerprint_sha384,
        }
        s2s_body = json.dumps(
            {
                **event_payload,
                "from_user_id": str(auth.user.id),
                "from_username": auth.user.username.lower(),
                "from_domain": auth.user.home_domain.lower(),
                "from_display_name": auth.user.display_name,
                "from_handle": caller_handle,
                "to_username": remote_username,
                "devices": [sender_device_bundle],
            },
            separators=(",", ":"),
        ).encode("utf-8")
        try:
            resp = await signed_s2s_call(
                request.app.state,
                db,
                target_domain=remote_domain,
                method="POST",
                endpoint_path="/api/v1/federation/dm/p2p/signal",
                body_bytes=s2s_body,
            )
        except FederationTransportError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed relaying P2P signal to peer: {type(exc).__name__}",
            ) from exc
        if not (200 <= resp.status_code < 300):
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Remote peer rejected P2P signal (HTTP {resp.status_code})",
            )
        return DmP2pSignalResponse(ok=True, relayed="federated")

    await db.close()
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.send_to_user(
            target_user.id,
            "dm_p2p_signal",
            event_payload,
            device_id=payload.target_device_id,
        )
    return DmP2pSignalResponse(ok=True, relayed="local")


# ---------------------------------------------------------------------------
# Optional ICE (STUN / coturn HMAC-SHA1 TURN) Configuration
# ---------------------------------------------------------------------------


@router.get("/p2p/ice-servers", response_model=IceServersResponse)
async def get_p2p_ice_servers(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
) -> IceServersResponse:
    """Return operator-configured STUN/TURN ICE servers (empty list by default)."""
    ensure_not_bot(auth, "Bots cannot request ICE server configuration")
    ensure_not_guest(auth, "Guests cannot request ICE server configuration")
    cfg: Settings = request.app.state.settings
    servers: list[IceServerEntry] = []

    stun_urls = _split_csv_urls(cfg.p2p_stun_urls)
    if stun_urls:
        servers.append(IceServerEntry(urls=stun_urls))

    turn_urls = _split_csv_urls(cfg.p2p_turn_urls)
    turn_secret = cfg.p2p_turn_secret.get_secret_value().strip()
    if turn_urls and turn_secret:
        exp = int(time.time()) + int(cfg.p2p_turn_ttl_seconds)
        username = f"{exp}:{auth.user.id}"
        mac = hmac.new(
            turn_secret.encode("utf-8"),
            username.encode("utf-8"),
            hashlib.sha1,
        ).digest()
        credential = base64.b64encode(mac).decode("ascii")
        servers.append(
            IceServerEntry(
                urls=turn_urls,
                username=username,
                credential=credential,
            )
        )
    return IceServersResponse(ice_servers=servers)


# ---------------------------------------------------------------------------
# Zero-IP-Disclosure Home-Server LiveKit WebSocket Relay
# ---------------------------------------------------------------------------


async def _handle_call_ws_relay(
    websocket: WebSocket,
    dm_id: UUID,
    relay_id: str,
    subpath: str = "",
) -> None:
    cfg: Settings = websocket.app.state.settings
    relay_reg = get_call_ws_relay_registry(websocket.app.state)
    entry = relay_reg.claim(relay_id, dm_id)
    if entry is None:
        await websocket.close(code=4401)
        return

    dm_calls = get_dm_calls_manager(websocket.app.state)
    active_call = await dm_calls.aget_call(dm_id)
    if active_call is None or active_call.call_id != entry.call_id:
        relay_reg.discard(relay_id)
        await websocket.close(code=4404)
        return

    connector = getattr(websocket.app.state, "ws_relay_connector", None)
    try:
        norm_base, resolved_ips = await asyncio.to_thread(
            _validate_remote_livekit_ws_url,
            entry.remote_ws_url,
            allowlist=cfg.federation_allowlist_hosts,
            resolve_dns=connector is None,
        )
        target_url = _build_safe_relay_target_url(
            norm_base, subpath, websocket.url.query or ""
        )
    except (SsrfValidationError, ValueError):
        relay_reg.discard(relay_id)
        await websocket.close(code=4403)
        return

    await websocket.accept()
    entry.active_sockets.add(websocket)
    upstream: Any = None
    try:
        if connector is not None:
            upstream = await connector(target_url)
        else:
            import socket
            from urllib.parse import urlsplit

            import websockets

            parsed_target = urlsplit(target_url)
            target_host = parsed_target.hostname or ""
            target_port = parsed_target.port or (443 if parsed_target.scheme == "wss" else 80)
            pinned_ip = resolved_ips[0] if resolved_ips else target_host
            sock = await asyncio.to_thread(
                socket.create_connection,
                (pinned_ip, target_port),
                10,
            )
            connect_kwargs: dict[str, Any] = {
                "sock": sock,
                "proxy": None,
                "open_timeout": 10,
                "max_size": 256 * 1024,
            }
            if parsed_target.scheme == "wss":
                connect_kwargs["server_hostname"] = target_host
            upstream = await websockets.connect(target_url, **connect_kwargs)
        entry.active_sockets.add(upstream)

        async def _client_to_upstream() -> None:
            while True:
                msg = await websocket.receive()
                if msg.get("type") == "websocket.disconnect":
                    return
                if "text" in msg and msg["text"] is not None:
                    await upstream.send(msg["text"])
                elif "bytes" in msg and msg["bytes"] is not None:
                    await upstream.send(msg["bytes"])

        async def _upstream_to_client() -> None:
            async for data in upstream:
                if isinstance(data, bytes):
                    await websocket.send_bytes(data)
                else:
                    await websocket.send_text(str(data))

        t1 = asyncio.create_task(_client_to_upstream())
        t2 = asyncio.create_task(_upstream_to_client())
        async with asyncio.timeout(3600):
            done, pending = await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
        for task in pending:
            task.cancel()
        for task in pending:
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await task
        for task in done:
            with contextlib.suppress(WebSocketDisconnect, Exception):
                task.result()
    except (WebSocketDisconnect, Exception):
        logger.debug("call WS relay session closed", extra={"dm_id": str(dm_id)})
    finally:
        entry.active_sockets.discard(websocket)
        if upstream is not None:
            entry.active_sockets.discard(upstream)
            with contextlib.suppress(Exception):
                await upstream.close()
        with contextlib.suppress(Exception):
            await websocket.close()
        relay_reg.discard(relay_id)


@router.websocket("/dms/{dm_id}/call/ws-relay/{relay_id}")
async def call_ws_relay_root(
    websocket: WebSocket,
    dm_id: UUID,
    relay_id: str,
) -> None:
    """Single-use home-server WebSocket relay for non-peered federated 1:1 DM calls."""
    await _handle_call_ws_relay(websocket, dm_id, relay_id, subpath="")


@router.websocket("/dms/{dm_id}/call/ws-relay/{relay_id}/{subpath:path}")
async def call_ws_relay_subpath(
    websocket: WebSocket,
    dm_id: UUID,
    relay_id: str,
    subpath: str,
) -> None:
    """Single-use home-server WebSocket relay forwarding LiveKit signaling subpaths."""
    await _handle_call_ws_relay(websocket, dm_id, relay_id, subpath=subpath)

"""Phase 8: Post-quantum trusted-server federation router.

Exposes:
- ``GET /.well-known/campfire-server`` (discovery)
- Signed S2S endpoints (``/api/v1/federation/users/*``, ``friend-requests``, ``dm/deliver``)
- Local user endpoints (``GET /api/v1/federation/peers``, ``POST /api/v1/federation/passports``)
- Guest endpoints (``guest/exchange``, ``channels/{id}/guest/enter``, ``guest/leave``)
- Admin endpoints (``/api/v1/admin/federation/*``, ``admin/channels/{id}/federation-peers``)
"""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import secrets
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse, StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Attachment,
    Channel,
    ChannelFederationPeer,
    ChannelKeyEnvelope,
    ChannelKeyEpoch,
    ChannelMember,
    DmDeliveryReceipt,
    DmParticipant,
    DmThread,
    FederatedDomainRule,
    FederatedGuestGrant,
    FederatedPeer,
    FederationConstellation,
    FederationDmOutbox,
    FederationReplayNonce,
    FederationSpamSignal,
    Friendship,
    Message,
    ModerationLog,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
    default_discoverability_for_policy,
    effective_user_discoverability,
    effective_username,
    format_user_handle,
)
from campfire_server.federation.crypto import (
    PASSPORT_MAX_TTL_SECONDS,
    S2S_NONCE_TTL_SECONDS,
    make_federated_dm_id,
    make_federated_dm_pair_key,
    mint_guest_passport,
    verify_guest_passport_token,
    verify_s2s_request,
)
from campfire_server.federation.service import (
    GUEST_GRANT_TTL_SECONDS,
    GuestEvictionPlan,
    can_guest_access_channel,
    check_dm_domain_allowed,
    compute_guest_min_epoch,
    discover_and_verify_peer,
    execute_guest_eviction_post_commit,
    fetch_and_sync_remote_user,
    flush_federation_outbox,
    list_guest_accessible_channels,
    revoke_all_peer_guests,
    revoke_guest_channel_grant,
    revoke_guest_grants_matching,
    upsert_shadow_user_and_keys,
)
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    CEK_ENVELOPE_SIG_DOMAIN,
    HYBRID_KEM_CT_LEN,
    HYBRID_SIG_LEN,
    MSG_SIG_DOMAIN,
    P2P_SIG_DOMAIN,
    PQC_SUITE_VERSION,
    build_cek_envelope_aad,
    build_message_aad,
    build_p2p_signal_aad,
    canonical_json_compact,
    sig_verify_async,
)
from campfire_server.rooms.dm_calls import (
    DmCallConflictError,
    DmCallManager,
    DmCallNotFoundError,
)
from campfire_server.rooms.livekit_service import LiveKitServiceProtocol, build_room_name
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.friends import format_handle, is_pair_blocked, parse_canonical_handle
from campfire_server.routers.schemas import MessageType, UserPublic
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.server_secrets import decrypt_mod_log_note, encrypt_mod_log_note
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import (
    b64_encode,
    create_access_token,
    decode_b64_bytes,
    ensure_utc,
    hash_opaque_token,
)
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.federation")

router = APIRouter(tags=["federation"])

DmPolicyType = Literal["local_only", "peered_only", "constellation", "open"]
PeerStatusType = Literal["peered", "suspended"]
DomainRuleType = Literal["allow", "block"]
_MAX_CIPHERTEXT_BYTES = 64 * 1024
_MAX_RATCHET_HEADER_BYTES = 8192
_MIN_WRAPPED_CEK_BYTES = AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN
_MAX_WRAPPED_CEK_BYTES = 256
_MAX_FEDERATED_EPOCH_JUMP = 16
_MAX_FEDERATED_ATTACHMENTS = 10
_MAX_FEDERATED_ATTACHMENT_BYTES = 60 * 1024 * 1024
_MAX_P2P_CIPHERTEXT_BYTES = 32 * 1024
_VALID_P2P_SIGNAL_TYPES = frozenset(
    {"offer", "accept", "decline", "cancel", "sdp_offer", "sdp_answer", "ice_candidate"}
)


def _parse_required_uuid(body: dict[str, Any], field_name: str) -> UUID:
    raw = body.get(field_name)
    if raw is None or not str(raw).strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Missing required field '{field_name}'",
        )
    try:
        return UUID(str(raw))
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid UUID for field '{field_name}'",
        ) from exc


def _parse_required_int(body: dict[str, Any], field_name: str) -> int:
    raw = body.get(field_name)
    if raw is None or isinstance(raw, bool):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Missing required integer field '{field_name}'",
        )
    try:
        return int(raw)
    except (ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid integer for field '{field_name}'",
        ) from exc


def _parse_required_str(body: dict[str, Any], field_name: str) -> str:
    raw = body.get(field_name)
    if not isinstance(raw, str) or not raw.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Missing required field '{field_name}'",
        )
    return raw.strip()


def _get_guest_channel_scopes(app_state: Any) -> dict[str, tuple[UUID, datetime]]:
    scopes = getattr(app_state, "guest_channel_scopes", None)
    if scopes is None:
        scopes = {}
        app_state.guest_channel_scopes = scopes
    return scopes


def prune_expired_guest_channel_scopes(app_state: Any) -> int:
    """Reap expired in-memory ``guest_channel_scopes`` entries (called by background reaper)."""
    scopes = getattr(app_state, "guest_channel_scopes", None)
    if not scopes:
        return 0
    now = datetime.now(UTC)
    expired = [sid for sid, (_, exp) in list(scopes.items()) if exp <= now]
    for sid in expired:
        scopes.pop(sid, None)
    return len(expired)


async def _set_guest_channel_scope(
    app_state: Any,
    session_id: UUID,
    channel_id: UUID,
    expires_at: datetime,
) -> None:
    room_backend = getattr(app_state, "room_backend", None)
    skey = str(session_id).lower()
    if room_backend is not None:
        payload = {
            "channel_id": str(channel_id),
            "expires_at": ensure_utc(expires_at).isoformat(),
        }

        def _mut(_state: dict[str, Any]) -> tuple[dict[str, Any], None]:
            return payload, None

        await room_backend.update_room_atomic(f"gscope:{skey}", _mut)
        return
    scopes = _get_guest_channel_scopes(app_state)
    scopes[skey] = (channel_id, expires_at)


async def _get_guest_channel_scope(app_state: Any, session_id: UUID | None) -> UUID | None:
    if session_id is None:
        return None
    skey = str(session_id).lower()
    room_backend = getattr(app_state, "room_backend", None)
    if room_backend is not None:
        raw = await room_backend.get_room(f"gscope:{skey}")
        if not raw or "channel_id" not in raw or "expires_at" not in raw:
            return None
        try:
            exp = ensure_utc(datetime.fromisoformat(str(raw["expires_at"])))
            if exp <= datetime.now(UTC):
                await room_backend.delete_room(f"gscope:{skey}")
                return None
            return UUID(str(raw["channel_id"]))
        except (ValueError, TypeError):
            return None
    scopes = _get_guest_channel_scopes(app_state)
    entry = scopes.get(skey)
    if entry is None:
        return None
    if entry[1] <= datetime.now(UTC):
        scopes.pop(skey, None)
        return None
    return entry[0]


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------


class WellKnownFederationResponse(BaseModel):
    domain: str
    api_base_url: str
    api_version: str
    pqc_suite_version: str
    server_sig_fingerprint_sha384: str
    federation_enabled: bool
    constellation_nexus_ids: list[str] = Field(default_factory=list)


DiscoverabilityType = Literal["leases_only", "constellation", "anyone"]
FederationPostureType = Literal["isolated", "peered_cards", "constellation", "open"]
_DISCOVERABILITY_RANK: dict[str, int] = {
    "leases_only": 0,
    "constellation": 1,
    "anyone": 2,
}


def derive_federation_posture(server_cfg: ServerSettings) -> FederationPostureType:
    if not bool(server_cfg.federation_enabled):
        return "isolated"
    policy = (server_cfg.dm_federation_policy or "peered_only").strip().lower()
    if policy == "local_only":
        return "isolated"
    if policy == "constellation":
        return "constellation"
    if policy == "open":
        return "open"
    return "peered_cards"


def _is_user_discoverable_to_tier(
    *,
    user_setting: str | None,
    server_ceiling: str | None,
    trust_tier: str,
) -> bool:
    u_rank = _DISCOVERABILITY_RANK.get(user_setting or "leases_only", 0)
    s_rank = _DISCOVERABILITY_RANK.get(server_ceiling or "leases_only", 0)
    eff_rank = min(u_rank, s_rank)
    if eff_rank == 0:
        return False
    if eff_rank == 1:
        return trust_tier in ("peered", "constellation")
    return trust_tier in ("peered", "constellation", "open")


class FederationSettingsPublic(BaseModel):
    federation_enabled: bool
    dm_federation_policy: DmPolicyType
    allow_contact_card_dms: bool = False
    default_federation_discoverability: DiscoverabilityType = "leases_only"
    allow_nexus_domain_fallback: bool = False
    effective_contact_card_dms_allowed: bool = False
    federation_posture: FederationPostureType = "peered_cards"
    min_constellation_domain_age_hours: int = 0
    s2s_intro_pow_difficulty_bits: int = 0
    s2s_intro_pow_mode: Literal["fixed", "auto"] = "fixed"
    s2s_cold_intro_origin_limit_per_hour: int = 15
    s2s_cold_intro_sender_limit_per_hour: int = 4
    max_pending_inbound_requests_per_origin: int = 25
    spam_circuit_breaker_unique_users: int = 3
    spam_circuit_breaker_cooldown_days: int = 7


class FederationSettingsPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    federation_enabled: bool | None = None
    dm_federation_policy: DmPolicyType | None = None
    allow_contact_card_dms: bool | None = None
    default_federation_discoverability: DiscoverabilityType | None = None
    allow_nexus_domain_fallback: bool | None = None
    federation_posture: FederationPostureType | None = None
    min_constellation_domain_age_hours: int | None = Field(default=None, ge=0, le=720)
    s2s_intro_pow_difficulty_bits: int | None = Field(default=None, ge=0, le=24)
    s2s_intro_pow_mode: Literal["fixed", "auto"] | None = None
    s2s_cold_intro_origin_limit_per_hour: int | None = Field(default=None, ge=1, le=1000)
    s2s_cold_intro_sender_limit_per_hour: int | None = Field(default=None, ge=1, le=200)
    max_pending_inbound_requests_per_origin: int | None = Field(default=None, ge=1, le=1000)
    spam_circuit_breaker_unique_users: int | None = Field(default=None, ge=0, le=100)
    spam_circuit_breaker_cooldown_days: int | None = Field(default=None, ge=1, le=365)


class PeerPublic(BaseModel):
    domain: str
    base_url: str
    community_name: str
    fingerprint_sha384: str
    status: PeerStatusType
    allow_campfires: bool
    allow_text_channels: bool
    allow_stream_broadcast: bool
    max_concurrent_guests: int
    verified_at: datetime
    created_at: datetime
    updated_at: datetime


class PeerSummaryPublic(BaseModel):
    domain: str
    community_name: str
    fingerprint_sha384: str
    status: PeerStatusType
    allow_campfires: bool
    allow_text_channels: bool
    allow_stream_broadcast: bool
    max_concurrent_guests: int


class AddPeerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    domain: Annotated[str, Field(min_length=1, max_length=255)]
    base_url: str | None = Field(default=None, max_length=512)
    expected_fingerprint_sha384: str | None = Field(default=None, min_length=96, max_length=96)
    allow_campfires: bool = False
    allow_text_channels: bool = False
    allow_stream_broadcast: bool = False
    max_concurrent_guests: int = Field(default=4, ge=0, le=64)


class UpdatePeerRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    allow_campfires: bool | None = None
    allow_text_channels: bool | None = None
    allow_stream_broadcast: bool | None = None
    max_concurrent_guests: int | None = Field(default=None, ge=0, le=64)


class DomainRuleInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    rule: DomainRuleType
    reason: str | None = Field(default=None, max_length=512)
    expires_in_days: int | None = Field(default=None, ge=1, le=365)


class DomainRulePublic(BaseModel):
    domain: str
    rule: DomainRuleType
    reason: str | None = None
    expires_at: datetime | None = None
    created_by: UUID | None = None
    created_at: datetime
    updated_at: datetime


class SpamSignalDomainSummary(BaseModel):
    origin_domain: str
    unique_reporters_24h: int
    total_signals: int
    latest_signal_at: datetime
    issuer_nexus_id: str | None = None
    issuer_nexus_url: str | None = None
    is_blocked: bool = False
    block_expires_at: datetime | None = None
    block_reason: str | None = None


class ReportSpamToNexusRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reason: str = Field(default="spam", min_length=2, max_length=64)
    details: str = Field(default="", max_length=2000)
    nexus_url: str | None = Field(default=None, max_length=512)


class ReportSpamToNexusResponse(BaseModel):
    ok: bool = True
    domain: str
    nexus_url: str
    report_id: str | None = None
    status: str = "open"


class ChannelFederationPeersBody(BaseModel):
    model_config = ConfigDict(extra="forbid")

    peer_domains: list[str] = Field(default_factory=list, max_length=256)


class ChannelFederationPeersPublic(BaseModel):
    channel_id: UUID
    federation_access: str
    peer_domains: list[str]


class MintPassportRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_domain: Annotated[str, Field(min_length=1, max_length=255)]
    channel_id: UUID | None = None
    ttl_seconds: int = Field(default=PASSPORT_MAX_TTL_SECONDS, ge=30, le=PASSPORT_MAX_TTL_SECONDS)


class MintPassportResponse(BaseModel):
    passport: str
    target_domain: str
    expires_in_seconds: int
    exp: int
    jti: str


class GuestExchangeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    passport: Annotated[str, Field(min_length=16, max_length=32768)]


class GuestChannelSummary(BaseModel):
    id: UUID
    name: str
    type: str
    federation_access: str
    current_key_epoch: int
    max_occupants: int
    scene_id: str | None = None


class GuestExchangeResponse(BaseModel):
    access_token: str
    expires_in_seconds: int
    user: UserPublic
    device_id: UUID
    peer_domain: str
    allow_stream_broadcast: bool = False
    accessible_channels: list[GuestChannelSummary]


class GuestEnterResponse(BaseModel):
    channel_id: UUID
    min_epoch: int
    current_key_epoch: int
    cek_rotation_required: bool
    expires_at: datetime


class GuestLeaveResponse(BaseModel):
    channel_id: UUID
    left: bool
    cek_rotation_required: bool


class OutboxItemPublic(BaseModel):
    id: UUID
    target_domain: str
    endpoint_path: str
    status: str
    attempts: int
    max_attempts: int
    next_attempt_at: datetime
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime


class OutboxRetryResponse(BaseModel):
    delivered: int
    retried: int
    failed: int


def _peer_to_public(row: FederatedPeer) -> PeerPublic:
    return PeerPublic(
        domain=row.domain,
        base_url=row.base_url,
        community_name=row.community_name,
        fingerprint_sha384=row.fingerprint_sha384,
        status=row.status,  # type: ignore[arg-type]
        allow_campfires=row.allow_campfires,
        allow_text_channels=row.allow_text_channels,
        allow_stream_broadcast=row.allow_stream_broadcast,
        max_concurrent_guests=row.max_concurrent_guests,
        verified_at=row.verified_at,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _norm_domain(raw: str) -> str:
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned or len(cleaned) > 255 or "/" in cleaned or "@" in cleaned or " " in cleaned:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid domain name",
        )
    return cleaned


def _public_api_base(cfg: Settings) -> str:
    if cfg.public_base_url and cfg.public_base_url.strip():
        return cfg.public_base_url.strip().rstrip("/")
    domain = cfg.home_domain.strip().lower()
    scheme = "http" if domain in cfg.federation_allowlist_hosts else "https"
    return f"{scheme}://{domain}"


# ---------------------------------------------------------------------------
# 1. Discovery
# ---------------------------------------------------------------------------


@router.get("/.well-known/campfire-server", response_model=WellKnownFederationResponse)
async def well_known_campfire_server(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> WellKnownFederationResponse:
    """Federation discovery document pointing to this server's API & PQ key fingerprint."""
    cfg: Settings = request.app.state.settings
    server_cfg = await db.get(ServerSettings, 1)
    fed_enabled = bool(server_cfg.federation_enabled) if server_cfg is not None else True
    from campfire_server.federation.constellation import get_advertised_constellation_nexus_ids

    adv_nexus_ids = await get_advertised_constellation_nexus_ids(db)
    return WellKnownFederationResponse(
        domain=cfg.home_domain.strip().lower(),
        api_base_url=_public_api_base(cfg),
        api_version=cfg.api_version,
        pqc_suite_version=PQC_SUITE_VERSION,
        server_sig_fingerprint_sha384=request.app.state.server_sig_fingerprint_sha384,
        federation_enabled=fed_enabled,
        constellation_nexus_ids=adv_nexus_ids,
    )


# ---------------------------------------------------------------------------
# 2. Signed Server-to-Server (S2S) Endpoints
# ---------------------------------------------------------------------------


async def _authorize_s2s_user_lookup(
    request: Request,
    db: AsyncSession,
    verified: Any,
    user: User | None,
) -> User:
    """Enforce per-user discoverability + server ceiling with enumeration-safe 403."""
    if user is None or user.status != "active" or user.is_banned:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="peer_not_trusted",
        )
    server_cfg = await db.get(ServerSettings, 1)
    ceiling = (
        getattr(server_cfg, "default_federation_discoverability", "leases_only")
        if server_cfg is not None
        else "leases_only"
    )
    user_setting = effective_user_discoverability(user)

    from campfire_server.federation.constellation import (
        INTRO_TOKEN_HEADER,
        has_any_active_lease_for_user_and_domain,
        peek_valid_contact_card,
    )

    # Always allow if the origin holds an active user-pair lease or valid contact card intro.
    if verified.trust_tier in ("lease", "contact_card_intro"):
        has_lease = (
            await has_any_active_lease_for_user_and_domain(db, user.id, verified.origin_domain)
            if verified.trust_tier == "lease"
            else False
        )
        tok = (request.headers.get(INTRO_TOKEN_HEADER) or "").strip()
        has_card = await peek_valid_contact_card(db, user.id, tok) if tok else False
        if has_lease or has_card:
            return user
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="peer_not_trusted",
        )

    # Explicitly peered domains can look up users whose reachability is peered_servers+
    # (unless the user explicitly overrode discoverability to leases_only).
    if verified.trust_tier == "peered":
        if bool(getattr(user, "federation_discoverability_override", False)):
            if getattr(user, "federation_discoverability", "leases_only") != "leases_only":
                return user
        else:
            mode = (
                getattr(user, "inbound_reachability", "peered_servers") or "peered_servers"
            ).strip().lower()
            if mode not in ("friends_only", "contact_card_only"):
                return user
    elif _is_user_discoverable_to_tier(
        user_setting=user_setting,
        server_ceiling=ceiling,
        trust_tier=verified.trust_tier,
    ):
        return user

    # Even for peered/constellation/open peers, allow if the specific user granted a lease/card.
    if await has_any_active_lease_for_user_and_domain(db, user.id, verified.origin_domain):
        return user
    tok = (request.headers.get(INTRO_TOKEN_HEADER) or "").strip()
    if tok and await peek_valid_contact_card(db, user.id, tok):
        return user
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="peer_not_trusted",
    )


@router.get("/api/v1/federation/users/{username}/keys")
async def s2s_get_user_keys(
    username: str,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Return a local non-bot, non-remote user's active PQ device keys to a verified peer."""
    verified = await verify_s2s_request(
        request, db, require_peered=False, allow_contact_card_intro=True
    )
    await acheck_rate_limit(
        request,
        "federation_s2s_user_lookup",
        limit=60,
        window_seconds=60,
        extra_key=verified.origin_domain,
        include_ip=False,
    )
    uname = username.strip().lower()
    user = (
        await db.execute(
            select(User).where(
                User.username == uname,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
            )
        )
    ).scalar_one_or_none()
    user = await _authorize_s2s_user_lookup(request, db, verified, user)
    keys = (
        await db.execute(
            select(UserIdentityKey)
            .where(
                UserIdentityKey.user_id == user.id,
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(UserIdentityKey.created_at.asc())
        )
    ).scalars().all()
    return {
        "user_id": str(user.id),
        "username": user.username,
        "home_domain": user.home_domain.lower(),
        "handle": format_handle(user.username, user.home_domain),
        "display_name": user.display_name,
        "has_avatar": bool(user.avatar_sha256),
        "avatar_sha256": user.avatar_sha256 if user.avatar_sha256 else None,
        "devices": [
            {
                "device_id": str(k.device_id),
                "ik_sig_pub": b64_encode(k.ik_sig_pub),
                "dk_kem_pub": b64_encode(k.dk_kem_pub),
                "device_self_sig": b64_encode(k.device_self_sig),
                "fingerprint_sha384": k.fingerprint_sha384,
            }
            for k in keys
        ],
    }


@router.get("/api/v1/federation/users/{username}/avatar")
async def s2s_get_user_avatar(
    username: str,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Serve a local user's avatar to a verified federated peer."""
    verified = await verify_s2s_request(
        request, db, require_peered=False, allow_contact_card_intro=True
    )
    await acheck_rate_limit(
        request,
        "federation_s2s_user_lookup",
        limit=60,
        window_seconds=60,
        extra_key=verified.origin_domain,
        include_ip=False,
    )
    uname = username.strip().lower()
    user = (
        await db.execute(
            select(User).where(
                User.username == uname,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
            )
        )
    ).scalar_one_or_none()
    user = await _authorize_s2s_user_lookup(request, db, verified, user)
    row = (
        await db.execute(
            select(User.avatar_bytes, User.avatar_mime, User.avatar_sha256).where(
                User.id == user.id
            )
        )
    ).first()
    if row is None or not row[0] or not row[2]:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Avatar not found",
        )
    avatar_bytes, avatar_mime, avatar_sha256 = row
    return Response(
        content=avatar_bytes,
        media_type=avatar_mime or "image/png",
        headers={
            "ETag": f'"{avatar_sha256}"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        },
    )


@router.post("/api/v1/federation/friend-requests")
async def s2s_receive_friend_request(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Any:
    """Receive a signed cross-server friend request, accept, or removal action."""
    verified = await verify_s2s_request(
        request, db, require_peered=False, allow_contact_card_intro=True
    )
    try:
        body = json.loads(verified.raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object",
        )

    action = str(body.get("action") or "request").strip().lower()
    from_username = str(body.get("from_username") or "").strip().lower()
    from_domain = str(body.get("from_domain") or "").strip().lower()
    to_username = str(body.get("to_username") or "").strip().lower()
    raw_intro = body.get("intro_token")
    intro_tok = raw_intro if isinstance(raw_intro, str) and raw_intro.strip() else None

    if from_domain != verified.origin_domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_domain must match signed X-Campfire-Origin-Domain",
        )

    # Preserve non-request action rejection for contact_card_intro BEFORE target lookup (no enum).
    if verified.trust_tier == "contact_card_intro" and action != "request":
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="valid_contact_card_required",
        )

    from campfire_server.db.models import UserContactCard
    from campfire_server.federation.constellation import has_active_dm_lease
    from campfire_server.federation.pow import (
        INTRO_POW_DIFFICULTY_HEADER,
        INTRO_POW_HEADER,
        effective_intro_pow_bits,
        get_cold_intro_load_tracker,
        verify_intro_pow,
    )
    from campfire_server.routers.portals_party import hash_intro_token
    from campfire_server.security.tokens import ensure_utc

    _sentinel_uid = UUID(int=0)

    async def _deny_non_peered_uniform() -> None:
        # Constant-shape dummy reachability work + negative-lookup budget to close CF-6 enum.
        _ = hash_intro_token(intro_tok or "dummy")
        await db.execute(
            select(UserContactCard.id)
            .where(UserContactCard.user_id == _sentinel_uid)
            .limit(1)
        )
        await acheck_rate_limit(
            request,
            "federation_s2s_neg_lookup",
            limit=10,
            window_seconds=3600,
            extra_key=verified.origin_domain,
            include_ip=False,
        )
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="reachability_denied",
        )

    server_cfg = await db.get(ServerSettings, 1)
    target = (
        await db.execute(
            select(User).where(
                User.username == to_username,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    from_handle = f"{from_username}@{from_domain}"
    allowed, reason = await check_dm_domain_allowed(
        db,
        from_domain,
        trust_tier=verified.trust_tier,
        local_user_id=target.id if target is not None else None,
        peer_handle=from_handle if target is not None else None,
        has_intro_token=bool(intro_tok),
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=reason or "federation_denied",
        )

    now = datetime.now(UTC)
    existing_edge = (
        (
            await db.execute(
                select(Friendship).where(
                    Friendship.user_id == target.id,
                    Friendship.peer_handle == from_handle,
                )
            )
        ).scalar_one_or_none()
        if target is not None
        else None
    )
    peer_row = await db.get(FederatedPeer, from_domain)
    is_peered = peer_row is not None and peer_row.status == "peered"
    dom_rule = await db.get(FederatedDomainRule, from_domain)
    is_allow_rule = False
    if dom_rule is not None and dom_rule.rule == "allow":
        r_exp = getattr(dom_rule, "expires_at", None)
        is_allow_rule = r_exp is None or ensure_utc(r_exp) > now
    has_active_lease = (
        await has_active_dm_lease(db, target.id, from_handle, from_domain)
        if target is not None
        else False
    )

    is_cold_unpeered_intro = (
        action == "request"
        and not is_peered
        and not is_allow_rule
        and not has_active_lease
        and (existing_edge is None or existing_edge.status == "pending_in")
    )

    # Phase 29 (CF-7): Domain-age probation BEFORE target lookup to prevent side-channel leaks.
    if (
        is_cold_unpeered_intro
        and verified.trust_tier == "constellation"
        and not intro_tok
        and verified.voucher_admission_tier != "curated"
    ):
        min_age_hours = int(
            getattr(server_cfg, "min_constellation_domain_age_hours", 0) or 0
        )
        if min_age_hours > 0:
            first_seen = verified.voucher_domain_first_seen_at
            age_seconds = (int(time.time()) - int(first_seen)) if first_seen is not None else 0
            if age_seconds < min_age_hours * 3600:
                await db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="domain_in_probation",
                )

    # Phase 29 (CF-7): Stateless SHA-384 intro PoW BEFORE target lookup.
    if (
        is_cold_unpeered_intro
        and verified.trust_tier not in ("peered", "lease", "contact_card_intro")
        and not intro_tok
        and not (
            verified.trust_tier == "constellation"
            and verified.voucher_admission_tier == "curated"
        )
    ):
        get_cold_intro_load_tracker(request.app.state).record()
        req_pow_bits = effective_intro_pow_bits(request.app.state, server_cfg)
        if req_pow_bits > 0:
            pow_hdr = request.headers.get(INTRO_POW_HEADER)
            pow_ok = verify_intro_pow(
                pow_hdr,
                required_bits=req_pow_bits,
                origin_domain=verified.origin_domain,
                target_domain=verified.target_domain,
                from_handle=from_handle,
                to_username=to_username,
                timestamp=verified.timestamp,
                s2s_nonce=verified.nonce,
            )
            if not pow_ok:
                await db.rollback()
                return JSONResponse(
                    status_code=status.HTTP_428_PRECONDITION_REQUIRED,
                    content={
                        "detail": {
                            "error": "intro_pow_required",
                            "difficulty_bits": req_pow_bits,
                        }
                    },
                    headers={INTRO_POW_DIFFICULTY_HEADER: str(req_pow_bits)},
                )

    # Phase 29 (CF-7): Dedicated cold-intro budgets (strictly separate from active DM leases).
    if is_cold_unpeered_intro:
        origin_limit = int(
            getattr(server_cfg, "s2s_cold_intro_origin_limit_per_hour", 15) or 15
        )
        sender_limit = int(
            getattr(server_cfg, "s2s_cold_intro_sender_limit_per_hour", 4) or 4
        )
        max_pending = int(
            getattr(server_cfg, "max_pending_inbound_requests_per_origin", 25) or 25
        )
        await acheck_rate_limit(
            request,
            "federation_s2s_cold_intro_origin",
            limit=origin_limit,
            window_seconds=3600,
            extra_key=verified.origin_domain,
            include_ip=False,
        )
        await acheck_rate_limit(
            request,
            "federation_s2s_cold_intro_sender",
            limit=sender_limit,
            window_seconds=3600,
            extra_key=from_handle,
            include_ip=False,
        )
        if existing_edge is None:
            pending_count = int(
                (
                    await db.execute(
                        select(func.count(Friendship.id)).where(
                            Friendship.peer_domain == verified.origin_domain,
                            Friendship.status == "pending_in",
                        )
                    )
                ).scalar_one()
                or 0
            )
            if pending_count >= max_pending:
                await db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="pending_inbound_requests_limit_exceeded",
                )

    # Phase 29 (CF-6): Uniform 403 reachability_denied for missing/unreachable non-peered targets.
    if target is None:
        if verified.trust_tier != "peered":
            await _deny_non_peered_uniform()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found",
        )

    # Never override or leak local user's block.
    if existing_edge is not None and existing_edge.status == "blocked":
        return {"ok": True, "status": "ignored"}

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)

    if verified.trust_tier == "contact_card_intro":
        if existing_edge is not None:
            await _deny_non_peered_uniform()
        from campfire_server.federation.constellation import peek_valid_contact_card

        if not await peek_valid_contact_card(db, target.id, intro_tok):
            await _deny_non_peered_uniform()

    if action == "remove":
        from campfire_server.db.models import FederatedDmLease

        await db.execute(
            delete(FederatedDmLease).where(
                FederatedDmLease.local_user_id == target.id,
                FederatedDmLease.peer_handle == from_handle.strip().lower(),
            )
        )
        if existing_edge is not None:
            peer_uid = existing_edge.peer_user_id
            await db.delete(existing_edge)
            await db.commit()
            if ws_hub is not None and peer_uid is not None:
                await ws_hub.send_to_user(
                    target.id,
                    "friend_removed",
                    {"peer_user_id": str(peer_uid)},
                )
        else:
            await db.commit()
        return {"ok": True, "status": "removed"}

    if action == "accept" and (existing_edge is None or existing_edge.status != "pending_out"):
        if verified.trust_tier != "peered":
            await _deny_non_peered_uniform()
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND
            if existing_edge is None
            else status.HTTP_403_FORBIDDEN,
            detail="No pending outbound friend request to accept",
        )

    # Ensure remote shadow user exists and device keys are verified.
    raw_from_uid = body.get("from_user_id")
    raw_devices = body.get("devices")
    if raw_from_uid and isinstance(raw_devices, list):
        from_uid = _parse_required_uuid(body, "from_user_id")
        remote_user = await upsert_shadow_user_and_keys(
            db,
            remote_user_id=from_uid,
            remote_username=from_username,
            remote_domain=from_domain,
            display_name=str(body.get("from_display_name") or from_username),
            devices=raw_devices,
            avatar_sha256=body.get("avatar_sha256"),
        )
    else:
        remote_user, _ = await fetch_and_sync_remote_user(
            request,
            db,
            remote_username=from_username,
            remote_domain=from_domain,
        )
    if remote_user.is_banned or remote_user.status != "active":
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sender account is banned on this server",
        )

    event_name = "friend_updated"
    if action == "accept":
        assert existing_edge is not None and existing_edge.status == "pending_out"
        existing_edge.peer_user_id = remote_user.id
        existing_edge.status = "accepted"
        existing_edge.is_quarantined = False
        existing_edge.updated_at = now
        from campfire_server.federation.constellation import upsert_dm_lease

        await upsert_dm_lease(
            db,
            target.id,
            from_handle,
            from_domain,
            source="mutual_friend",
        )
    else:  # 'request'
        if existing_edge is not None and existing_edge.status == "accepted":
            from campfire_server.federation.constellation import upsert_dm_lease

            await upsert_dm_lease(
                db,
                target.id,
                from_handle,
                from_domain,
                source="mutual_friend",
            )
            await db.commit()
            return {"ok": True, "status": "accepted"}
        if existing_edge is not None and existing_edge.status == "pending_out":
            from campfire_server.federation.constellation import upsert_dm_lease

            await upsert_dm_lease(
                db,
                target.id,
                from_handle,
                from_domain,
                source="mutual_friend",
            )
            existing_edge.peer_user_id = remote_user.id
            existing_edge.status = "accepted"
            existing_edge.is_quarantined = False
            existing_edge.updated_at = now
        elif existing_edge is None:
            from campfire_server.routers.portals_party import check_inbound_reachability

            reach_ok, reach_reason = await check_inbound_reachability(
                db,
                target,
                caller_is_remote=True,
                caller_is_peered=is_peered,
                caller_is_constellation=(verified.trust_tier == "constellation"),
                already_friends=False,
                intro_token=intro_tok,
            )
            if not reach_ok:
                if verified.trust_tier != "peered":
                    await _deny_non_peered_uniform()
                await db.rollback()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail=reach_reason or "reachability_denied",
                )
            used_contact_card = bool(intro_tok)
            if used_contact_card:
                from campfire_server.federation.constellation import (
                    is_contact_card_intro_allowed,
                    upsert_dm_lease,
                )

                if is_contact_card_intro_allowed(server_cfg):
                    await upsert_dm_lease(
                        db,
                        target.id,
                        from_handle,
                        from_domain,
                        source="contact_card",
                    )
            if is_peered:
                intro_tier = "peered"
            elif used_contact_card:
                intro_tier = "contact_card"
            elif verified.trust_tier == "constellation":
                intro_tier = "constellation"
            else:
                intro_tier = "open"
            is_quarantined = bool(
                intro_tier in ("constellation", "open")
                and not has_active_lease
                and bool(getattr(target, "quarantine_unpeered_requests", True))
            )
            existing_edge = Friendship(
                id=uuid4(),
                user_id=target.id,
                peer_user_id=remote_user.id,
                peer_handle=from_handle,
                peer_domain=from_domain,
                status="pending_in",
                intro_trust_tier=intro_tier,
                is_quarantined=is_quarantined,
                issuer_nexus_id=(
                    verified.voucher_issuer_nexus_id if intro_tier == "constellation" else None
                ),
                created_at=now,
                updated_at=now,
            )
            db.add(existing_edge)
            event_name = "friend_request_received"
        else:
            existing_edge.peer_user_id = remote_user.id
            existing_edge.updated_at = now

    await db.commit()
    await db.refresh(existing_edge)
    payload_out = {
        "id": str(existing_edge.id),
        "peer_user_id": str(remote_user.id),
        "peer_handle": from_handle,
        "peer_domain": from_domain,
        "username": effective_username(remote_user),
        "display_name": remote_user.display_name,
        "has_avatar": bool(remote_user.avatar_sha256),
        "avatar_sha256": remote_user.avatar_sha256,
        "presence": None,
        "status": existing_edge.status,
        "intro_trust_tier": getattr(existing_edge, "intro_trust_tier", "local"),
        "is_quarantined": bool(getattr(existing_edge, "is_quarantined", False)),
        "issuer_nexus_id": getattr(existing_edge, "issuer_nexus_id", None),
        "created_at": existing_edge.created_at.isoformat(),
        "updated_at": existing_edge.updated_at.isoformat(),
    }
    target_id = target.id
    await db.close()
    if ws_hub is not None:
        await ws_hub.send_to_user(target_id, event_name, payload_out)
    return {"ok": True, "status": payload_out["status"]}


@router.post("/api/v1/federation/dm/deliver")
async def s2s_deliver_dm(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Receive an encrypted 1:1 federated DM message or wrapped CEK envelope over S2S."""
    verified = await verify_s2s_request(request, db, require_peered=False)
    try:
        body = json.loads(verified.raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object",
        )

    delivery_kind = str(body.get("kind") or "message").strip().lower()
    from_username = str(body.get("from_username") or "").strip().lower()
    from_domain = str(body.get("from_domain") or "").strip().lower()
    to_username = str(body.get("to_username") or "").strip().lower()
    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()

    if from_domain != verified.origin_domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_domain must match signed X-Campfire-Origin-Domain",
        )
    recipient = (
        await db.execute(
            select(User).where(
                User.username == to_username,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    if recipient is not None and verified.trust_tier == "lease":
        from campfire_server.federation.constellation import has_active_dm_lease

        if not await has_active_dm_lease(
            db, recipient.id, f"{from_username}@{from_domain}", from_domain
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
    from_handle = f"{from_username}@{from_domain}"
    allowed, reason = await check_dm_domain_allowed(
        db,
        from_domain,
        trust_tier=verified.trust_tier,
        local_user_id=recipient.id if recipient is not None else None,
        peer_handle=from_handle if recipient is not None else None,
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=reason or "federation_denied",
        )
    if recipient is None:
        if verified.trust_tier == "lease":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient user not found",
        )

    from_handle = f"{from_username}@{from_domain}"
    recipient_handle = format_handle(recipient.username, local_domain)

    # Check recipient blocklist & strict anti-spam gate (must be accepted friend).
    edge = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == recipient.id,
                Friendship.peer_handle == from_handle,
            )
        )
    ).scalar_one_or_none()
    if edge is not None and edge.status == "blocked":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unable to deliver message to recipient",
        )
    if edge is None or edge.status != "accepted":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="friend_acceptance_required",
        )

    # Upsert shadow author & verify device_self_sig (or refresh keys from origin).
    raw_from_uid = body.get("from_user_id")
    raw_devices = body.get("devices")
    if raw_from_uid and isinstance(raw_devices, list) and raw_devices:
        from_uid = _parse_required_uuid(body, "from_user_id")
        author = await upsert_shadow_user_and_keys(
            db,
            remote_user_id=from_uid,
            remote_username=from_username,
            remote_domain=from_domain,
            display_name=str(body.get("from_display_name") or from_username),
            devices=raw_devices,
            avatar_sha256=body.get("avatar_sha256"),
        )
    else:
        author, _ = await fetch_and_sync_remote_user(
            request,
            db,
            remote_username=from_username,
            remote_domain=from_domain,
        )
    if author.is_banned or author.status != "active":
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sender account is banned on this server",
        )

    # Ensure deterministic federated 1:1 DM channel & thread exist.
    expected_dm_id = make_federated_dm_id(from_handle, recipient_handle)
    supplied_dm_id = body.get("dm_id") or body.get("channel_id")
    if supplied_dm_id is not None:
        try:
            parsed_dm_id = UUID(str(supplied_dm_id))
        except (ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid UUID for dm_id",
            ) from exc
        if parsed_dm_id != expected_dm_id:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Federated dm_id does not match deterministic pair UUID",
            )
    pair_key = make_federated_dm_pair_key(from_handle, recipient_handle)
    channel = await db.get(Channel, expected_dm_id)
    current_dm_epoch = int(channel.current_key_epoch) if channel is not None else 1
    recipient_id = recipient.id
    author_id = author.id

    async def _ensure_dm_channel() -> tuple[Channel, bool]:
        existing_ch = await db.get(Channel, expected_dm_id)
        if existing_ch is not None:
            return existing_ch, False
        short = pair_key.replace(":", "")[:12]
        try:
            new_ch = Channel(
                id=expected_dm_id,
                name=f"dm-{short}",
                type="dm",
                position=0,
                is_private=True,
                federation_access="local_only",
                current_key_epoch=1,
                max_occupants=2,
            )
            db.add(new_ch)
            await db.flush()
            db.add(ChannelMember(channel_id=expected_dm_id, user_id=recipient_id))
            db.add(ChannelMember(channel_id=expected_dm_id, user_id=author_id))
            db.add(DmThread(id=expected_dm_id, pair_key=pair_key, is_group=False))
            await db.flush()
            db.add(
                DmParticipant(
                    dm_thread_id=expected_dm_id, user_id=recipient_id, peer_handle=from_handle
                )
            )
            db.add(
                DmParticipant(
                    dm_thread_id=expected_dm_id, user_id=author_id, peer_handle=recipient_handle
                )
            )
            await db.commit()
            return new_ch, True
        except IntegrityError:
            await db.rollback()
            recovered = await db.get(Channel, expected_dm_id)
            if recovered is None:
                raise
            return recovered, False

    if delivery_kind == "cek_envelope":
        epoch = _parse_required_int(body, "epoch")
        if epoch < 1 or epoch > current_dm_epoch + _MAX_FEDERATED_EPOCH_JUMP:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Federated envelope epoch out of allowed range",
            )
        sender_device_id = _parse_required_uuid(body, "sender_device_id")
        recipient_device_id = _parse_required_uuid(body, "recipient_device_id")
        kem_ct = decode_b64_bytes(
            _parse_required_str(body, "kem_ciphertext"),
            field_name="kem_ciphertext",
            exact_len=HYBRID_KEM_CT_LEN,
        )
        wrapped_cek = decode_b64_bytes(
            _parse_required_str(body, "wrapped_cek"),
            field_name="wrapped_cek",
            min_len=_MIN_WRAPPED_CEK_BYTES,
            max_len=_MAX_WRAPPED_CEK_BYTES,
        )
        sender_sig = decode_b64_bytes(
            _parse_required_str(body, "sender_sig"),
            field_name="sender_sig",
            exact_len=HYBRID_SIG_LEN,
        )

        sender_key = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == author.id,
                    UserIdentityKey.device_id == sender_device_id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if sender_key is None:
            author, _ = await fetch_and_sync_remote_user(
                request,
                db,
                remote_username=from_username,
                remote_domain=from_domain,
            )
            sender_key = (
                await db.execute(
                    select(UserIdentityKey).where(
                        UserIdentityKey.user_id == author.id,
                        UserIdentityKey.device_id == sender_device_id,
                        UserIdentityKey.revoked_at.is_(None),
                    )
                )
            ).scalar_one_or_none()
        if sender_key is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Unknown or revoked remote sender device",
            )

        rec_key = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == recipient.id,
                    UserIdentityKey.device_id == recipient_device_id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if rec_key is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Recipient device not found",
            )

        aad = build_cek_envelope_aad(
            str(expected_dm_id),
            epoch,
            str(sender_device_id),
            str(recipient_device_id),
        )
        if not await sig_verify_async(
            sender_key.ik_sig_pub,
            aad + b"|" + kem_ct + wrapped_cek,
            sender_sig,
            domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid hybrid sender_sig over CEK envelope",
            )

        channel, newly_created_dm = await _ensure_dm_channel()
        if epoch > channel.current_key_epoch:
            channel.current_key_epoch = epoch
        epoch_row = await db.get(ChannelKeyEpoch, (expected_dm_id, epoch))
        if epoch_row is None:
            db.add(
                ChannelKeyEpoch(
                    channel_id=expected_dm_id,
                    epoch=epoch,
                    created_by_device_id=sender_device_id,
                    rotation_reason=str(body.get("rotation_reason") or "federated_sync")[:64],
                )
            )
            await db.flush()

        existing_env = await db.get(
            ChannelKeyEnvelope, (expected_dm_id, epoch, recipient_device_id)
        )
        if existing_env is not None:
            return {"ok": True, "duplicate": True, "kind": "cek_envelope"}

        db.add(
            ChannelKeyEnvelope(
                channel_id=expected_dm_id,
                epoch=epoch,
                recipient_device_id=recipient_device_id,
                sender_device_id=sender_device_id,
                kem_ciphertext=kem_ct,
                wrapped_cek=wrapped_cek,
                sender_sig=sender_sig,
            )
        )
        recipient_id = recipient.id
        await db.commit()
        dm_summary_payload: dict[str, Any] | None = None
        if newly_created_dm:
            from campfire_server.routers.dms import _load_dm_summary_for_user

            ws_hub_local: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
            dm_summary_payload = (
                await _load_dm_summary_for_user(db, expected_dm_id, recipient_id, ws_hub_local)
            ).model_dump(mode="json")
        await db.close()

        ws_hub_env: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
        if ws_hub_env is not None:
            if dm_summary_payload is not None:
                await ws_hub_env.send_to_user(
                    recipient_id, "dm_thread_created", dm_summary_payload
                )
            await ws_hub_env.send_to_user(
                recipient_id,
                "cek_envelope_available",
                {"channel_id": str(expected_dm_id), "epoch": epoch},
            )
        return {"ok": True, "duplicate": False, "kind": "cek_envelope"}

    # Standard encrypted message delivery.
    msg_id = _parse_required_uuid(body, "id")
    existing_msg = await db.get(Message, msg_id)
    if existing_msg is not None:
        if existing_msg.channel_id != expected_dm_id:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Message ID is already assigned to another channel",
            )
        return {"ok": True, "duplicate": True, "id": str(msg_id)}

    sender_device_id = _parse_required_uuid(body, "sender_device_id")
    epoch = _parse_required_int(body, "epoch")
    if epoch < 1 or epoch > current_dm_epoch + _MAX_FEDERATED_EPOCH_JUMP:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Federated message epoch out of allowed range",
        )
    reply_to_id: UUID | None = None
    if body.get("reply_to_id") is not None and str(body.get("reply_to_id")).strip():
        try:
            reply_to_id = UUID(str(body["reply_to_id"]))
        except (ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid UUID for reply_to_id",
            ) from exc
    raw_msg_type = body.get("message_type")
    if raw_msg_type is None:
        message_type: MessageType = "default"
    elif raw_msg_type in ("default", "poll", "system"):
        message_type = raw_msg_type
    else:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid message_type; must be 'default', 'poll', or 'system'",
        )
    nonce = decode_b64_bytes(
        _parse_required_str(body, "nonce"), field_name="nonce", exact_len=AES256GCM_NONCE_LEN
    )
    ciphertext = decode_b64_bytes(
        _parse_required_str(body, "ciphertext"),
        field_name="ciphertext",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_CIPHERTEXT_BYTES,
    )
    raw_sender_sig = body.get("sender_sig")
    sender_sig: bytes | None = None
    if raw_sender_sig is None:
        if not getattr(cfg, "enable_deniable_dm_v1", True):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="deniable_dm_v1 is disabled on this server",
            )
        if message_type != "default":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="sender_sig is required outside 1:1 default direct messages",
            )
        if getattr(cfg, "require_ratchet_for_deniable_dm", True) and (
            not isinstance(body.get("ratchet_header"), dict) or not body.get("ratchet_header")
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="non-empty ratchet_header is required for deniable 1:1 direct messages",
            )
    else:
        if not isinstance(raw_sender_sig, str) or not raw_sender_sig.strip():
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid string for field 'sender_sig'",
            )
        sender_sig = decode_b64_bytes(
            raw_sender_sig, field_name="sender_sig", exact_len=HYBRID_SIG_LEN
        )

    raw_req_ack = body.get("request_delivery_ack", False)
    if not isinstance(raw_req_ack, bool):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="request_delivery_ack must be a boolean",
        )

    chain_index: int | None = None
    if body.get("chain_index") is not None:
        raw_chain_index = body.get("chain_index")
        if isinstance(raw_chain_index, bool) or not isinstance(raw_chain_index, int):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid integer for field 'chain_index'",
            )
        if raw_chain_index < 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="chain_index must be >= 0",
            )
        chain_index = raw_chain_index

    ratchet_header: dict[str, Any] | None = None
    ratchet_header_json: str | None = None
    if body.get("ratchet_header") is not None:
        raw_ratchet_header = body.get("ratchet_header")
        if not isinstance(raw_ratchet_header, dict):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="ratchet_header must be a JSON object",
            )
        ratchet_header_json = canonical_json_compact(raw_ratchet_header)
        if len(ratchet_header_json.encode("utf-8")) > _MAX_RATCHET_HEADER_BYTES:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="ratchet_header exceeds maximum serialized size (8192 bytes)",
            )
        ratchet_header = raw_ratchet_header

    if (
        sender_sig is None
        and getattr(cfg, "require_ratchet_for_deniable_dm", True)
        and ratchet_header is None
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="ratchet_header is required for deniable 1:1 direct messages",
        )

    sender_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == author.id,
                UserIdentityKey.device_id == sender_device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if sender_key is None:
        author, _ = await fetch_and_sync_remote_user(
            request,
            db,
            remote_username=from_username,
            remote_domain=from_domain,
        )
        sender_key = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == author.id,
                    UserIdentityKey.device_id == sender_device_id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
    if sender_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unknown or revoked remote sender device",
        )

    if sender_sig is not None:
        aad = build_message_aad(
            str(expected_dm_id),
            str(msg_id),
            str(author.id),
            epoch,
            str(reply_to_id) if reply_to_id is not None else None,
        )
        if not await sig_verify_async(
            sender_key.ik_sig_pub,
            aad + b"|" + nonce + ciphertext,
            sender_sig,
            domain_prefix=MSG_SIG_DOMAIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid hybrid sender_sig over federated DM message",
            )

    # Validate optional federated attachment metadata (zero filename, MIME, or file keys).
    raw_attachments = body.get("attachments")
    validated_attachments: list[tuple[UUID, int, bool]] = []
    if raw_attachments is not None:
        if not isinstance(raw_attachments, list):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="attachments must be a list",
            )
        if len(raw_attachments) > _MAX_FEDERATED_ATTACHMENTS:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"At most {_MAX_FEDERATED_ATTACHMENTS} attachments allowed per message",
            )
        seen_att_ids: set[UUID] = set()
        for item in raw_attachments:
            if not isinstance(item, dict):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Each attachment entry must be an object",
                )
            att_id = _parse_required_uuid(item, "attachment_id")
            if att_id in seen_att_ids:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Duplicate attachment_id in federated DM message",
                )
            seen_att_ids.add(att_id)
            att_size = _parse_required_int(item, "ciphertext_byte_size")
            if att_size < 1 or att_size > _MAX_FEDERATED_ATTACHMENT_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Federated attachment ciphertext_byte_size out of allowed bounds",
                )
            raw_hp = item.get("has_preview", False)
            if not isinstance(raw_hp, bool):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Attachment has_preview must be a boolean",
                )
            has_preview = raw_hp
            validated_attachments.append((att_id, att_size, has_preview))

    channel, newly_created_dm = await _ensure_dm_channel()
    dm_row = await db.get(DmThread, channel.id)
    if sender_sig is None and (dm_row is None or dm_row.is_group):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="sender_sig is required outside 1:1 direct messages",
        )
    if epoch > channel.current_key_epoch:
        channel.current_key_epoch = epoch
    if await db.get(ChannelKeyEpoch, (expected_dm_id, epoch)) is None:
        db.add(
            ChannelKeyEpoch(
                channel_id=expected_dm_id,
                epoch=epoch,
                created_by_device_id=sender_device_id,
                rotation_reason="federated_sync",
            )
        )
        await db.flush()

    now = datetime.now(UTC)
    is_queue_delivery = raw_req_ack is True or (
        dm_row is not None
        and not dm_row.is_group
        and dm_row.retention_mode == "delete_on_delivery"
    )
    if is_queue_delivery:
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

    msg = Message(
        id=msg_id,
        channel_id=expected_dm_id,
        author_id=author.id,
        sender_device_id=sender_device_id,
        epoch=epoch,
        reply_to_id=reply_to_id,
        message_type=message_type,
        nonce=nonce,
        ciphertext=ciphertext,
        sender_sig=sender_sig,
        chain_index=chain_index,
        ratchet_header_json=ratchet_header_json,
        expires_at=expires_at,
        queue_expires_at=queue_expires_at,
        remote_ack_pending=False,
        created_at=now,
    )
    db.add(msg)
    try:
        await db.flush()
    except IntegrityError:
        await db.rollback()
        return {"ok": True, "duplicate": True, "id": str(msg_id)}

    if is_queue_delivery:
        recipient_dev_ids = (
            await db.execute(
                select(UserIdentityKey.device_id)
                .join(User, User.id == UserIdentityKey.user_id)
                .where(
                    UserIdentityKey.user_id == recipient.id,
                    UserIdentityKey.revoked_at.is_(None),
                    User.is_bot.is_(False),
                )
            )
        ).scalars().all()
        for dev_id in recipient_dev_ids:
            db.add(
                DmDeliveryReceipt(
                    message_id=msg.id,
                    device_id=dev_id,
                    user_id=recipient.id,
                    created_at=now,
                )
            )

    ws_attachments: list[dict[str, Any]] = []
    for att_id, att_size, has_preview in validated_attachments:
        existing_att = await db.get(Attachment, att_id)
        if existing_att is not None:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Attachment ID already exists",
            )
        db.add(
            Attachment(
                id=att_id,
                message_id=msg.id,
                channel_id=expected_dm_id,
                uploader_id=author.id,
                storage_uuid_path="",
                preview_uuid_path=None,
                origin_domain=from_domain,
                origin_has_preview=has_preview,
                ciphertext_byte_size=att_size,
            )
        )
        ws_attachments.append(
            {
                "attachment_id": str(att_id),
                "ciphertext_byte_size": att_size,
                "has_preview": has_preview,
                "origin_domain": from_domain,
            }
        )

    # Advance channel sequence in O(1) so recipient sees the new unread DM.
    await db.execute(
        update(Channel)
        .where(Channel.id == expected_dm_id)
        .values(last_message_seq=Channel.last_message_seq + 1)
    )

    try:
        await db.commit()
    except IntegrityError:
        await db.rollback()
        return {"ok": True, "duplicate": True, "id": str(msg_id)}
    await db.refresh(msg)

    ws_payload: dict[str, Any] = {
        "id": str(msg.id),
        "channel_id": str(msg.channel_id),
        "author_id": str(msg.author_id),
        "sender_device_id": str(msg.sender_device_id),
        "epoch": msg.epoch,
        "reply_to_id": str(msg.reply_to_id) if msg.reply_to_id else None,
        "message_type": msg.message_type,
        "nonce": b64_encode(msg.nonce),
        "ciphertext": b64_encode(msg.ciphertext),
        "sender_sig": b64_encode(msg.sender_sig) if msg.sender_sig is not None else None,
        "created_at": msg.created_at.isoformat(),
        "requires_delivery_ack": bool(msg.queue_expires_at is not None),
        "attachments": ws_attachments,
    }
    if msg.chain_index is not None:
        ws_payload["chain_index"] = msg.chain_index
    if ratchet_header is not None:
        ws_payload["ratchet_header"] = ratchet_header
    if msg.expires_at is not None:
        ws_payload["expires_at"] = msg.expires_at.isoformat()
    recipient_id = recipient.id
    dm_summary_payload = None
    if newly_created_dm:
        from campfire_server.routers.dms import _load_dm_summary_for_user

        ws_hub_local = getattr(request.app.state, "ws_hub", None)
        dm_summary_payload = (
            await _load_dm_summary_for_user(db, expected_dm_id, recipient_id, ws_hub_local)
        ).model_dump(mode="json")
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        if dm_summary_payload is not None:
            await ws_hub.send_to_user(recipient_id, "dm_thread_created", dm_summary_payload)
        await ws_hub.send_to_user(recipient_id, "message_created", ws_payload)

    return {"ok": True, "duplicate": False, "id": str(msg_id), "dm_id": str(expected_dm_id)}


@router.post("/api/v1/federation/dm/ack")
async def s2s_ack_dm(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Receive a signed S2S delivery ACK for ``delete_on_delivery`` 1:1 DM messages."""
    from campfire_server.routers.attachments import safe_unlink_upload
    from campfire_server.routers.ratchet_prekeys import purge_messages_hard

    verified = await verify_s2s_request(request, db, require_peered=False)
    try:
        body = json.loads(verified.raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object",
        )

    dm_id = _parse_required_uuid(body, "dm_id")
    from_username = _parse_required_str(body, "from_username").strip().lower()
    from_domain = _parse_required_str(body, "from_domain").strip().lower()
    to_username = _parse_required_str(body, "to_username").strip().lower()
    raw_msg_ids = body.get("message_ids")
    if not isinstance(raw_msg_ids, list) or not (1 <= len(raw_msg_ids) <= 100):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="message_ids must be a non-empty list of at most 100 UUIDs",
        )
    unique_msg_ids: list[UUID] = []
    seen_ids: set[UUID] = set()
    for raw_id in raw_msg_ids:
        if not isinstance(raw_id, str):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Each entry in message_ids must be a UUID string",
            )
        try:
            parsed_id = UUID(raw_id)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid UUID in message_ids",
            ) from exc
        if parsed_id not in seen_ids:
            seen_ids.add(parsed_id)
            unique_msg_ids.append(parsed_id)

    if from_domain != verified.origin_domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_domain must match signed X-Campfire-Origin-Domain",
        )
    allowed, reason = await check_dm_domain_allowed(
        db, from_domain, trust_tier=verified.trust_tier
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=reason or "federation_denied",
        )

    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    local_author = (
        await db.execute(
            select(User).where(
                User.username == to_username,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    if local_author is None:
        if verified.trust_tier == "lease":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Local DM user not found",
        )

    from_handle = f"{from_username}@{from_domain}"
    if verified.trust_tier == "lease":
        from campfire_server.federation.constellation import has_active_dm_lease

        if not await has_active_dm_lease(db, local_author.id, from_handle, from_domain):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
    local_handle = format_handle(local_author.username, local_domain)
    expected_dm_id = make_federated_dm_id(from_handle, local_handle)
    if dm_id != expected_dm_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Federated dm_id does not match signed peer pair",
        )

    remote_peer = (
        await db.execute(
            select(User).where(
                User.is_remote.is_(True),
                User.remote_username == from_username,
                User.home_domain == from_domain,
            )
        )
    ).scalar_one_or_none()
    if remote_peer is None or remote_peer.is_banned or remote_peer.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unknown or inactive remote DM peer",
        )

    dm_thread = await db.get(DmThread, dm_id)
    if dm_thread is None or dm_thread.is_group:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="1:1 DM thread not found",
        )
    local_part = await db.get(DmParticipant, (dm_id, local_author.id))
    remote_part = await db.get(DmParticipant, (dm_id, remote_peer.id))
    if local_part is None or remote_part is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Peer is not an active participant in this DM thread",
        )

    sorted_msg_ids = sorted(unique_msg_ids)
    # Lock Message rows in deterministic UUID order BEFORE clearing remote_ack_pending
    # to prevent PostgreSQL READ COMMITTED write-skew leaving orphaned 0-receipt rows.
    pending_msgs = (
        await db.execute(
            select(Message)
            .where(
                Message.channel_id == dm_id,
                Message.id.in_(sorted_msg_ids),
                Message.author_id == local_author.id,
                Message.remote_ack_pending.is_(True),
            )
            .order_by(Message.id.asc())
            .with_for_update()
        )
    ).scalars().all()

    purged_ids: list[UUID] = []
    paths_to_unlink: list[str] = []
    if pending_msgs:
        for msg in pending_msgs:
            msg.remote_ack_pending = False
        await db.flush()

        candidate_ids = [m.id for m in pending_msgs]
        remaining_rows = (
            await db.execute(
                select(DmDeliveryReceipt.message_id, func.count())
                .where(DmDeliveryReceipt.message_id.in_(candidate_ids))
                .group_by(DmDeliveryReceipt.message_id)
            )
        ).all()
        remaining_by_msg = {mid: int(cnt) for mid, cnt in remaining_rows}
        purged_ids = [mid for mid in candidate_ids if remaining_by_msg.get(mid, 0) == 0]
        if purged_ids:
            paths_to_unlink, _ = await purge_messages_hard(db, purged_ids)

    await db.commit()
    await db.close()

    uploads_dir: Path | None = getattr(cfg, "uploads_dir", None)
    if uploads_dir is not None and paths_to_unlink:
        for stored_path in paths_to_unlink:
            await asyncio.to_thread(safe_unlink_upload, uploads_dir, stored_path)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and purged_ids:
        await ws_hub.broadcast_channel(
            dm_id,
            {local_author.id, remote_peer.id},
            "dm_server_purged",
            {
                "channel_id": str(dm_id),
                "message_ids": [str(mid) for mid in purged_ids],
            },
        )

    return {"ok": True, "purged_message_ids": [str(mid) for mid in purged_ids]}


async def _serve_federated_dm_attachment(
    dm_id: UUID,
    attachment_id: UUID,
    request: Request,
    db: AsyncSession,
    *,
    preview: bool,
) -> StreamingResponse:
    from fastapi.responses import FileResponse

    from campfire_server.routers.attachments import (
        _DOWNLOAD_SECURITY_HEADERS,
        resolve_safe_upload_path,
    )

    verified = await verify_s2s_request(request, db, require_peered=False)
    allowed, reason = await check_dm_domain_allowed(
        db, verified.origin_domain, trust_tier=verified.trust_tier
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=reason or "federation_denied",
        )
    channel = await db.get(Channel, dm_id)
    if channel is None or channel.type != "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM thread not found",
        )
    members = (
        await db.execute(
            select(User)
            .join(DmParticipant, DmParticipant.user_id == User.id)
            .where(DmParticipant.dm_thread_id == dm_id)
        )
    ).scalars().all()
    remote_member = next(
        (
            m
            for m in members
            if m.is_remote and m.home_domain.strip().lower() == verified.origin_domain
        ),
        None,
    )
    local_member = next((m for m in members if not m.is_remote), None)
    if remote_member is None or local_member is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller domain is not a participant in this DM",
        )
    if verified.trust_tier == "lease":
        from campfire_server.federation.constellation import has_active_dm_lease

        if not await has_active_dm_lease(
            db,
            local_member.id,
            format_user_handle(remote_member),
            verified.origin_domain,
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
    if await is_pair_blocked(db, local_member.id, remote_member.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unable to serve attachment",
        )

    row = await db.get(Attachment, attachment_id)
    if (
        row is None
        or row.channel_id != dm_id
        or row.message_id is None
        or row.origin_domain is not None  # Strict non-transitive rule
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment not found",
        )
    stored_rel = row.preview_uuid_path if preview else row.storage_uuid_path
    if not stored_rel:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment blob not found",
        )
    cfg: Settings = request.app.state.settings
    blob_path = resolve_safe_upload_path(cfg.uploads_dir, stored_rel)
    if blob_path is None or not blob_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment blob not found",
        )
    await db.close()

    def _compute_blob_sha384(p: Path) -> str:
        import hashlib

        h = hashlib.sha384()
        with p.open("rb") as fh:
            for blk in iter(lambda: fh.read(64 * 1024), b""):
                h.update(blk)
        return h.hexdigest()

    blob_sha384 = await asyncio.to_thread(_compute_blob_sha384, blob_path)
    suffix = ".preview.enc" if preview else ".enc"
    return FileResponse(
        blob_path,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{attachment_id}{suffix}"',
            "X-Campfire-Blob-Sha384": blob_sha384,
            **_DOWNLOAD_SECURITY_HEADERS,
        },
    )


@router.get("/api/v1/federation/dm/{dm_id}/attachments/{attachment_id}")
async def s2s_get_dm_attachment(
    dm_id: UUID,
    attachment_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    """Serve an origin-hosted opaque encrypted DM attachment blob to the DM peer server."""
    return await _serve_federated_dm_attachment(
        dm_id, attachment_id, request, db, preview=False
    )


@router.get("/api/v1/federation/dm/{dm_id}/attachments/{attachment_id}/preview")
async def s2s_get_dm_attachment_preview(
    dm_id: UUID,
    attachment_id: UUID,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    """Serve an origin-hosted opaque encrypted DM attachment preview to the DM peer server."""
    return await _serve_federated_dm_attachment(
        dm_id, attachment_id, request, db, preview=True
    )


@router.post("/api/v1/federation/dm/call/signal")
async def s2s_dm_call_signal(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Receive a PQ-signed S2S DM call signaling event (ring/accept/decline/end/timeout)."""
    from campfire_server.routers.dm_calls import (
        cleanup_ended_dm_call,
        get_dm_calls_manager,
    )

    verified = await verify_s2s_request(request, db, require_peered=False)
    try:
        body = json.loads(verified.raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object",
        )

    action = str(body.get("action") or "").strip().lower()
    if action not in ("ring", "accept", "decline", "end", "timeout"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid call signal action",
        )
    dm_id = _parse_required_uuid(body, "dm_id")
    call_id = _parse_required_uuid(body, "call_id")
    call_type_raw = str(body.get("call_type") or "audio").strip().lower()
    call_type: Literal["audio", "video"] = "video" if call_type_raw == "video" else "audio"
    from_handle = _parse_required_str(body, "from_handle").lower()
    to_username = _parse_required_str(body, "to_username").lower()
    host_domain = str(body.get("host_domain") or verified.origin_domain).strip().lower()
    host_api_base_url = str(body.get("host_api_base_url") or "").strip().rstrip("/")
    reason = str(body.get("reason") or action)[:64]

    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    if action == "ring":
        if host_domain != verified.origin_domain:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="host_domain must match signed X-Campfire-Origin-Domain",
            )
    elif host_domain not in (verified.origin_domain, local_domain):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="host_domain must match signed origin or local domain",
        )
    from_username, from_domain, canonical_from = parse_canonical_handle(from_handle, local_domain)
    if from_domain != verified.origin_domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_handle domain must match signed X-Campfire-Origin-Domain",
        )
    allowed, deny_reason = await check_dm_domain_allowed(
        db, from_domain, trust_tier=verified.trust_tier
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=deny_reason or "federation_denied",
        )

    target = (
        await db.execute(
            select(User).where(
                User.username == to_username,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    if target is None:
        if verified.trust_tier == "contact_card_intro":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="valid_contact_card_required",
            )
        if verified.trust_tier == "lease":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Target user not found",
        )
    if verified.trust_tier == "lease":
        from campfire_server.federation.constellation import has_active_dm_lease

        if not await has_active_dm_lease(db, target.id, canonical_from, from_domain):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
    target_handle = format_handle(target.username, local_domain)
    expected_dm_id = make_federated_dm_id(canonical_from, target_handle)
    if dm_id != expected_dm_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Federated dm_id does not match deterministic pair UUID",
        )

    edge = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == target.id,
                Friendship.peer_handle == canonical_from,
            )
        )
    ).scalar_one_or_none()
    if edge is None or edge.status != "accepted":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Federated DM calls require an accepted friendship",
        )

    remote_user, _ = await fetch_and_sync_remote_user(
        request,
        db,
        remote_username=from_username,
        remote_domain=from_domain,
    )
    if remote_user.is_banned or remote_user.status != "active":
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller account is banned on this server",
        )
    if await is_pair_blocked(db, target.id, remote_user.id):
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Call blocked",
        )

    # Ensure deterministic federated DM channel exists locally when receiving a ring.
    channel = await db.get(Channel, expected_dm_id)
    if channel is None:
        pair_key = make_federated_dm_pair_key(canonical_from, target_handle)
        short = pair_key.replace(":", "")[:12]
        channel = Channel(
            id=expected_dm_id,
            name=f"dm-{short}",
            type="dm",
            position=0,
            is_private=True,
            federation_access="local_only",
            current_key_epoch=1,
            max_occupants=2,
        )
        db.add(channel)
        await db.flush()
        db.add(ChannelMember(channel_id=expected_dm_id, user_id=target.id))
        db.add(ChannelMember(channel_id=expected_dm_id, user_id=remote_user.id))
        db.add(DmThread(id=expected_dm_id, pair_key=pair_key, is_group=False))
        await db.flush()
        db.add(
            DmParticipant(
                dm_thread_id=expected_dm_id, user_id=target.id, peer_handle=canonical_from
            )
        )
        db.add(
            DmParticipant(
                dm_thread_id=expected_dm_id, user_id=remote_user.id, peer_handle=target_handle
            )
        )
    await db.commit()

    target_id = target.id
    remote_uid = remote_user.id
    pinned_base_url = ""
    if action == "ring":
        peer_row = await db.get(FederatedPeer, verified.origin_domain)
        if peer_row is not None and peer_row.base_url:
            pinned_base_url = peer_row.base_url.strip().rstrip("/")
        elif host_api_base_url:
            try:
                norm_url, _ = validate_and_resolve_federation_url(
                    host_api_base_url,
                    allowlist=cfg.federation_allowlist_hosts,
                    resolve_dns=False,
                )
            except SsrfValidationError as exc:
                await db.close()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Invalid host_api_base_url",
                ) from exc
            parsed_base = urlsplit(norm_url)
            base_host = (parsed_base.hostname or "").strip().lower().rstrip(".")
            if (
                base_host != verified.origin_domain
                or parsed_base.query
                or parsed_base.fragment
                or parsed_base.username is not None
                or parsed_base.password is not None
                or "@" in parsed_base.netloc
            ):
                await db.close()
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="host_api_base_url must match signed origin without query/userinfo",
                )
            pinned_base_url = norm_url.rstrip("/")
        else:
            scheme = "http" if verified.origin_domain in cfg.federation_allowlist_hosts else "https"
            pinned_base_url = f"{scheme}://{verified.origin_domain}"
    host_api_base_url = pinned_base_url
    await db.close()

    dm_calls = get_dm_calls_manager(request.app.state)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    session_factory = getattr(request.app.state, "db_session_factory", None)

    if action == "ring":
        try:
            call = await dm_calls.start_call(
                dm_id=expected_dm_id,
                initiator_id=remote_uid,
                initiator_handle=canonical_from,
                call_type=call_type,
                host_domain=host_domain,
                host_api_base_url=host_api_base_url,
                ringing_user_ids={target_id},
                is_federated=True,
                is_group=False,
                call_id=call_id,
            )
        except DmCallConflictError as exc:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=str(exc),
            ) from exc
        if ws_hub is not None:
            await ws_hub.send_to_user(
                target_id, "dm_call_ring", DmCallManager.to_public_dict(call)
            )
        return {"ok": True, "action": "ring", "call_id": str(call.call_id)}

    if action == "accept":
        try:
            call = await dm_calls.accept_call(expected_dm_id, remote_uid, call_id=call_id)
        except DmCallNotFoundError as exc:
            raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
        except DmCallConflictError as exc:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc
        if ws_hub is not None:
            await ws_hub.send_to_user(
                target_id,
                "dm_call_accept",
                {**DmCallManager.to_public_dict(call), "actor_id": str(remote_uid)},
            )
        return {"ok": True, "action": "accept", "call_id": str(call.call_id)}

    # decline / end / timeout
    call_to_end = await dm_calls.force_end_call(expected_dm_id, expected_call_id=call_id)
    if call_to_end is not None:
        if action == "decline" and ws_hub is not None:
            await ws_hub.send_to_user(
                target_id,
                "dm_call_decline",
                {
                    **DmCallManager.to_public_dict(call_to_end),
                    "actor_id": str(remote_uid),
                    "reason": reason,
                },
            )
        await cleanup_ended_dm_call(
            request.app.state,
            session_factory,
            call_to_end,
            local_user_ids=[target_id],
            extra_event_types=["dm_call_timeout"] if action == "timeout" else None,
            reason=reason,
            actor_id=remote_uid,
            notify_remote=False,
        )
    elif await dm_calls.aget_call(expected_dm_id) is None and session_factory is not None:
        from campfire_server.routers.dm_calls import revoke_dm_guest_grants

        async with session_factory() as rb_db:
            revoked = await revoke_dm_guest_grants(rb_db, expected_dm_id, ws_hub=ws_hub)
            if revoked:
                await rb_db.commit()
    return {"ok": True, "action": action, "call_id": str(call_id)}


@router.post("/api/v1/federation/dm/p2p/signal")
async def s2s_dm_p2p_signal(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Receive & verify an ephemeral PQ-signed federated P2P file signaling frame."""
    verified = await verify_s2s_request(request, db, require_peered=False)
    try:
        body = json.loads(verified.raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object",
        )

    from_username = _parse_required_str(body, "from_username").lower()
    from_domain = _parse_required_str(body, "from_domain").lower()
    to_username = _parse_required_str(body, "to_username").lower()
    if from_domain != verified.origin_domain:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_domain must match signed X-Campfire-Origin-Domain",
        )
    allowed, deny_reason = await check_dm_domain_allowed(
        db, from_domain, trust_tier=verified.trust_tier
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=deny_reason or "federation_denied",
        )

    signal_type = _parse_required_str(body, "signal_type").lower()
    if signal_type not in _VALID_P2P_SIGNAL_TYPES:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid signal_type",
        )
    dm_id = _parse_required_uuid(body, "dm_id")
    transfer_id = _parse_required_uuid(body, "transfer_id")
    sender_device_id = _parse_required_uuid(body, "sender_device_id")
    epoch = _parse_required_int(body, "epoch")
    if epoch < 1:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="epoch must be >= 1",
        )
    target_device_id: UUID | None = None
    if body.get("target_device_id") is not None and str(body.get("target_device_id")).strip():
        target_device_id = _parse_required_uuid(body, "target_device_id")

    nonce = decode_b64_bytes(
        _parse_required_str(body, "nonce"), field_name="nonce", exact_len=AES256GCM_NONCE_LEN
    )
    ciphertext = decode_b64_bytes(
        _parse_required_str(body, "ciphertext"),
        field_name="ciphertext",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_P2P_CIPHERTEXT_BYTES,
    )
    sender_sig = decode_b64_bytes(
        _parse_required_str(body, "sender_sig"),
        field_name="sender_sig",
        exact_len=HYBRID_SIG_LEN,
    )

    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    recipient = (
        await db.execute(
            select(User).where(
                User.username == to_username,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    if recipient is not None and verified.trust_tier == "lease":
        from campfire_server.federation.constellation import has_active_dm_lease

        if not await has_active_dm_lease(
            db, recipient.id, f"{from_username}@{from_domain}", from_domain
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
    if recipient is None:
        if verified.trust_tier == "lease":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Recipient user not found",
        )

    from_handle = f"{from_username}@{from_domain}"
    recipient_handle = format_handle(recipient.username, local_domain)
    expected_dm_id = make_federated_dm_id(from_handle, recipient_handle)
    if dm_id != expected_dm_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Federated dm_id does not match deterministic pair UUID",
        )

    edge = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == recipient.id,
                Friendship.peer_handle == from_handle,
            )
        )
    ).scalar_one_or_none()
    if edge is not None and edge.status == "blocked":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unable to deliver P2P signal to recipient",
        )
    if edge is None or edge.status != "accepted":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="friend_acceptance_required",
        )

    raw_from_uid = body.get("from_user_id")
    raw_devices = body.get("devices")
    if raw_from_uid and isinstance(raw_devices, list) and raw_devices:
        from_uid = _parse_required_uuid(body, "from_user_id")
        sender = await upsert_shadow_user_and_keys(
            db,
            remote_user_id=from_uid,
            remote_username=from_username,
            remote_domain=from_domain,
            display_name=str(body.get("from_display_name") or from_username),
            devices=raw_devices,
            avatar_sha256=body.get("avatar_sha256"),
        )
    else:
        sender, _ = await fetch_and_sync_remote_user(
            request,
            db,
            remote_username=from_username,
            remote_domain=from_domain,
        )
    if sender.is_banned or sender.status != "active":
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Sender account is banned on this server",
        )

    sender_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == sender.id,
                UserIdentityKey.device_id == sender_device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if sender_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Unknown or revoked remote sender device",
        )

    aad = build_p2p_signal_aad(str(expected_dm_id), str(transfer_id), str(sender.id), epoch)
    if not await sig_verify_async(
        sender_key.ik_sig_pub,
        aad + b"|" + nonce + ciphertext,
        sender_sig,
        domain_prefix=P2P_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig over federated P2P signal",
        )

    await db.commit()
    recipient_id = recipient.id
    sender_id = sender.id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.send_to_user(
            recipient_id,
            "dm_p2p_signal",
            {
                "dm_id": str(expected_dm_id),
                "transfer_id": str(transfer_id),
                "sender_user_id": str(sender_id),
                "sender_device_id": str(sender_device_id),
                "target_user_id": str(recipient_id),
                "target_device_id": str(target_device_id) if target_device_id else None,
                "signal_type": signal_type,
                "epoch": epoch,
                "nonce": b64_encode(nonce),
                "ciphertext": b64_encode(ciphertext),
                "sender_sig": b64_encode(sender_sig),
            },
            device_id=target_device_id,
        )
    return {"ok": True}


# ---------------------------------------------------------------------------
# 3. Local Member Federation Endpoints
# ---------------------------------------------------------------------------


@router.get("/api/v1/federation/peers", response_model=list[PeerSummaryPublic])
async def list_peers_public(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[PeerSummaryPublic]:
    """List peered trusted servers visible to local human members."""
    ensure_not_guest(auth, "Guests cannot list federated peers")
    ensure_not_bot(auth, "Bots cannot list federated peers")
    rows = (
        await db.execute(
            select(FederatedPeer)
            .where(FederatedPeer.status == "peered")
            .order_by(FederatedPeer.domain.asc())
        )
    ).scalars().all()
    return [
        PeerSummaryPublic(
            domain=r.domain,
            community_name=r.community_name,
            fingerprint_sha384=r.fingerprint_sha384,
            status=r.status,  # type: ignore[arg-type]
            allow_campfires=r.allow_campfires,
            allow_text_channels=r.allow_text_channels,
            allow_stream_broadcast=r.allow_stream_broadcast,
            max_concurrent_guests=r.max_concurrent_guests,
        )
        for r in rows
    ]


@router.post("/api/v1/federation/passports", response_model=MintPassportResponse)
async def mint_passport(
    payload: MintPassportRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MintPassportResponse:
    """Mint a short-lived Hybrid PQ Guest Passport for visiting a peered server."""
    ensure_not_guest(auth, "Guests cannot mint guest passports")
    ensure_not_bot(auth, "Bots cannot mint guest passports")
    await acheck_rate_limit(
        request,
        "federation_mint_passport",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="federation_disabled",
        )
    target_domain = _norm_domain(payload.target_domain)
    peer = await db.get(FederatedPeer, target_domain)
    if peer is None or peer.status != "peered":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Target domain is not an active peered server",
        )
    device_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == auth.device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if device_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active device identity key required to mint passport",
        )

    cfg: Settings = request.app.state.settings
    server_identity = request.app.state.server_identity
    server_fp = request.app.state.server_sig_fingerprint_sha384
    token, iat, exp, jti = await mint_guest_passport(
        server_sig_priv=server_identity.private_key,
        server_sig_fp_hex=server_fp,
        iss=cfg.home_domain,
        aud=target_domain,
        sub=auth.user.id,
        username=auth.user.username,
        display_name=auth.user.display_name,
        device_id=device_key.device_id,
        ik_sig_pub=device_key.ik_sig_pub,
        dk_kem_pub=device_key.dk_kem_pub,
        device_self_sig=device_key.device_self_sig,
        fingerprint_sha384=device_key.fingerprint_sha384,
        ttl_seconds=payload.ttl_seconds,
        channel_id=payload.channel_id,
    )
    return MintPassportResponse(
        passport=token,
        target_domain=target_domain,
        expires_in_seconds=exp - iat,
        exp=exp,
        jti=jti,
    )


# ---------------------------------------------------------------------------
# 4. Guest Passport Exchange & Scoped Channel Enter/Leave
# ---------------------------------------------------------------------------


@router.post("/api/v1/federation/dm/call/join-proxy")
async def s2s_dm_call_join_proxy(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Mint a LiveKit join payload over S2S for a non-peered federated 1:1 DM call."""
    from campfire_server.rooms.livekit_service import (
        LIVEKIT_TOKEN_TTL_SECONDS,
        LiveKitNotConfiguredError,
    )
    from campfire_server.rooms.state import DEFAULT_RESERVATION_TTL_S
    from campfire_server.routers.dm_calls import (
        _build_turn_only_ice_servers,
        get_dm_calls_manager,
    )
    from campfire_server.routers.federation import _parse_required_str as _pstr

    verified = await verify_s2s_request(request, db, require_peered=False)
    try:
        body = json.loads(verified.raw_body.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid JSON payload",
        ) from exc
    if not isinstance(body, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object",
        )

    dm_id = _parse_required_uuid(body, "dm_id")
    call_id = _parse_required_uuid(body, "call_id")
    from_handle = _pstr(body, "from_handle").lower()
    to_username = _pstr(body, "to_username").lower()
    guest_uid = _parse_required_uuid(body, "user_id")
    guest_username = _pstr(body, "username").lower()
    guest_display = str(body.get("display_name") or guest_username)
    device_id = _parse_required_uuid(body, "device_id")
    ik_sig_pub_b64 = _pstr(body, "ik_sig_pub")
    dk_kem_pub_b64 = _pstr(body, "dk_kem_pub")
    device_self_sig_b64 = _pstr(body, "device_self_sig")
    fingerprint_sha384 = str(body.get("fingerprint_sha384") or "").strip().lower()

    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    from_username, from_domain, canonical_from = parse_canonical_handle(from_handle, local_domain)
    if from_domain != verified.origin_domain or guest_username != from_username:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="from_handle/username must match signed X-Campfire-Origin-Domain",
        )
    allowed, deny_reason = await check_dm_domain_allowed(
        db, from_domain, trust_tier=verified.trust_tier
    )
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=deny_reason or "federation_denied",
        )

    peer_row = await db.get(FederatedPeer, from_domain)
    is_peered = peer_row is not None and peer_row.status == "peered"
    if not is_peered and not _build_turn_only_ice_servers(cfg, guest_uid):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="relayed_calls_require_turn_relay",
        )

    target = (
        await db.execute(
            select(User).where(
                User.username == to_username,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    if target is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN
            if verified.trust_tier == "lease"
            else status.HTTP_404_NOT_FOUND,
            detail=(
                "peer_not_trusted"
                if verified.trust_tier == "lease"
                else "Target user not found"
            ),
        )
    if verified.trust_tier == "lease":
        from campfire_server.federation.constellation import has_active_dm_lease

        if not await has_active_dm_lease(db, target.id, canonical_from, from_domain):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="peer_not_trusted",
            )

    target_handle = format_handle(target.username, local_domain)
    expected_dm_id = make_federated_dm_id(canonical_from, target_handle)
    if dm_id != expected_dm_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Federated dm_id does not match deterministic pair UUID",
        )

    edge = (
        await db.execute(
            select(Friendship).where(
                Friendship.user_id == target.id,
                Friendship.peer_handle == canonical_from,
            )
        )
    ).scalar_one_or_none()
    if edge is None or edge.status != "accepted":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Federated DM calls require an accepted friendship",
        )

    dm_calls = get_dm_calls_manager(request.app.state)
    active_call = await dm_calls.aget_call(dm_id)
    if (
        active_call is None
        or active_call.call_id != call_id
        or not active_call.is_federated
        or active_call.host_domain != local_domain
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Matching active host call not found",
        )

    guest_user = await upsert_shadow_user_and_keys(
        db,
        remote_user_id=guest_uid,
        remote_username=from_username,
        remote_domain=from_domain,
        display_name=guest_display,
        devices=[
            {
                "device_id": str(device_id),
                "ik_sig_pub": ik_sig_pub_b64,
                "dk_kem_pub": dk_kem_pub_b64,
                "device_self_sig": device_self_sig_b64,
                "fingerprint_sha384": fingerprint_sha384 or None,
            }
        ],
    )
    if guest_user.is_banned or guest_user.status != "active":
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Caller account is banned on this server",
        )
    if await is_pair_blocked(db, target.id, guest_user.id):
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Call blocked",
        )

    grant = await db.get(FederatedGuestGrant, (guest_user.id, dm_id))
    now = datetime.now(UTC)
    if grant is None or ensure_utc(grant.expires_at) <= now:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required for proxied call join",
        )

    channel = await db.get(Channel, dm_id)
    if channel is None:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM channel not found",
        )
    current_key_epoch = int(channel.current_key_epoch)
    scene_id = channel.scene_id
    guest_key = await db.get(UserIdentityKey, device_id)
    ik_fp = guest_key.fingerprint_sha384 if guest_key is not None else fingerprint_sha384
    guest_user_id = guest_user.id
    guest_display_name = guest_user.display_name
    guest_role = guest_user.role
    await db.commit()
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    reserved = await room_state.reserve_slot(
        dm_id, guest_user_id, 2, ttl_s=DEFAULT_RESERVATION_TTL_S
    )
    if not reserved:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Campfire Full (2/2)",
        )
    room_name = build_room_name(dm_id)
    try:
        await lk_service.ensure_room_max_participants(room_name, 2)
    except Exception as exc:
        logger.warning(
            "failed ensuring proxied DM call LiveKit room max_participants",
            extra={"room_name": room_name, "error": type(exc).__name__},
        )
    try:
        token = lk_service.mint_join_token(
            channel_id=dm_id,
            user_id=guest_user_id,
            device_id=device_id,
            display_name=guest_display_name,
            ik_fingerprint=ik_fp,
            role=guest_role,
            avatar_recipe="",
            seat_id="",
            toast_active=False,
            home_domain=from_domain,
            is_guest=True,
            allow_stream_broadcast=True,
            ttl_seconds=LIVEKIT_TOKEN_TTL_SECONDS,
        )
    except LiveKitNotConfiguredError as exc:
        await room_state.release_reservation(dm_id, guest_user_id)
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="LiveKit credentials are not configured",
        ) from exc

    snapshot = await room_state.snapshot(dm_id, 2, scene_id=scene_id)
    return {
        "livekit_url": cfg.livekit_public_url,
        "token": token,
        "room_name": room_name,
        "expires_in_seconds": LIVEKIT_TOKEN_TTL_SECONDS,
        "reservation_expires_in_seconds": int(DEFAULT_RESERVATION_TTL_S),
        "current_key_epoch": current_key_epoch,
        "room_snapshot": snapshot,
        "relay_only": not is_peered,
    }


@router.post("/api/v1/federation/guest/exchange", response_model=GuestExchangeResponse)
async def exchange_guest_passport(
    payload: GuestExchangeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> GuestExchangeResponse:
    """Exchange a peered server's PQ Guest Passport for a non-refreshable guest JWT."""
    await acheck_rate_limit(request, "federation_guest_exchange", limit=30, window_seconds=60)
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="federation_disabled",
        )

    # Peek at payload.iss to look up pinned peer key before full cryptographic verify.
    parts = payload.passport.strip().split(".")
    if len(parts) != 4 or parts[0] != "cfp1":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed guest passport format",
        )
    import base64

    try:
        pad = "=" * ((4 - len(parts[2]) % 4) % 4)
        peek_payload = json.loads(base64.urlsafe_b64decode(parts[2] + pad).decode("utf-8"))
        iss_domain = str(peek_payload.get("iss") or "").strip().lower()
    except Exception as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed guest passport payload",
        ) from exc

    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    if not iss_domain or iss_domain == local_domain:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid passport issuer domain",
        )

    rule = await db.get(FederatedDomainRule, iss_domain)
    if rule is not None and rule.rule == "block":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Issuer domain is blocked",
        )

    peer = await db.get(FederatedPeer, iss_domain)
    if peer is None or peer.status != "peered":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Issuer domain is not an active peered server",
        )

    verified_claims = await verify_guest_passport_token(
        payload.passport,
        expected_aud=local_domain,
        peer_sig_public_key=peer.server_sig_public_key,
        expected_kid=peer.fingerprint_sha384,
    )
    verified_iss = str(verified_claims.get("iss") or "").strip().lower()
    if verified_iss != iss_domain:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport issuer mismatch",
        )
    passport_channel_id: UUID | None = None
    raw_passport_ch = verified_claims.get("channel_id")
    if raw_passport_ch is not None and str(raw_passport_ch).strip():
        try:
            passport_channel_id = UUID(str(raw_passport_ch))
        except (ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Malformed guest passport channel_id claim",
            ) from exc

    # Atomic jti replay rejection.
    passport_jti = str(verified_claims["jti"]).strip()
    db.add(
        FederationReplayNonce(
            origin_domain=f"passport:{iss_domain}",
            nonce=passport_jti,
            expires_at=datetime.now(UTC) + timedelta(seconds=S2S_NONCE_TTL_SECONDS),
        )
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport replay detected",
        ) from exc

    remote_uid = UUID(str(verified_claims["sub"]))
    remote_username = str(verified_claims["username"]).strip().lower()
    device_id = UUID(str(verified_claims["device_id"]))
    display_name = str(verified_claims.get("display_name") or remote_username)

    guest_user = await upsert_shadow_user_and_keys(
        db,
        remote_user_id=remote_uid,
        remote_username=remote_username,
        remote_domain=iss_domain,
        display_name=display_name,
        devices=[
            {
                "device_id": str(device_id),
                "ik_sig_pub": verified_claims["ik_sig_pub"],
                "dk_kem_pub": verified_claims["dk_kem_pub"],
                "device_self_sig": verified_claims["device_self_sig"],
                "fingerprint_sha384": verified_claims.get("fingerprint_sha384"),
            }
        ],
    )
    if guest_user.is_banned or guest_user.status != "active":
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Guest account is banned on this server",
        )

    # Issue non-refreshable guest session (1h TTL, random high-entropy unused hash).
    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=GUEST_GRANT_TTL_SECONDS)
    unusable_refresh_hash = hash_opaque_token(f"guest-no-refresh:{secrets.token_urlsafe(32)}")
    session = Session(
        id=uuid4(),
        user_id=guest_user.id,
        device_id=device_id,
        refresh_token_hash=unusable_refresh_hash,
        token_family_id=uuid4(),
        expires_at=expires_at,
        last_seen_at=now,
    )
    db.add(session)
    await db.commit()

    if passport_channel_id is not None:
        await _set_guest_channel_scope(
            request.app.state, session.id, passport_channel_id, expires_at
        )

    access_ttl = min(cfg.jwt_access_ttl_seconds, GUEST_GRANT_TTL_SECONDS)
    access_token, _jti = create_access_token(
        secret_key_bytes=cfg.secret_key_bytes,
        user_id=guest_user.id,
        device_id=device_id,
        session_id=session.id,
        role="guest",
        ttl_seconds=access_ttl,
        scoped_channel_id=passport_channel_id,
    )

    accessible = await list_guest_accessible_channels(db, guest_user)
    if passport_channel_id is not None:
        accessible = [ch for ch in accessible if ch.id == passport_channel_id]
        if not accessible:
            # Phase 9.8: allow gch-scoped guest JWT for an active federated DM call
            dm_ch = await db.get(Channel, passport_channel_id)
            if dm_ch is not None and dm_ch.type == "dm":
                dm_part = await db.get(DmParticipant, (dm_ch.id, guest_user.id))
                grant = await db.get(FederatedGuestGrant, (guest_user.id, dm_ch.id))
                dm_calls_mgr: DmCallManager | None = getattr(request.app.state, "dm_calls", None)
                active_call = (
                    await dm_calls_mgr.aget_call(dm_ch.id) if dm_calls_mgr is not None else None
                )
                other_part = (
                    await db.execute(
                        select(DmParticipant.user_id).where(
                            DmParticipant.dm_thread_id == dm_ch.id,
                            DmParticipant.user_id != guest_user.id,
                        )
                    )
                ).scalars().first()
                not_blocked = True
                if other_part is not None:
                    not_blocked = not await is_pair_blocked(db, guest_user.id, other_part)
                grant_active = grant is not None and ensure_utc(grant.expires_at) > now
                if dm_part is not None and grant_active and active_call is not None and not_blocked:
                    accessible = [dm_ch]
    return GuestExchangeResponse(
        access_token=access_token,
        expires_in_seconds=access_ttl,
        user=UserPublic(
            id=guest_user.id,
            username=effective_username(guest_user),
            display_name=guest_user.display_name,
            home_domain=guest_user.home_domain,
            handle=format_user_handle(guest_user),
            role="guest",
            is_bot=False,
            is_remote=True,
            has_avatar=bool(guest_user.avatar_sha256),
            avatar_sha256=guest_user.avatar_sha256,
            mfa_enabled=False,
            default_avatar_preset_id=None,
        ),
        device_id=device_id,
        peer_domain=iss_domain,
        allow_stream_broadcast=bool(peer.allow_stream_broadcast),
        accessible_channels=[
            GuestChannelSummary(
                id=ch.id,
                name=ch.name,
                type=ch.type,
                federation_access=ch.federation_access,
                current_key_epoch=int(ch.current_key_epoch),
                max_occupants=ch.max_occupants,
                scene_id=ch.scene_id,
            )
            for ch in accessible
        ],
    )


@router.post(
    "/api/v1/channels/{channel_id}/guest/enter",
    response_model=GuestEnterResponse,
)
async def guest_enter_channel(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> GuestEnterResponse:
    """Create a zero-history ``FederatedGuestGrant`` and trigger CEK rotation if needed."""
    if not (auth.role == "guest" or auth.user.is_remote):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only federated guests may call guest/enter",
        )
    # Enforce optional passport channel_id scoping (persisted in JWT `gch` claim).
    scoped_ch_id = auth.scoped_channel_id or await _get_guest_channel_scope(
        request.app.state, auth.session_id
    )
    if scoped_ch_id is not None and scoped_ch_id != channel_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="passport_channel_scope_mismatch",
        )

    channel = (
        await db.execute(
            select(Channel).where(Channel.id == channel_id).with_for_update()
        )
    ).scalar_one_or_none()
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    guest_domain = auth.user.home_domain.lower()
    peer = (
        await db.execute(
            select(FederatedPeer).where(FederatedPeer.domain == guest_domain).with_for_update()
        )
    ).scalar_one_or_none()
    if not await can_guest_access_channel(db, auth.user, channel, peer=peer):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Guest access to this channel is not permitted",
        )
    assert peer is not None

    now = datetime.now(UTC)
    expires_at = now + timedelta(seconds=GUEST_GRANT_TTL_SECONDS)

    # Atomic max_concurrent_guests enforcement across distinct active guests from peer_domain.
    active_peer_grants = (
        await db.execute(
            select(FederatedGuestGrant.user_id, FederatedGuestGrant.expires_at).where(
                FederatedGuestGrant.peer_domain == guest_domain,
            )
        )
    ).all()
    active_peer_user_ids = {
        uid for uid, exp in active_peer_grants if ensure_utc(exp) > now
    }
    if (
        auth.user.id not in active_peer_user_ids
        and len(active_peer_user_ids) >= int(peer.max_concurrent_guests)
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="peer_guest_limit_reached",
        )

    min_epoch = await compute_guest_min_epoch(db, channel)
    rotation_needed = min_epoch > int(channel.current_key_epoch)

    existing_grant = await db.get(FederatedGuestGrant, (auth.user.id, channel.id))
    if existing_grant is None:
        grant = FederatedGuestGrant(
            user_id=auth.user.id,
            channel_id=channel.id,
            peer_domain=guest_domain,
            min_epoch=min_epoch,
            granted_at=now,
            expires_at=expires_at,
        )
        db.add(grant)
    else:
        existing_grant.min_epoch = max(int(existing_grant.min_epoch), min_epoch)
        existing_grant.expires_at = expires_at
        min_epoch = int(existing_grant.min_epoch)
        rotation_needed = min_epoch > int(channel.current_key_epoch)

    if rotation_needed:
        channel.cek_rotation_pending = True

    ch_id = channel.id
    current_epoch = int(channel.current_key_epoch)
    guest_uid = auth.user.id
    guest_handle = format_user_handle(auth.user)
    guest_display = auth.user.display_name
    await db.commit()
    await db.close()

    from campfire_server.security.deps import invalidate_auth_cache

    invalidate_auth_cache(request, user_id=guest_uid)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        # Defer WS channel grant when CEK rotation is pending so the guest cannot
        # receive pre-rotation epoch messages; upload_cek_envelopes grants WS access
        # as soon as the new epoch envelopes are stored.
        if not rotation_needed:
            if hasattr(ws_hub, "agrant_guest_channel"):
                await ws_hub.agrant_guest_channel(guest_uid, ch_id, home_domain=guest_domain)
            else:
                ws_hub.grant_guest_channel(guest_uid, ch_id, home_domain=guest_domain)
        await ws_hub.broadcast_channel(
            ch_id,
            None,
            "guest_entered",
            {
                "channel_id": str(ch_id),
                "user_id": str(guest_uid),
                "handle": guest_handle,
                "home_domain": guest_domain,
                "display_name": guest_display,
                "min_epoch": min_epoch,
            },
        )
        if rotation_needed:
            await ws_hub.broadcast_channel(
                ch_id,
                None,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": current_epoch,
                    "next_epoch": current_epoch + 1,
                    "reason": "guest_joined",
                    "excluded_user_id": None,
                    "excluded_device_id": None,
                },
            )

    return GuestEnterResponse(
        channel_id=ch_id,
        min_epoch=min_epoch,
        current_key_epoch=current_epoch,
        cek_rotation_required=rotation_needed,
        expires_at=expires_at,
    )


@router.post(
    "/api/v1/channels/{channel_id}/guest/leave",
    response_model=GuestLeaveResponse,
)
async def guest_leave_channel(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> GuestLeaveResponse:
    """Revoke guest grant & envelopes for ``channel_id`` and emit CEK rotation."""
    if not (auth.role == "guest" or auth.user.is_remote):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only federated guests may call guest/leave",
        )
    channel = await db.get(Channel, channel_id)
    if channel is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    had_grant, current_epoch = await revoke_guest_channel_grant(
        db,
        user_id=auth.user.id,
        channel=channel,
        reason="guest_left",
    )
    guest_uid = auth.user.id
    guest_handle = format_user_handle(auth.user)
    guest_domain = auth.user.home_domain.lower()
    ch_id = channel.id
    await db.commit()
    await db.close()

    from campfire_server.security.deps import invalidate_auth_cache

    invalidate_auth_cache(request, user_id=guest_uid)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        if hasattr(ws_hub, "arevoke_guest_channel"):
            await ws_hub.arevoke_guest_channel(guest_uid, ch_id)
        else:
            ws_hub.revoke_guest_channel(guest_uid, ch_id)
        if had_grant:
            await ws_hub.broadcast_channel(
                ch_id,
                None,
                "guest_left",
                {
                    "channel_id": str(ch_id),
                    "user_id": str(guest_uid),
                    "handle": guest_handle,
                    "home_domain": guest_domain,
                },
            )
            await ws_hub.broadcast_channel(
                ch_id,
                None,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": current_epoch,
                    "next_epoch": current_epoch + 1,
                    "reason": "guest_left",
                    "excluded_user_id": str(guest_uid),
                    "excluded_device_id": None,
                },
                exclude_user_id=guest_uid,
            )

    return GuestLeaveResponse(
        channel_id=ch_id,
        left=had_grant,
        cek_rotation_required=had_grant,
    )


# ---------------------------------------------------------------------------
# 5. Admin Federation Management Endpoints
# ---------------------------------------------------------------------------


def _build_federation_settings_public(server_cfg: ServerSettings) -> FederationSettingsPublic:
    from campfire_server.federation.constellation import is_contact_card_intro_allowed

    return FederationSettingsPublic(
        federation_enabled=bool(server_cfg.federation_enabled),
        dm_federation_policy=server_cfg.dm_federation_policy,  # type: ignore[arg-type]
        allow_contact_card_dms=bool(server_cfg.allow_contact_card_dms),
        default_federation_discoverability=getattr(
            server_cfg, "default_federation_discoverability", "leases_only"
        ),  # type: ignore[arg-type]
        allow_nexus_domain_fallback=bool(
            getattr(server_cfg, "allow_nexus_domain_fallback", False)
        ),
        effective_contact_card_dms_allowed=is_contact_card_intro_allowed(server_cfg),
        federation_posture=derive_federation_posture(server_cfg),
        min_constellation_domain_age_hours=int(
            getattr(server_cfg, "min_constellation_domain_age_hours", 0) or 0
        ),
        s2s_intro_pow_difficulty_bits=int(
            getattr(server_cfg, "s2s_intro_pow_difficulty_bits", 0) or 0
        ),
        s2s_intro_pow_mode=str(
            getattr(server_cfg, "s2s_intro_pow_mode", "fixed") or "fixed"
        ),  # type: ignore[arg-type]
        s2s_cold_intro_origin_limit_per_hour=int(
            getattr(server_cfg, "s2s_cold_intro_origin_limit_per_hour", 15) or 15
        ),
        s2s_cold_intro_sender_limit_per_hour=int(
            getattr(server_cfg, "s2s_cold_intro_sender_limit_per_hour", 4) or 4
        ),
        max_pending_inbound_requests_per_origin=int(
            getattr(server_cfg, "max_pending_inbound_requests_per_origin", 25) or 25
        ),
        spam_circuit_breaker_unique_users=int(
            getattr(server_cfg, "spam_circuit_breaker_unique_users", 3)
            if getattr(server_cfg, "spam_circuit_breaker_unique_users", None) is not None
            else 3
        ),
        spam_circuit_breaker_cooldown_days=int(
            getattr(server_cfg, "spam_circuit_breaker_cooldown_days", 7) or 7
        ),
    )


@router.get(
    "/api/v1/admin/federation/settings",
    response_model=FederationSettingsPublic,
)
async def get_federation_settings(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> FederationSettingsPublic:
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server settings not initialized",
        )
    return _build_federation_settings_public(server_cfg)


@router.patch(
    "/api/v1/admin/federation/settings",
    response_model=FederationSettingsPublic,
)
async def patch_federation_settings(
    payload: FederationSettingsPatch,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> FederationSettingsPublic:
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server settings not initialized",
        )
    fields = payload.model_fields_set
    eviction_plan: GuestEvictionPlan | None = None
    was_enabled = bool(server_cfg.federation_enabled)
    prev_policy = (server_cfg.dm_federation_policy or "peered_only").strip().lower()

    if "federation_posture" in fields and payload.federation_posture is not None:
        posture_map: dict[str, tuple[bool, str, bool, str]] = {
            "isolated": (False, "local_only", False, "leases_only"),
            "peered_cards": (True, "peered_only", True, "leases_only"),
            "constellation": (True, "constellation", True, "constellation"),
            "open": (True, "open", True, "anyone"),
        }
        p_enabled, p_policy, p_cc, p_disc = posture_map[payload.federation_posture]
        server_cfg.federation_enabled = p_enabled
        server_cfg.dm_federation_policy = p_policy
        server_cfg.allow_contact_card_dms = p_cc
        server_cfg.default_federation_discoverability = p_disc

    if "federation_enabled" in fields and payload.federation_enabled is not None:
        server_cfg.federation_enabled = payload.federation_enabled
    if "dm_federation_policy" in fields and payload.dm_federation_policy is not None:
        server_cfg.dm_federation_policy = payload.dm_federation_policy
    if "allow_contact_card_dms" in fields and payload.allow_contact_card_dms is not None:
        server_cfg.allow_contact_card_dms = payload.allow_contact_card_dms
    if (
        "default_federation_discoverability" in fields
        and payload.default_federation_discoverability is not None
    ):
        server_cfg.default_federation_discoverability = payload.default_federation_discoverability
    elif (
        "federation_posture" not in fields
        and "dm_federation_policy" in fields
        and payload.dm_federation_policy is not None
        and server_cfg.default_federation_discoverability
        == default_discoverability_for_policy(prev_policy)
    ):
        # Auto-track ceiling when admin hadn't manually customized it away from the policy default.
        server_cfg.default_federation_discoverability = default_discoverability_for_policy(
            server_cfg.dm_federation_policy
        )
    if (
        "allow_nexus_domain_fallback" in fields
        and payload.allow_nexus_domain_fallback is not None
    ):
        server_cfg.allow_nexus_domain_fallback = payload.allow_nexus_domain_fallback
    if (
        "min_constellation_domain_age_hours" in fields
        and payload.min_constellation_domain_age_hours is not None
    ):
        server_cfg.min_constellation_domain_age_hours = payload.min_constellation_domain_age_hours
    if (
        "s2s_intro_pow_difficulty_bits" in fields
        and payload.s2s_intro_pow_difficulty_bits is not None
    ):
        bits = int(payload.s2s_intro_pow_difficulty_bits)
        if bits != 0 and not (16 <= bits <= 24):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="s2s_intro_pow_difficulty_bits must be 0 or between 16 and 24",
            )
        server_cfg.s2s_intro_pow_difficulty_bits = bits
    if "s2s_intro_pow_mode" in fields and payload.s2s_intro_pow_mode is not None:
        server_cfg.s2s_intro_pow_mode = payload.s2s_intro_pow_mode
    if (
        "s2s_cold_intro_origin_limit_per_hour" in fields
        and payload.s2s_cold_intro_origin_limit_per_hour is not None
    ):
        server_cfg.s2s_cold_intro_origin_limit_per_hour = (
            payload.s2s_cold_intro_origin_limit_per_hour
        )
    if (
        "s2s_cold_intro_sender_limit_per_hour" in fields
        and payload.s2s_cold_intro_sender_limit_per_hour is not None
    ):
        server_cfg.s2s_cold_intro_sender_limit_per_hour = (
            payload.s2s_cold_intro_sender_limit_per_hour
        )
    if (
        "max_pending_inbound_requests_per_origin" in fields
        and payload.max_pending_inbound_requests_per_origin is not None
    ):
        server_cfg.max_pending_inbound_requests_per_origin = (
            payload.max_pending_inbound_requests_per_origin
        )
    if (
        "spam_circuit_breaker_unique_users" in fields
        and payload.spam_circuit_breaker_unique_users is not None
    ):
        server_cfg.spam_circuit_breaker_unique_users = payload.spam_circuit_breaker_unique_users
    if (
        "spam_circuit_breaker_cooldown_days" in fields
        and payload.spam_circuit_breaker_cooldown_days is not None
    ):
        server_cfg.spam_circuit_breaker_cooldown_days = payload.spam_circuit_breaker_cooldown_days

    if was_enabled and not bool(server_cfg.federation_enabled):
        eviction_plan = await revoke_guest_grants_matching(
            db,
            revoke_sessions=True,
        )

    await db.commit()
    await db.refresh(server_cfg)
    from campfire_server.federation.constellation import invalidate_voucher_sessions
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    if not bool(server_cfg.federation_enabled) or (
        prev_policy == "constellation" and server_cfg.dm_federation_policy != "constellation"
    ):
        invalidate_voucher_sessions(request.app.state, clear_all=True)
    out = _build_federation_settings_public(server_cfg)
    if eviction_plan is not None:
        await db.close()
        await execute_guest_eviction_post_commit(
            request.app.state,
            eviction_plan,
            reason="federation_disabled",
            disconnect_users=True,
        )
    return out


@router.get("/api/v1/admin/federation/peers", response_model=list[PeerPublic])
async def admin_list_peers(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[PeerPublic]:
    rows = (
        await db.execute(select(FederatedPeer).order_by(FederatedPeer.domain.asc()))
    ).scalars().all()
    return [_peer_to_public(r) for r in rows]


@router.post(
    "/api/v1/admin/federation/peers",
    response_model=PeerPublic,
    status_code=status.HTTP_201_CREATED,
)
async def admin_add_peer(
    payload: AddPeerRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PeerPublic:
    norm_domain = _norm_domain(payload.domain)
    cfg: Settings = request.app.state.settings
    if norm_domain == cfg.home_domain.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Cannot peer with your own domain",
        )
    if await db.get(FederatedPeer, norm_domain) is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Peer already exists",
        )
    domain_rule = await db.get(FederatedDomainRule, norm_domain)
    if domain_rule is not None and domain_rule.rule == "block":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Domain is blocked by a domain rule; remove the block before peering",
        )

    discovered = await discover_and_verify_peer(
        request,
        domain=norm_domain,
        base_url=payload.base_url,
        use_cache=False,
    )
    if payload.expected_fingerprint_sha384 is not None and not hmac.compare_digest(
        payload.expected_fingerprint_sha384.strip().lower(),
        discovered.fingerprint_sha384.lower(),
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Peer fingerprint does not match expected_fingerprint_sha384",
        )

    now = datetime.now(UTC)
    peer = FederatedPeer(
        domain=norm_domain,
        base_url=discovered.base_url,
        community_name=discovered.community_name,
        server_sig_public_key=discovered.server_sig_public_key,
        fingerprint_sha384=discovered.fingerprint_sha384,
        status="peered",
        allow_campfires=payload.allow_campfires,
        allow_text_channels=payload.allow_text_channels,
        allow_stream_broadcast=payload.allow_stream_broadcast,
        max_concurrent_guests=payload.max_concurrent_guests,
        created_by=auth.user.id,
        verified_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(peer)
    db.add(
        ModerationLog(
            id=uuid4(),
            action="federation_peer_added",
            actor_id=auth.user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"domain": norm_domain, "fingerprint_sha384": discovered.fingerprint_sha384},
            ),
        )
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Peer already exists",
        ) from exc
    await db.refresh(peer)
    from campfire_server.federation.discovery import invalidate_local_server_card_cache

    invalidate_local_server_card_cache(request.app.state)
    return _peer_to_public(peer)


@router.patch("/api/v1/admin/federation/peers/{domain}", response_model=PeerPublic)
async def admin_update_peer(
    domain: str,
    payload: UpdatePeerRequest,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PeerPublic:
    norm_domain = _norm_domain(domain)
    peer = await db.get(FederatedPeer, norm_domain)
    if peer is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Peer not found",
        )
    fields = payload.model_fields_set
    disabled_types: list[str] = []
    lowered_cap: int | None = None
    stream_broadcast_revoked = False

    if "allow_campfires" in fields and payload.allow_campfires is not None:
        if peer.allow_campfires and not payload.allow_campfires:
            disabled_types.extend(("campfire", "video"))
        peer.allow_campfires = payload.allow_campfires
    if "allow_text_channels" in fields and payload.allow_text_channels is not None:
        if peer.allow_text_channels and not payload.allow_text_channels:
            disabled_types.append("text")
        peer.allow_text_channels = payload.allow_text_channels
    if "allow_stream_broadcast" in fields and payload.allow_stream_broadcast is not None:
        if peer.allow_stream_broadcast and not payload.allow_stream_broadcast:
            stream_broadcast_revoked = True
        peer.allow_stream_broadcast = payload.allow_stream_broadcast
    if "max_concurrent_guests" in fields and payload.max_concurrent_guests is not None:
        if payload.max_concurrent_guests < int(peer.max_concurrent_guests):
            lowered_cap = int(payload.max_concurrent_guests)
        peer.max_concurrent_guests = payload.max_concurrent_guests
    peer.updated_at = datetime.now(UTC)

    eviction_plans: list[GuestEvictionPlan] = []
    if disabled_types:
        eviction_plans.append(
            await revoke_guest_grants_matching(
                db,
                peer_domain=norm_domain,
                channel_types=tuple(disabled_types),
            )
        )
    if lowered_cap is not None:
        eviction_plans.append(
            await revoke_guest_grants_matching(
                db,
                peer_domain=norm_domain,
                keep_latest_n_for_peer=lowered_cap,
            )
        )
    await db.commit()
    await db.refresh(peer)
    out = _peer_to_public(peer)

    streaming_peer_uids: list[tuple[UUID, UUID]] = []
    if stream_broadcast_revoked:
        room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
        if room_state is not None:
            peer_uids = (
                await db.execute(
                    select(User.id).where(
                        User.is_remote.is_(True),
                        User.home_domain == norm_domain,
                    )
                )
            ).scalars().all()
            for puid in peer_uids:
                for ch_str in await room_state.aactive_channel_ids_for_user(puid):
                    try:
                        streaming_peer_uids.append((UUID(ch_str), puid))
                    except ValueError:
                        continue
    await db.close()

    for plan in eviction_plans:
        if plan.affected_channels or plan.revoked_user_ids:
            await execute_guest_eviction_post_commit(
                request.app.state,
                plan,
                reason="peer_policy_updated",
            )
    if stream_broadcast_revoked and streaming_peer_uids:
        lk_service: LiveKitServiceProtocol | None = getattr(
            request.app.state, "livekit_service", None
        )
        room_state = getattr(request.app.state, "room_state", None)
        for ch_id, puid in streaming_peer_uids:
            if lk_service is not None:
                try:
                    await lk_service.remove_participant(build_room_name(ch_id), str(puid).lower())
                except Exception as exc:
                    logger.warning(
                        "failed removing peer guest after stream broadcast revoked",
                        extra={"error": type(exc).__name__},
                    )
            if room_state is not None:
                await room_state.mark_left(ch_id, puid)
    return out


async def _evict_peer_guests_post_commit(
    request: Request,
    *,
    peer_domain: str,
    affected_channels: list[tuple[UUID, int]],
    revoked_user_ids: list[UUID],
) -> None:
    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    lk_service: LiveKitServiceProtocol | None = getattr(request.app.state, "livekit_service", None)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)

    for ch_id, _ in affected_channels:
        for uid in revoked_user_ids:
            if lk_service is not None:
                try:
                    await lk_service.remove_participant(build_room_name(ch_id), str(uid).lower())
                except Exception as exc:
                    logger.warning(
                        "failed removing suspended peer guest from LiveKit",
                        extra={"error": type(exc).__name__},
                    )
            if room_state is not None:
                await room_state.mark_left(ch_id, uid)

    if ws_hub is not None:
        await ws_hub.disconnect_domain_guests(
            peer_domain,
            code=4403,
            reason="peer_suspended",
        )
        for ch_id, current_epoch in affected_channels:
            await ws_hub.broadcast_channel(
                ch_id,
                None,
                "peer_suspended",
                {"channel_id": str(ch_id), "peer_domain": peer_domain},
            )
            await ws_hub.broadcast_channel(
                ch_id,
                None,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": current_epoch,
                    "next_epoch": current_epoch + 1,
                    "reason": "peer_suspended",
                    "excluded_user_id": None,
                    "excluded_device_id": None,
                },
            )


@router.post("/api/v1/admin/federation/peers/{domain}/suspend", response_model=PeerPublic)
async def admin_suspend_peer(
    domain: str,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PeerPublic:
    """One-click peer suspension: evicts guests, deletes grants/envelopes, rotates CEKs."""
    norm_domain = _norm_domain(domain)
    peer = await db.get(FederatedPeer, norm_domain)
    if peer is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Peer not found",
        )
    peer.status = "suspended"
    peer.updated_at = datetime.now(UTC)
    affected_channels, revoked_user_ids = await revoke_all_peer_guests(
        db, peer_domain=norm_domain
    )
    cfg: Settings = request.app.state.settings
    db.add(
        ModerationLog(
            id=uuid4(),
            action="federation_peer_suspended",
            actor_id=auth.user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"domain": norm_domain, "revoked_guests": len(revoked_user_ids)},
            ),
        )
    )
    await db.commit()
    await db.refresh(peer)
    from campfire_server.federation.constellation import invalidate_voucher_sessions

    invalidate_voucher_sessions(request.app.state, domain=norm_domain)
    out = _peer_to_public(peer)
    await db.close()
    await _evict_peer_guests_post_commit(
        request,
        peer_domain=norm_domain,
        affected_channels=affected_channels,
        revoked_user_ids=revoked_user_ids,
    )
    return out


@router.post("/api/v1/admin/federation/peers/{domain}/unsuspend", response_model=PeerPublic)
async def admin_unsuspend_peer(
    domain: str,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PeerPublic:
    norm_domain = _norm_domain(domain)
    peer = await db.get(FederatedPeer, norm_domain)
    if peer is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Peer not found",
        )
    peer.status = "peered"
    peer.updated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(peer)
    _ = auth
    return _peer_to_public(peer)


@router.delete("/api/v1/admin/federation/peers/{domain}", status_code=status.HTTP_204_NO_CONTENT)
async def admin_delete_peer(
    domain: str,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    norm_domain = _norm_domain(domain)
    peer = await db.get(FederatedPeer, norm_domain)
    if peer is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Peer not found",
        )
    affected_channels, revoked_user_ids = await revoke_all_peer_guests(
        db, peer_domain=norm_domain
    )
    await db.delete(peer)
    cfg: Settings = request.app.state.settings
    db.add(
        ModerationLog(
            id=uuid4(),
            action="federation_peer_removed",
            actor_id=auth.user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {"domain": norm_domain},
            ),
        )
    )
    await db.commit()
    await db.close()
    await _evict_peer_guests_post_commit(
        request,
        peer_domain=norm_domain,
        affected_channels=affected_channels,
        revoked_user_ids=revoked_user_ids,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/api/v1/admin/federation/domain-rules", response_model=list[DomainRulePublic])
async def admin_list_domain_rules(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[DomainRulePublic]:
    cfg: Settings = request.app.state.settings
    rows = (
        await db.execute(
            select(FederatedDomainRule).order_by(FederatedDomainRule.domain.asc())
        )
    ).scalars().all()
    out: list[DomainRulePublic] = []
    for r in rows:
        reason_text, _ = decrypt_mod_log_note(cfg.secret_key_bytes, r.reason_encrypted)
        out.append(
            DomainRulePublic(
                domain=r.domain,
                rule=r.rule,  # type: ignore[arg-type]
                reason=reason_text,
                expires_at=getattr(r, "expires_at", None),
                created_by=r.created_by,
                created_at=r.created_at,
                updated_at=r.updated_at,
            )
        )
    return out


@router.put("/api/v1/admin/federation/domain-rules/{domain}", response_model=DomainRulePublic)
async def admin_put_domain_rule(
    domain: str,
    payload: DomainRuleInput,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DomainRulePublic:
    norm_domain = _norm_domain(domain)
    cfg: Settings = request.app.state.settings
    reason_enc = (
        encrypt_mod_log_note(cfg.secret_key_bytes, payload.reason)
        if payload.reason
        else None
    )
    now = datetime.now(UTC)
    expires_at = (
        now + timedelta(days=int(payload.expires_in_days))
        if payload.expires_in_days is not None
        else None
    )
    row = await db.get(FederatedDomainRule, norm_domain)
    if row is None:
        row = FederatedDomainRule(
            domain=norm_domain,
            rule=payload.rule,
            reason_encrypted=reason_enc,
            expires_at=expires_at,
            created_by=auth.user.id,
            created_at=now,
            updated_at=now,
        )
        db.add(row)
    else:
        row.rule = payload.rule
        row.reason_encrypted = reason_enc
        row.expires_at = expires_at
        row.updated_at = now
    await db.commit()
    await db.refresh(row)

    affected_channels: list[tuple[UUID, int]] = []
    revoked_user_ids: list[UUID] = []
    if payload.rule == "block":
        affected_channels, revoked_user_ids = await revoke_all_peer_guests(
            db, peer_domain=norm_domain
        )
        await db.commit()

    out = DomainRulePublic(
        domain=row.domain,
        rule=row.rule,  # type: ignore[arg-type]
        reason=payload.reason,
        expires_at=getattr(row, "expires_at", None),
        created_by=row.created_by,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )
    await db.close()
    if payload.rule == "block":
        from campfire_server.federation.constellation import invalidate_voucher_sessions

        invalidate_voucher_sessions(request.app.state, domain=norm_domain)
        await _evict_peer_guests_post_commit(
            request,
            peer_domain=norm_domain,
            affected_channels=affected_channels,
            revoked_user_ids=revoked_user_ids,
        )
    return out


@router.delete(
    "/api/v1/admin/federation/domain-rules/{domain}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def admin_delete_domain_rule(
    domain: str,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    norm_domain = _norm_domain(domain)
    row = await db.get(FederatedDomainRule, norm_domain)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Domain rule not found",
        )
    await db.delete(row)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get(
    "/api/v1/admin/channels/{channel_id}/federation-peers",
    response_model=ChannelFederationPeersPublic,
)
async def admin_get_channel_federation_peers(
    channel_id: UUID,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelFederationPeersPublic:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    domains = (
        await db.execute(
            select(ChannelFederationPeer.peer_domain)
            .where(ChannelFederationPeer.channel_id == channel_id)
            .order_by(ChannelFederationPeer.peer_domain.asc())
        )
    ).scalars().all()
    return ChannelFederationPeersPublic(
        channel_id=channel.id,
        federation_access=channel.federation_access,
        peer_domains=list(domains),
    )


@router.put(
    "/api/v1/admin/channels/{channel_id}/federation-peers",
    response_model=ChannelFederationPeersPublic,
)
async def admin_put_channel_federation_peers(
    channel_id: UUID,
    payload: ChannelFederationPeersBody,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelFederationPeersPublic:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    norm_domains = sorted({_norm_domain(d) for d in payload.peer_domains})
    if norm_domains:
        existing_peers = set(
            (
                await db.execute(
                    select(FederatedPeer.domain).where(
                        FederatedPeer.domain.in_(norm_domains)
                    )
                )
            ).scalars().all()
        )
        missing = [d for d in norm_domains if d not in existing_peers]
        if missing:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Unknown federated peer domain(s): {', '.join(missing)}",
            )

    await db.execute(
        delete(ChannelFederationPeer).where(
            ChannelFederationPeer.channel_id == channel_id
        )
    )
    for dom in norm_domains:
        db.add(ChannelFederationPeer(channel_id=channel_id, peer_domain=dom))

    eviction_plan: GuestEvictionPlan | None = None
    if channel.federation_access == "federated_allowlist":
        eviction_plan = await revoke_guest_grants_matching(
            db,
            channel=channel,
            exclude_peer_domains=set(norm_domains),
        )
    await db.commit()
    out = ChannelFederationPeersPublic(
        channel_id=channel.id,
        federation_access=channel.federation_access,
        peer_domains=norm_domains,
    )
    if eviction_plan is not None and eviction_plan.affected_channels:
        await db.close()
        await execute_guest_eviction_post_commit(
            request.app.state,
            eviction_plan,
            reason="channel_allowlist_updated",
        )
    return out


@router.post("/api/v1/admin/federation/guests/{handle}/ban")
async def admin_ban_guest(
    handle: str,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    cfg: Settings = request.app.state.settings
    remote_user, remote_domain, _ = parse_canonical_handle(handle, cfg.home_domain)
    guest = (
        await db.execute(
            select(User).where(
                User.is_remote.is_(True),
                User.remote_username == remote_user,
                User.home_domain == remote_domain,
            )
        )
    ).scalar_one_or_none()
    if guest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remote guest user not found",
        )
    guest.is_banned = True
    guest.status = "banned"
    eviction_plan = await revoke_guest_grants_matching(
        db,
        user_id=guest.id,
        revoke_sessions=True,
        revoke_identity_keys=True,
    )
    db.add(
        ModerationLog(
            id=uuid4(),
            action="federated_guest_banned",
            actor_id=auth.user.id,
            target_user_id=guest.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes, {"handle": f"{remote_user}@{remote_domain}"}
            ),
        )
    )
    guest_id = guest.id
    await db.commit()
    await db.close()

    await execute_guest_eviction_post_commit(
        request.app.state,
        eviction_plan,
        reason="guest_kicked",
        disconnect_users=True,
        excluded_user_id=guest_id,
    )
    return {"ok": True, "user_id": str(guest_id), "banned": True}


@router.delete(
    "/api/v1/admin/federation/guests/{handle}/ban",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def admin_unban_guest(
    handle: str,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    cfg: Settings = request.app.state.settings
    remote_user, remote_domain, _ = parse_canonical_handle(handle, cfg.home_domain)
    guest = (
        await db.execute(
            select(User).where(
                User.is_remote.is_(True),
                User.remote_username == remote_user,
                User.home_domain == remote_domain,
            )
        )
    ).scalar_one_or_none()
    if guest is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remote guest user not found",
        )
    guest.is_banned = False
    guest.status = "active"
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/api/v1/admin/federation/outbox", response_model=list[OutboxItemPublic])
async def admin_list_outbox(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[OutboxItemPublic]:
    rows = (
        await db.execute(
            select(FederationDmOutbox)
            .order_by(FederationDmOutbox.created_at.desc())
            .limit(200)
        )
    ).scalars().all()
    return [
        OutboxItemPublic(
            id=r.id,
            target_domain=r.target_domain,
            endpoint_path=r.endpoint_path,
            status=r.status,
            attempts=r.attempts,
            max_attempts=r.max_attempts,
            next_attempt_at=r.next_attempt_at,
            last_error=r.last_error,
            created_at=r.created_at,
            updated_at=r.updated_at,
        )
        for r in rows
    ]


@router.post("/api/v1/admin/federation/outbox/retry", response_model=OutboxRetryResponse)
async def admin_retry_outbox(
    request: Request,
    include_permanent: bool = False,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> OutboxRetryResponse:
    now = datetime.now(UTC)
    if include_permanent:
        await db.execute(
            update(FederationDmOutbox)
            .where(FederationDmOutbox.status.in_(("pending", "failed")))
            .values(status="pending", next_attempt_at=now, attempts=0)
        )
    else:
        failed_rows = (
            await db.execute(
                select(FederationDmOutbox).where(
                    FederationDmOutbox.status.in_(("pending", "failed"))
                )
            )
        ).scalars().all()
        for row in failed_rows:
            err = row.last_error or ""
            is_permanent_4xx = (
                row.status == "failed"
                and err.startswith("HTTP 4")
                and not err.startswith(("HTTP 408", "HTTP 429"))
            )
            if is_permanent_4xx:
                continue
            row.status = "pending"
            row.next_attempt_at = now
            row.attempts = 0
    await db.commit()
    await db.close()

    session_factory = request.app.state.db_session_factory
    summary = await flush_federation_outbox(request.app.state, session_factory)
    return OutboxRetryResponse(
        delivered=summary["delivered"],
        retried=summary["retried"],
        failed=summary["failed"],
    )


def _resolve_issuer_nexus_url(
    hubs: list[FederationConstellation],
    issuer_nexus_id: str | None,
) -> str | None:
    if not issuer_nexus_id:
        return None
    norm_id = issuer_nexus_id.strip().lower()
    for hub in hubs:
        if hub.nexus_id and hub.nexus_id.strip().lower() == norm_id:
            return hub.nexus_url.rstrip("/")
        for peer in hub.endorsed_mesh_peers_json or []:
            if isinstance(peer, dict):
                pid = str(peer.get("nexus_id") or "").strip().lower()
                purl = str(peer.get("url") or "").strip().rstrip("/")
                if pid == norm_id and purl:
                    return purl
    return None


@router.get(
    "/api/v1/admin/federation/spam-signals",
    response_model=list[SpamSignalDomainSummary],
)
async def admin_list_spam_signals(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[SpamSignalDomainSummary]:
    """Return privacy-preserving domain spam signal aggregates for local admins."""
    from campfire_server.security.tokens import ensure_utc

    cfg: Settings = request.app.state.settings
    now = datetime.now(UTC)
    cutoff_24h = now - timedelta(hours=24)
    signals = (
        await db.execute(
            select(FederationSpamSignal).order_by(FederationSpamSignal.created_at.desc())
        )
    ).scalars().all()
    if not signals:
        return []

    hubs = list((await db.execute(select(FederationConstellation))).scalars().all())
    rules_by_dom = {
        r.domain: r
        for r in (await db.execute(select(FederatedDomainRule))).scalars().all()
    }

    grouped: dict[str, dict[str, Any]] = {}
    for sig in signals:
        dom = sig.origin_domain.strip().lower()
        entry = grouped.get(dom)
        created = ensure_utc(sig.created_at)
        if entry is None:
            entry = {
                "origin_domain": dom,
                "reporters_24h": set(),
                "total": 0,
                "latest": created,
                "issuer_nexus_id": sig.issuer_nexus_id,
            }
            grouped[dom] = entry
        entry["total"] += 1
        if created >= cutoff_24h:
            entry["reporters_24h"].add(sig.reporter_user_id)
        if created > entry["latest"]:
            entry["latest"] = created
        if not entry["issuer_nexus_id"] and sig.issuer_nexus_id:
            entry["issuer_nexus_id"] = sig.issuer_nexus_id

    out: list[SpamSignalDomainSummary] = []
    for dom, entry in grouped.items():
        rule = rules_by_dom.get(dom)
        is_blocked = False
        block_exp: datetime | None = None
        block_reason: str | None = None
        if rule is not None and rule.rule == "block":
            r_exp = getattr(rule, "expires_at", None)
            if r_exp is None or ensure_utc(r_exp) > now:
                is_blocked = True
                block_exp = r_exp
                block_reason, _ = decrypt_mod_log_note(cfg.secret_key_bytes, rule.reason_encrypted)
        issuer_id = entry["issuer_nexus_id"]
        out.append(
            SpamSignalDomainSummary(
                origin_domain=dom,
                unique_reporters_24h=len(entry["reporters_24h"]),
                total_signals=int(entry["total"]),
                latest_signal_at=entry["latest"],
                issuer_nexus_id=issuer_id,
                issuer_nexus_url=_resolve_issuer_nexus_url(hubs, issuer_id),
                is_blocked=is_blocked,
                block_expires_at=block_exp,
                block_reason=block_reason,
            )
        )
    out.sort(key=lambda x: (-x.unique_reporters_24h, -x.total_signals, x.origin_domain))
    return out


@router.post(
    "/api/v1/admin/federation/spam-signals/{domain}/report-nexus",
    response_model=ReportSpamToNexusResponse,
)
async def admin_report_spam_domain_to_nexus(
    domain: str,
    payload: ReportSpamToNexusRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ReportSpamToNexusResponse:
    """Proxy a 1-click abuse report for a flagged domain to its issuing Nexus hub."""
    from campfire_server.federation.constellation import validate_nexus_hub_url
    from campfire_server.federation.service import get_federation_client
    from campfire_server.federation.transport import FederationTransportError
    from campfire_server.security.ssrf import SsrfValidationError

    norm_domain = _norm_domain(domain)
    cfg: Settings = request.app.state.settings

    hubs = list((await db.execute(select(FederationConstellation))).scalars().all())
    target_nexus_url = (payload.nexus_url or "").strip() or None
    if not target_nexus_url:
        sig = (
            await db.execute(
                select(FederationSpamSignal)
                .where(
                    FederationSpamSignal.origin_domain == norm_domain,
                    FederationSpamSignal.issuer_nexus_id.is_not(None),
                )
                .order_by(FederationSpamSignal.created_at.desc())
                .limit(1)
            )
        ).scalar_one_or_none()
        target_nexus_url = _resolve_issuer_nexus_url(
            hubs, sig.issuer_nexus_id if sig is not None else None
        )
    if not target_nexus_url and hubs:
        target_nexus_url = hubs[0].nexus_url.rstrip("/")
    if not target_nexus_url:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="No issuing Nexus hub configured for this domain",
        )
    try:
        safe_nexus_url = validate_nexus_hub_url(target_nexus_url, cfg)
    except (ValueError, SsrfValidationError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid nexus_url: {exc}",
        ) from exc

    details_text = payload.details.strip()
    if not details_text:
        cnt = int(
            (
                await db.execute(
                    select(func.count(FederationSpamSignal.id)).where(
                        FederationSpamSignal.origin_domain == norm_domain
                    )
                )
            ).scalar_one()
            or 0
        )
        details_text = f"Reported by server {cfg.home_domain} ({cnt} unique local spam flags)."

    client = get_federation_client(request.app.state)
    report_body = json.dumps(
        {
            "domain": norm_domain,
            "reason": payload.reason.strip(),
            "details": details_text[:2000],
        },
        separators=(",", ":"),
    ).encode("utf-8")
    try:
        resp = await client.request(
            "POST",
            f"{safe_nexus_url}/api/v1/nexus/reports",
            headers={"Content-Type": "application/json", "Accept": "application/json"},
            content=report_body,
            allowlist=cfg.federation_allowlist_hosts,
        )
    except FederationTransportError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed submitting abuse report to Nexus: {type(exc).__name__}",
        ) from exc

    if resp.status_code not in (200, 201):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Nexus rejected abuse report with HTTP {resp.status_code}",
        )
    report_id: str | None = None
    report_status = "open"
    try:
        parsed = json.loads((resp.content or b"{}").decode("utf-8"))
        if isinstance(parsed, dict):
            report_id = str(parsed.get("id")) if parsed.get("id") is not None else None
            report_status = str(parsed.get("status") or "open")
    except (UnicodeDecodeError, json.JSONDecodeError):
        pass

    db.add(
        ModerationLog(
            id=uuid4(),
            action="federation_nexus_abuse_reported",
            actor_id=auth.user.id,
            target_user_id=None,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {
                    "domain": norm_domain,
                    "nexus_url": safe_nexus_url,
                    "report_id": report_id,
                    "reason": payload.reason.strip(),
                },
            ),
        )
    )
    await db.commit()
    return ReportSpamToNexusResponse(
        ok=True,
        domain=norm_domain,
        nexus_url=safe_nexus_url,
        report_id=report_id,
        status=report_status,
    )

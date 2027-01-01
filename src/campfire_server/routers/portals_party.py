"""Phase 14 Wave 14.1: Diegetic portals, party travel, WebFinger, reachability & CEK_visit.

Endpoints:
- Portals:
  - ``GET /api/v1/channels/{channel_id}/portals``
  - ``PUT /api/v1/admin/channels/{channel_id}/portals/{portal_id}``
  - ``DELETE /api/v1/admin/channels/{channel_id}/portals/{portal_id}``
- Party Travel & Squad Whisper (``MEK_party``):
  - ``POST /api/v1/channels/{channel_id}/party/gather``
  - ``POST /api/v1/channels/{channel_id}/party/join``
  - ``POST /api/v1/channels/{channel_id}/party/leave``
  - ``POST /api/v1/channels/{channel_id}/party/depart``
  - ``POST /api/v1/channels/{channel_id}/party/return-home``
  - ``POST /api/v1/federation/party/reserve`` (signed S2S, atomic all-or-nothing)
  - ``POST /api/v1/channels/{channel_id}/party/whisper-envelopes``
  - ``GET /api/v1/channels/{channel_id}/party/whisper-envelopes``
- Delegated Discovery & WebFinger:
  - ``GET /.well-known/webfinger`` (RFC 7033 ``application/jrd+json``)
- Open Reachability & PQ Contact Cards:
  - ``PUT /api/v1/users/me/reachability``
  - ``GET /api/v1/users/me/contact-cards``
  - ``POST /api/v1/users/me/contact-cards``
  - ``DELETE /api/v1/users/me/contact-cards/{card_id}``
- ``open_guests`` & Ephemeral ``CEK_visit``:
  - ``PUT /api/v1/admin/channels/{channel_id}/federation-access``
  - ``POST /api/v1/channels/{channel_id}/visit-keys``
  - ``GET /api/v1/channels/{channel_id}/visit-keys``
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import logging
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    ChannelMember,
    FederatedDomainRule,
    FederatedGuestGrant,
    FederatedPeer,
    FederationDirectoryCard,
    PortalBinding,
    User,
    UserContactCard,
    UserIdentityKey,
    format_user_handle,
)
from campfire_server.federation.crypto import (
    PASSPORT_MAX_TTL_SECONDS,
    mint_guest_passport,
    sign_s2s_request,
    verify_s2s_request,
)
from campfire_server.federation.discovery import invalidate_local_server_card_cache
from campfire_server.federation.service import (
    can_guest_access_channel,
    execute_guest_eviction_post_commit,
    get_federation_client,
    revoke_guest_grants_matching,
)
from campfire_server.federation.transport import FederationTransportError
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_KEM_CT_LEN,
    HYBRID_SIG_LEN,
    PARTY_WHISPER_SIG_DOMAIN,
    VISIT_KEY_SIG_DOMAIN,
    build_party_whisper_aad,
    build_visit_key_aad,
    canonical_json_compact,
    sig_verify_async,
)
from campfire_server.rooms.state import (
    DEFAULT_OPEN_GUESTS_MAX_CONCURRENT,
    MAX_PARTY_SIZE,
    PartyCapacityError,
    PartyWhisperEnvelopeRecord,
    RoomStateManager,
    VisitKeyEnvelopeRecord,
)
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import b64_encode, decode_b64_bytes, ensure_utc
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.portals_party")

router = APIRouter(tags=["portals-party"])

ReachabilityType = Literal[
    "friends_only",
    "peered_servers",
    "constellation_servers",
    "message_requests",
    "contact_card_only",
]
Phase14FedAccessType = Literal["local_only", "peered_only", "open_guests"]
WarmthStatusType = Literal["warm", "full", "offline"]

_PORTAL_ID_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_MIN_WRAPPED_KEY_BYTES = AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN
_MAX_WRAPPED_KEY_BYTES = 256
_MAX_ENVELOPES_BATCH = 64
_SIG_VERIFY_CONCURRENCY = 4


# ---------------------------------------------------------------------------
# Helpers exported for rooms.py / friends.py / dms.py / federation.py
# ---------------------------------------------------------------------------


def hash_intro_token(raw_token: str) -> str:
    """Compute canonical lowercase hex SHA-384 digest of a Contact Card intro token."""
    return hashlib.sha384(raw_token.strip().encode("utf-8")).hexdigest().lower()


def _compute_warmth(
    *,
    occupant_count: int,
    max_occupants: int,
    online: bool,
) -> tuple[WarmthStatusType, int]:
    if not online:
        return "offline", 0
    open_seats = max(0, max_occupants - occupant_count)
    if open_seats <= 0:
        return "full", 0
    return "warm", open_seats


async def load_channel_portals_with_warmth(
    db: AsyncSession,
    app_state: Any,
    channel: Channel,
) -> list[dict[str, Any]]:
    """Return bound portals for ``channel`` hydrated with live warmth metadata."""
    rows = (
        await db.execute(
            select(PortalBinding)
            .where(PortalBinding.channel_id == channel.id)
            .order_by(PortalBinding.portal_id.asc())
        )
    ).scalars().all()
    if not rows:
        return []

    cfg: Settings = app_state.settings
    local_domain = cfg.home_domain.strip().lower()
    room_state: RoomStateManager | None = getattr(app_state, "room_state", None)
    now = datetime.now(UTC)

    remote_domains = {
        r.target_domain.strip().lower()
        for r in rows
        if r.target_domain.strip().lower() != local_domain
    }
    cards_by_domain: dict[str, FederationDirectoryCard] = {}
    if remote_domains:
        card_rows = (
            await db.execute(
                select(FederationDirectoryCard).where(
                    FederationDirectoryCard.domain.in_(remote_domains),
                    FederationDirectoryCard.expires_at > now,
                )
            )
        ).scalars().all()
        cards_by_domain = {c.domain.strip().lower(): c for c in card_rows}

    local_target_ids = [
        r.target_channel_id
        for r in rows
        if r.target_domain.strip().lower() == local_domain and r.target_channel_id is not None
    ]
    local_channels: dict[UUID, Channel] = {}
    if local_target_ids:
        ch_rows = (
            await db.execute(select(Channel).where(Channel.id.in_(local_target_ids)))
        ).scalars().all()
        local_channels = {ch.id: ch for ch in ch_rows}

    result: list[dict[str, Any]] = []
    for row in rows:
        dom = row.target_domain.strip().lower()
        online = False
        occ_count = 0
        max_occ = 0

        if dom == local_domain:
            if row.target_channel_id is not None:
                target_ch = local_channels.get(row.target_channel_id)
                if target_ch is not None and not target_ch.is_private and target_ch.type != "dm":
                    online = True
                    max_occ = int(target_ch.max_occupants)
                    occ_count = (
                        int(await room_state.aoccupancy_count(target_ch.id))
                        if room_state is not None
                        else 0
                    )
        else:
            card_row = cards_by_domain.get(dom)
            if card_row is not None and isinstance(card_row.card_json, dict):
                listed_rooms = card_row.card_json.get("listed_rooms")
                if isinstance(listed_rooms, list):
                    matched_room: dict[str, Any] | None = None
                    if row.target_channel_id is not None:
                        target_str = str(row.target_channel_id).lower()
                        for entry in listed_rooms:
                            if (
                                isinstance(entry, dict)
                                and str(entry.get("channel_id") or "").lower() == target_str
                            ):
                                matched_room = entry
                                break
                    elif listed_rooms:
                        first_entry = listed_rooms[0]
                        if isinstance(first_entry, dict):
                            matched_room = first_entry
                    if matched_room is not None:
                        online = True
                        occ_count = max(0, int(matched_room.get("occupant_count") or 0))
                        max_occ = max(0, int(matched_room.get("max_occupants") or 0))
                    else:
                        online = False
                        occ_count = 0
                        max_occ = 0

        warmth_status, open_seats = _compute_warmth(
            occupant_count=occ_count,
            max_occupants=max_occ,
            online=online,
        )
        result.append(
            {
                "id": str(row.id),
                "channel_id": str(row.channel_id),
                "portal_id": row.portal_id,
                "target_domain": dom,
                "target_channel_id": str(row.target_channel_id) if row.target_channel_id else None,
                "display_label": row.display_label,
                "warmth_status": warmth_status,
                "occupant_count": occ_count,
                "max_occupants": max_occ,
                "open_seats": open_seats,
            }
        )
    return result


async def check_inbound_reachability(
    db: AsyncSession,
    target: User,
    *,
    caller_is_remote: bool,
    caller_is_peered: bool,
    caller_is_constellation: bool = False,
    already_friends: bool = False,
    intro_token: str | None = None,
) -> tuple[bool, str | None]:
    """Enforce ``target.inbound_reachability`` honoring single-secret PQ Contact Cards.

    Returns ``(allowed, deny_reason)``. When a valid unrevoked unexpired ``intro_token``
    matches a card owned by ``target``, ``uses_count`` is incremented atomically.
    """
    if already_friends:
        return True, None

    if intro_token and intro_token.strip():
        token_hash = hash_intro_token(intro_token)
        card = (
            await db.execute(
                select(UserContactCard)
                .where(
                    UserContactCard.user_id == target.id,
                    UserContactCard.intro_token_hash == token_hash,
                )
                .with_for_update()
            )
        ).scalar_one_or_none()
        if card is None:
            return False, "invalid_contact_card_token"
        if card.revoked_at is not None:
            return False, "contact_card_revoked"
        if card.expires_at is not None and ensure_utc(card.expires_at) <= datetime.now(UTC):
            return False, "contact_card_expired"
        if int(card.uses_count) >= int(card.max_uses):
            return False, "contact_card_exhausted"
        card.uses_count = int(card.uses_count) + 1
        return True, None

    mode = (target.inbound_reachability or "peered_servers").strip().lower()
    if mode == "contact_card_only":
        return False, "contact_card_required"
    if mode == "friends_only":
        return False, "friends_only"
    if mode == "peered_servers":
        if caller_is_remote and not caller_is_peered:
            return False, "peered_servers_only"
        return True, None
    if mode == "constellation_servers":
        if caller_is_remote and not (caller_is_peered or caller_is_constellation):
            return False, "constellation_servers_only"
        return True, None
    if mode == "message_requests":
        return True, None
    return False, "reachability_denied"


async def _get_channel_member_ids(db: AsyncSession, channel: Channel) -> list[UUID]:
    if not channel.is_private:
        local_ids = (
            await db.execute(
                select(User.id).where(
                    User.status == "active",
                    User.is_banned.is_(False),
                    User.is_remote.is_(False),
                )
            )
        ).scalars().all()
        guest_ids = (
            await db.execute(
                select(FederatedGuestGrant.user_id).where(
                    FederatedGuestGrant.channel_id == channel.id,
                    FederatedGuestGrant.expires_at > datetime.now(UTC),
                )
            )
        ).scalars().all()
        return list({*local_ids, *guest_ids})
    member_ids = (
        await db.execute(
            select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
        )
    ).scalars().all()
    return list(member_ids)


async def _ensure_channel_access(
    db: AsyncSession,
    channel_id: UUID,
    auth: AuthContext,
) -> Channel:
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    if auth.role == "guest" or auth.user.is_remote:
        if auth.scoped_channel_id is not None and auth.scoped_channel_id != channel.id:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="passport_channel_scope_mismatch",
            )
        if not await can_guest_access_channel(db, auth.user, channel):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Guest access to this channel is not permitted",
            )
        return channel
    if channel.is_private:
        member = await db.get(ChannelMember, (channel.id, auth.user.id))
        if member is None and auth.role not in ("owner", "admin"):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Not a member of this channel",
            )
    return channel


def _normalize_target_domain(raw: str, *, allowlist: tuple[str, ...] = ()) -> str:
    cleaned = raw.strip().lower().rstrip(".")
    if not cleaned or not _DOMAIN_RE.fullmatch(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid target_domain",
        )
    scheme = "http" if cleaned in allowlist else "https"
    try:
        validate_and_resolve_federation_url(
            f"{scheme}://{cleaned}",
            allowlist=allowlist,
            resolve_dns=False,
        )
    except SsrfValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"target_domain rejected by SSRF guard: {exc}",
        ) from exc
    return cleaned


async def _is_active_occupant_or_steward(
    room_state: RoomStateManager,
    channel_id: UUID,
    auth: AuthContext,
) -> bool:
    if auth.role in ("owner", "admin", "moderator"):
        return True
    return await room_state.has_active_or_reserved(channel_id, auth.user.id)


# ---------------------------------------------------------------------------
# Pydantic Schemas (all request models forbid extra fields)
# ---------------------------------------------------------------------------


class PortalPublic(BaseModel):
    id: str
    channel_id: str
    portal_id: str
    target_domain: str
    target_channel_id: str | None = None
    display_label: str
    warmth_status: WarmthStatusType
    occupant_count: int
    max_occupants: int
    open_seats: int


class PutPortalRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_domain: Annotated[str, Field(min_length=1, max_length=255)]
    target_channel_id: UUID | None = None
    display_label: Annotated[str, Field(max_length=80)] = ""


class PartyGatherRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    target_domain: Annotated[str, Field(max_length=255)] = ""
    target_channel_id: UUID | None = None


class PartyJoinRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    party_id: UUID


class PartyLeaveRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    party_id: UUID


class PartyDepartRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    party_id: UUID
    target_domain: Annotated[str, Field(min_length=1, max_length=255)]
    target_channel_id: UUID
    ttl_seconds: Annotated[int, Field(ge=30, le=PASSPORT_MAX_TTL_SECONDS)] = 300


class PartyReturnHomeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    party_id: UUID | None = None


class PartyWhisperEnvelopeItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient_user_id: UUID
    recipient_device_id: UUID
    kem_ciphertext: str
    wrapped_key: str
    sender_sig: str


class UploadPartyWhisperEnvelopesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    party_id: UUID
    party_epoch: Annotated[int, Field(ge=1)]
    sender_device_id: UUID
    envelopes: Annotated[
        list[PartyWhisperEnvelopeItem],
        Field(min_length=1, max_length=_MAX_ENVELOPES_BATCH),
    ]


class PartyWhisperEnvelopePublic(BaseModel):
    channel_id: str
    party_id: str
    party_epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: str
    recipient_user_id: str
    recipient_device_id: str
    kem_ciphertext: str
    wrapped_key: str
    sender_sig: str
    created_at: str


class UpdateReachabilityRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    inbound_reachability: ReachabilityType
    quarantine_unpeered_requests: bool | None = None


class CreateContactCardRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    label: Annotated[str, Field(max_length=64)] = ""
    max_uses: Annotated[int, Field(ge=1, le=1000)] = 10
    expires_in_hours: Annotated[int, Field(ge=1, le=8760)] | None = None


class ContactCardPublic(BaseModel):
    id: UUID
    label: str
    max_uses: int
    uses_count: int
    expires_at: datetime | None = None
    revoked_at: datetime | None = None
    created_at: datetime


class ContactCardCreatedResponse(ContactCardPublic):
    contact_uri: str
    intro_token: str


class UpdateChannelFedAccessRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    federation_access: Phase14FedAccessType


class VisitKeyEnvelopeItem(BaseModel):
    model_config = ConfigDict(extra="forbid")

    recipient_device_id: UUID
    kem_ciphertext: str
    wrapped_key: str
    sender_sig: str


class UploadVisitKeyEnvelopesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    visit_epoch: Annotated[int, Field(ge=1)]
    sender_device_id: UUID
    envelopes: Annotated[
        list[VisitKeyEnvelopeItem],
        Field(min_length=1, max_length=_MAX_ENVELOPES_BATCH),
    ]


class VisitKeyEnvelopePublic(BaseModel):
    channel_id: str
    visit_epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: str
    recipient_device_id: str
    kem_ciphertext: str
    wrapped_key: str
    sender_sig: str
    created_at: str


# ---------------------------------------------------------------------------
# 1. Diegetic Portals
# ---------------------------------------------------------------------------


@router.get("/api/v1/channels/{channel_id}/portals", response_model=list[PortalPublic])
async def list_channel_portals(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[PortalPublic]:
    """List bound portals for ``channel_id`` with live warmth metadata."""
    ensure_not_bot(auth, "Bots cannot list room portals")
    channel = await _ensure_channel_access(db, channel_id, auth)
    portals = await load_channel_portals_with_warmth(db, request.app.state, channel)
    return [PortalPublic(**p) for p in portals]


@router.put(
    "/api/v1/admin/channels/{channel_id}/portals/{portal_id}",
    response_model=PortalPublic,
)
async def upsert_channel_portal(
    channel_id: UUID,
    portal_id: str,
    payload: PutPortalRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PortalPublic:
    """Create or update a portal binding on ``channel_id`` and broadcast ``portal_updated``."""
    cleaned_pid = portal_id.strip()
    if not _PORTAL_ID_RE.fullmatch(cleaned_pid):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid portal_id format",
        )
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    cfg: Settings = request.app.state.settings
    target_domain = _normalize_target_domain(
        payload.target_domain, allowlist=cfg.federation_allowlist_hosts
    )
    if channel.scene_id:
        manifest_portals = request.app.state.room_manifests.valid_portal_ids(channel.scene_id)
        if manifest_portals and cleaned_pid not in manifest_portals:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"Unknown portal_id '{cleaned_pid}' for scene '{channel.scene_id}'",
            )

    existing = (
        await db.execute(
            select(PortalBinding).where(
                PortalBinding.channel_id == channel.id,
                PortalBinding.portal_id == cleaned_pid,
            )
        )
    ).scalar_one_or_none()
    if existing is None:
        existing = PortalBinding(
            id=uuid4(),
            channel_id=channel.id,
            portal_id=cleaned_pid,
            target_domain=target_domain,
            target_channel_id=payload.target_channel_id,
            display_label=payload.display_label.strip(),
            created_by=auth.user.id,
        )
        db.add(existing)
    else:
        existing.target_domain = target_domain
        existing.target_channel_id = payload.target_channel_id
        existing.display_label = payload.display_label.strip()

    await db.commit()
    portals = await load_channel_portals_with_warmth(db, request.app.state, channel)
    updated_item = next(p for p in portals if p["portal_id"] == cleaned_pid)
    member_ids = await _get_channel_member_ids(db, channel)
    ch_id = channel.id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "portal_updated",
            {
                "channel_id": str(ch_id),
                "portal_id": cleaned_pid,
                "action": "upsert",
                "portal": updated_item,
            },
        )
    return PortalPublic(**updated_item)


@router.delete(
    "/api/v1/admin/channels/{channel_id}/portals/{portal_id}",
    status_code=status.HTTP_200_OK,
)
async def delete_channel_portal(
    channel_id: UUID,
    portal_id: str,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Delete a portal binding from ``channel_id`` and broadcast ``portal_updated``."""
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    cleaned_pid = portal_id.strip()
    row = (
        await db.execute(
            select(PortalBinding).where(
                PortalBinding.channel_id == channel.id,
                PortalBinding.portal_id == cleaned_pid,
            )
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Portal binding not found",
        )
    await db.delete(row)
    await db.commit()
    member_ids = await _get_channel_member_ids(db, channel)
    ch_id = channel.id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "portal_updated",
            {
                "channel_id": str(ch_id),
                "portal_id": cleaned_pid,
                "action": "delete",
                "portal": None,
            },
        )
    return {"ok": True, "channel_id": str(ch_id), "portal_id": cleaned_pid}


# ---------------------------------------------------------------------------
# 2. Party Travel & Squad Whisper (MEK_party)
# ---------------------------------------------------------------------------


@router.post("/api/v1/channels/{channel_id}/party/gather")
async def gather_party_endpoint(
    channel_id: UUID,
    payload: PartyGatherRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Gather a new ephemeral party (2-6 friends) in ``channel_id``."""
    ensure_not_bot(auth, "Bots cannot form travel parties")
    ensure_not_guest(auth, "Guests cannot gather travel parties")
    channel = await _ensure_channel_access(db, channel_id, auth)
    member_ids = await _get_channel_member_ids(db, channel)
    ch_id = channel.id
    await db.close()

    cfg: Settings = request.app.state.settings
    target_dom = ""
    if payload.target_domain.strip():
        target_dom = _normalize_target_domain(
            payload.target_domain, allowlist=cfg.federation_allowlist_hosts
        )
    room_state: RoomStateManager = request.app.state.room_state
    party = await room_state.gather_party(
        ch_id,
        auth.user.id,
        target_domain=target_dom,
        target_channel_id=payload.target_channel_id,
    )
    summary = party.to_dict()
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            ch_id, member_ids, "party_updated", {"action": "gather", "party": summary}
        )
    return summary


@router.post("/api/v1/channels/{channel_id}/party/join")
async def join_party_endpoint(
    channel_id: UUID,
    payload: PartyJoinRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Join an existing ephemeral travel party (max 6 members)."""
    ensure_not_bot(auth, "Bots cannot join travel parties")
    ensure_not_guest(auth, "Guests cannot join travel parties")
    channel = await _ensure_channel_access(db, channel_id, auth)
    member_ids = await _get_channel_member_ids(db, channel)
    ch_id = channel.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    try:
        party = await room_state.join_party(
            ch_id, payload.party_id, auth.user.id, max_size=MAX_PARTY_SIZE
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="party_not_found",
        ) from exc
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=str(exc),
        ) from exc
    summary = party.to_dict()
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            ch_id, member_ids, "party_updated", {"action": "join", "party": summary}
        )
    return summary


@router.post("/api/v1/channels/{channel_id}/party/leave")
async def leave_party_endpoint(
    channel_id: UUID,
    payload: PartyLeaveRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Leave an ephemeral travel party (bumps ``party_epoch`` and purges ``MEK_party``)."""
    ensure_not_bot(auth, "Bots cannot use travel parties")
    channel = await _ensure_channel_access(db, channel_id, auth)
    member_ids = await _get_channel_member_ids(db, channel)
    ch_id = channel.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    try:
        party = await room_state.leave_party(
            ch_id,
            payload.party_id,
            auth.user.id,
            require_exists=True,
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="party_not_found",
        ) from exc
    summary = (
        party.to_dict()
        if party is not None
        else {"party_id": str(payload.party_id), "disbanded": True}
    )
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            ch_id, member_ids, "party_updated", {"action": "leave", "party": summary}
        )
    return summary


@router.post("/api/v1/channels/{channel_id}/party/depart")
async def depart_party_endpoint(
    channel_id: UUID,
    payload: PartyDepartRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Mint Party-Linked PQ Guest Passports (<=300s) and atomically reserve remote slots."""
    ensure_not_bot(auth, "Bots cannot depart in a travel party")
    ensure_not_guest(auth, "Guests cannot depart in a travel party")
    channel = await _ensure_channel_access(db, channel_id, auth)
    cfg: Settings = request.app.state.settings
    target_domain = _normalize_target_domain(
        payload.target_domain, allowlist=cfg.federation_allowlist_hosts
    )
    block_rule = await db.get(FederatedDomainRule, target_domain)
    if block_rule is not None and block_rule.rule == "block":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="domain_blocked",
        )
    room_state: RoomStateManager = request.app.state.room_state
    party = await room_state.get_party(channel.id, payload.party_id)
    if party is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="party_not_found")
    if str(auth.user.id).lower() != party.leader_user_id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="not_party_leader")

    party_member_uuids = [UUID(uid) for uid in sorted(party.member_ids)]
    users = (
        await db.execute(select(User).where(User.id.in_(party_member_uuids)))
    ).scalars().all()
    users_by_id = {u.id: u for u in users}
    dev_keys = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id.in_(party_member_uuids),
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalars().all()
    key_by_user: dict[UUID, UserIdentityKey] = {}
    for k in dev_keys:
        if k.user_id not in key_by_user or k.device_id == auth.device_id:
            key_by_user[k.user_id] = k

    peer = await db.get(FederatedPeer, target_domain)
    peer_base_url = peer.base_url.rstrip("/") if peer is not None else None
    server_identity = request.app.state.server_identity
    server_fp = request.app.state.server_sig_fingerprint_sha384
    local_domain = cfg.home_domain.strip().lower()
    party_size = len(party_member_uuids)
    member_ids = await _get_channel_member_ids(db, channel)
    ch_id = channel.id
    await db.close()

    all_passports: list[tuple[UUID, dict[str, Any]]] = []
    caller_passports: list[dict[str, Any]] = []
    for uid in party_member_uuids:
        u = users_by_id.get(uid)
        k = key_by_user.get(uid)
        if u is None or k is None:
            continue
        tok, iat, exp, jti = await mint_guest_passport(
            server_sig_priv=server_identity.private_key,
            server_sig_fp_hex=server_fp,
            iss=local_domain,
            aud=target_domain,
            sub=u.id,
            username=u.username,
            display_name=u.display_name,
            device_id=k.device_id,
            ik_sig_pub=k.ik_sig_pub,
            dk_kem_pub=k.dk_kem_pub,
            device_self_sig=k.device_self_sig,
            fingerprint_sha384=k.fingerprint_sha384,
            ttl_seconds=payload.ttl_seconds,
            channel_id=payload.target_channel_id,
            party_id=party.party_id,
            party_size=party_size,
        )
        p_entry = {
            "user_id": str(u.id),
            "passport": tok,
            "party_id": party.party_id,
            "party_size": party_size,
            "aud": target_domain,
            "jti": jti,
            "expires_in_seconds": exp - iat,
            "exp": exp,
        }
        all_passports.append((u.id, p_entry))
        if u.id == auth.user.id:
            caller_passports.append(p_entry)

    reservation_status: dict[str, Any] = {"reserved": False, "reason": "no_peer_base_url"}
    if peer_base_url is not None:
        reserve_path = "/api/v1/federation/party/reserve"
        reserve_body = canonical_json_compact(
            {
                "party_id": party.party_id,
                "channel_id": str(payload.target_channel_id),
                "member_user_ids": [str(u) for u in party_member_uuids],
            }
        ).encode("utf-8")
        headers = await sign_s2s_request(
            server_sig_priv=server_identity.private_key,
            server_sig_fp_hex=server_fp,
            method="POST",
            path_with_query=reserve_path,
            origin_domain=local_domain,
            target_domain=target_domain,
            raw_body=reserve_body,
        )
        headers["Content-Type"] = "application/json"
        client = get_federation_client(request.app.state)
        try:
            resp = await client.request(
                "POST",
                f"{peer_base_url}{reserve_path}",
                headers=headers,
                content=reserve_body,
                allowlist=cfg.federation_allowlist_hosts,
            )
            if resp.status_code == 200:
                reservation_status = {
                    "reserved": True,
                    "remote": json.loads(resp.content.decode("utf-8")),
                }
            elif resp.status_code == 409:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail="party_insufficient_capacity",
                )
            else:
                out_code = (
                    resp.status_code
                    if resp.status_code in (400, 403, 404, 422, 429)
                    else status.HTTP_502_BAD_GATEWAY
                )
                raise HTTPException(
                    status_code=out_code,
                    detail=f"remote_party_reserve_failed_{resp.status_code}",
                )
        except FederationTransportError as exc:
            reservation_status = {"reserved": False, "error": type(exc).__name__}

    updated_party = await room_state.set_party_target(
        ch_id,
        payload.party_id,
        target_domain,
        payload.target_channel_id,
    )
    summary = updated_party.to_dict() if updated_party is not None else party.to_dict()
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        # Deliver each member's bearer Guest Passport exclusively to that member.
        for recipient_uid, p_entry in all_passports:
            await ws_hub.send_to_user(
                recipient_uid,
                "party_depart",
                {
                    "channel_id": str(ch_id),
                    "target_domain": target_domain,
                    "target_channel_id": str(payload.target_channel_id),
                    "passport": p_entry,
                },
            )
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "party_updated",
            {"action": "depart", "party": summary},
        )
    return {
        "party": summary,
        "passports": caller_passports,
        "reservation": reservation_status,
    }


@router.post("/api/v1/channels/{channel_id}/party/return-home")
async def return_home_party_endpoint(
    channel_id: UUID,
    payload: PartyReturnHomeRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Revoke visiting party guest grants, rotate ``CEK_visit``, and broadcast ``party_updated``."""
    ensure_not_bot(auth, "Bots cannot call return-home")
    channel = await _ensure_channel_access(db, channel_id, auth)
    member_ids = await _get_channel_member_ids(db, channel)
    room_state: RoomStateManager = request.app.state.room_state

    # Revoke any matching guest grants for the party (staff/leader: full party; member: self-only).
    caller_uid_str = str(auth.user.id).lower()
    is_staff = auth.role in ("owner", "admin", "moderator")
    is_guest = auth.role == "guest" or auth.user.is_remote
    target_user_ids: set[UUID] = set()
    party_summary: dict[str, Any] | None = None
    if payload.party_id is not None:
        party = await room_state.get_party(channel.id, payload.party_id)
        if party is None:
            if not is_staff:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="party_not_found",
                )
        else:
            is_leader = caller_uid_str == party.leader_user_id
            is_member = caller_uid_str in party.member_ids
            if not (is_staff or is_member):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Not authorized to return this party home",
                )
            party_summary = party.to_dict()
            if is_staff or is_leader:
                for uid_str in list(party.member_ids):
                    try:
                        target_user_ids.add(UUID(uid_str))
                    except ValueError:
                        continue
                for uid_str in list(party.member_ids):
                    await room_state.leave_party(channel.id, payload.party_id, uid_str)
            else:
                target_user_ids.add(auth.user.id)
                await room_state.leave_party(channel.id, payload.party_id, auth.user.id)
    elif is_guest:
        target_user_ids.add(auth.user.id)
    elif not is_staff:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not authorized to call return-home without party_id",
        )

    plans = []
    if target_user_ids:
        for uid in sorted(target_user_ids, key=str):
            p = await revoke_guest_grants_matching(db, channel=channel, user_id=uid)
            if p.affected_channels:
                plans.append(p)
        if plans:
            await db.commit()
    ch_id = channel.id
    await db.close()

    for plan in plans:
        await execute_guest_eviction_post_commit(
            request.app.state,
            plan,
            reason="party_returned_home",
            disconnect_users=False,
        )

    revoked_user_ids = {uid for p in plans for uid in p.revoked_user_ids}
    if plans:
        new_visit_epoch = await room_state.advance_visit_epoch(ch_id)
    else:
        new_visit_epoch = await room_state.get_visit_epoch(ch_id)
    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            ch_id,
            member_ids,
            "party_updated",
            {
                "action": "return_home",
                "party": party_summary,
                "visit_epoch": new_visit_epoch,
            },
        )
    return {
        "ok": True,
        "channel_id": str(ch_id),
        "revoked_count": len(revoked_user_ids),
        "visit_epoch": new_visit_epoch,
    }


@router.post("/api/v1/federation/party/reserve")
async def s2s_reserve_party(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Signed S2S endpoint atomically reserving all party slots (409 on shortage)."""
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
    try:
        channel_id = UUID(str(body["channel_id"]))
        party_id = UUID(str(body["party_id"]))
    except (KeyError, ValueError, TypeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="channel_id and party_id must be valid UUIDs",
        ) from exc
    raw_members = body.get("member_user_ids")
    if not isinstance(raw_members, list) or not (1 <= len(raw_members) <= MAX_PARTY_SIZE):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"member_user_ids must be a list of 1..{MAX_PARTY_SIZE} UUIDs",
        )
    member_ids: list[str] = []
    for raw_uid in raw_members:
        try:
            member_ids.append(str(UUID(str(raw_uid))).lower())
        except (ValueError, TypeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="All member_user_ids must be valid UUIDs",
            ) from exc

    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm" or channel.is_private:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel not found",
        )
    if channel.federation_access == "local_only":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Channel does not accept remote party visits",
        )

    origin_domain = verified.origin_domain.strip().lower()
    peer = await db.get(FederatedPeer, origin_domain)
    probe_guest = User(
        id=uuid4(),
        username="_party_probe",
        home_domain=origin_domain,
        auth_salt=b"\x00" * 16,
        display_name="probe",
        role="guest",
        status="active",
        is_bot=False,
        is_remote=True,
        is_banned=False,
    )
    if not await can_guest_access_channel(db, probe_guest, channel, peer=peer):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin domain is not permitted to reserve party slots in this channel",
        )

    if channel.federation_access == "open_guests":
        max_concurrent_guests = (
            int(peer.max_concurrent_guests)
            if (peer is not None and peer.status == "peered")
            else DEFAULT_OPEN_GUESTS_MAX_CONCURRENT
        )
    else:
        assert peer is not None and peer.status == "peered"
        max_concurrent_guests = int(peer.max_concurrent_guests)

    now = datetime.now(UTC)
    active_peer_grants = (
        await db.execute(
            select(FederatedGuestGrant.user_id, FederatedGuestGrant.expires_at).where(
                FederatedGuestGrant.peer_domain == origin_domain
            )
        )
    ).all()
    committed_guest_uids = {
        str(uid).lower() for uid, exp in active_peer_grants if ensure_utc(exp) > now
    }
    current_guest_count = len(committed_guest_uids)

    max_occ = int(channel.max_occupants)
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    try:
        reserved = await room_state.reserve_party_slots(
            channel_id,
            member_ids,
            max_occ,
            max_concurrent_guests=max_concurrent_guests,
            current_guest_count=current_guest_count,
            origin_domain=origin_domain,
            committed_guest_user_ids=committed_guest_uids,
        )
    except PartyCapacityError as exc:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="party_insufficient_capacity",
        ) from exc
    return {
        "ok": True,
        "party_id": str(party_id),
        "channel_id": str(channel_id),
        "reserved_user_ids": reserved,
        "party_size": len(reserved),
    }


@router.post("/api/v1/channels/{channel_id}/party/whisper-envelopes")
async def upload_party_whisper_envelopes(
    channel_id: UUID,
    payload: UploadPartyWhisperEnvelopesRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Upload PQ-wrapped ``MEK_party`` envelopes verified under ``PARTY_WHISPER_SIG_DOMAIN``."""
    ensure_not_bot(auth, "Bots cannot upload party whisper keys")
    channel = await _ensure_channel_access(db, channel_id, auth)
    sender_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == payload.sender_device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if sender_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active sender device key not found",
        )
    sender_ik_sig_pub = sender_key.ik_sig_pub

    rec_dev_ids = [item.recipient_device_id for item in payload.envelopes]
    rec_key_rows = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.device_id.in_(rec_dev_ids),
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalars().all()
    rec_by_dev = {k.device_id: k for k in rec_key_rows}
    for item in payload.envelopes:
        rk = rec_by_dev.get(item.recipient_device_id)
        if rk is None or rk.user_id != item.recipient_user_id:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Active recipient device not found: {item.recipient_device_id}",
            )

    decoded: list[tuple[UUID, UUID, bytes, bytes, bytes, bytes]] = []
    for item in payload.envelopes:
        kem_ct = decode_b64_bytes(
            item.kem_ciphertext,
            field_name="kem_ciphertext",
            exact_len=HYBRID_KEM_CT_LEN,
        )
        wrapped_key = decode_b64_bytes(
            item.wrapped_key,
            field_name="wrapped_key",
            min_len=_MIN_WRAPPED_KEY_BYTES,
            max_len=_MAX_WRAPPED_KEY_BYTES,
        )
        sender_sig = decode_b64_bytes(
            item.sender_sig,
            field_name="sender_sig",
            exact_len=HYBRID_SIG_LEN,
        )
        aad = build_party_whisper_aad(
            channel.id,
            payload.party_id,
            payload.party_epoch,
            payload.sender_device_id,
            item.recipient_device_id,
        )
        decoded.append(
            (
                item.recipient_user_id,
                item.recipient_device_id,
                kem_ct,
                wrapped_key,
                sender_sig,
                aad + b"|" + kem_ct + wrapped_key,
            )
        )
    ch_id = channel.id
    sender_uid = auth.user.id
    await db.close()

    sem = asyncio.Semaphore(_SIG_VERIFY_CONCURRENCY)

    async def _verify_one(sig_payload: bytes, sig: bytes) -> bool:
        async with sem:
            return await sig_verify_async(
                sender_ik_sig_pub,
                sig_payload,
                sig,
                domain_prefix=PARTY_WHISPER_SIG_DOMAIN,
            )

    results = await asyncio.gather(*(_verify_one(d[5], d[4]) for d in decoded))
    if not all(results):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig over party whisper envelope",
        )

    now = datetime.now(UTC)
    records = [
        PartyWhisperEnvelopeRecord(
            channel_id=str(ch_id).lower(),
            party_id=str(payload.party_id).lower(),
            party_epoch=payload.party_epoch,
            sender_user_id=str(sender_uid).lower(),
            sender_device_id=str(payload.sender_device_id).lower(),
            sender_ik_sig_pub=sender_ik_sig_pub,
            recipient_user_id=str(rec_uid).lower(),
            recipient_device_id=str(rec_dev).lower(),
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped_key,
            sender_sig=sig,
            created_at=now,
        )
        for rec_uid, rec_dev, kem_ct, wrapped_key, sig, _ in decoded
    ]
    room_state: RoomStateManager = request.app.state.room_state
    try:
        stored = await room_state.store_party_whisper_envelopes(
            ch_id, payload.party_id, payload.party_epoch, sender_uid, records
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="party_not_found"
        ) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        for rec in stored:
            await ws_hub.send_to_user(
                UUID(rec.recipient_user_id),
                "party_whisper_envelope",
                {
                    "channel_id": rec.channel_id,
                    "party_id": rec.party_id,
                    "party_epoch": rec.party_epoch,
                    "recipient_device_id": rec.recipient_device_id,
                },
                device_id=UUID(rec.recipient_device_id),
            )
    return {"ok": True, "stored_count": len(stored)}


@router.get(
    "/api/v1/channels/{channel_id}/party/whisper-envelopes",
    response_model=list[PartyWhisperEnvelopePublic],
)
async def get_party_whisper_envelopes(
    channel_id: UUID,
    request: Request,
    party_id: UUID = Query(...),  # noqa: B008
    epoch: int | None = Query(default=None, ge=1),
    device_id: UUID = Query(...),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[PartyWhisperEnvelopePublic]:
    """Fetch ``MEK_party`` envelope strictly scoped to the caller's party membership & device."""
    ensure_not_bot(auth, "Bots cannot fetch party whisper keys")
    channel = await _ensure_channel_access(db, channel_id, auth)
    own_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if own_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device does not belong to caller or is revoked",
        )
    ch_id = channel.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    try:
        records = await room_state.get_party_whisper_envelopes(
            ch_id, party_id, auth.user.id, device_id, epoch=epoch
        )
    except KeyError as exc:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND, detail="party_not_found"
        ) from exc
    except PermissionError as exc:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail=str(exc)) from exc

    return [
        PartyWhisperEnvelopePublic(
            channel_id=rec.channel_id,
            party_id=rec.party_id,
            party_epoch=rec.party_epoch,
            sender_user_id=rec.sender_user_id,
            sender_device_id=rec.sender_device_id,
            sender_ik_sig_pub=b64_encode(rec.sender_ik_sig_pub),
            recipient_user_id=rec.recipient_user_id,
            recipient_device_id=rec.recipient_device_id,
            kem_ciphertext=b64_encode(rec.kem_ciphertext),
            wrapped_key=b64_encode(rec.wrapped_key),
            sender_sig=b64_encode(rec.sender_sig),
            created_at=rec.created_at.isoformat(),
        )
        for rec in records
    ]


# ---------------------------------------------------------------------------
# 3. RFC 7033 WebFinger
# ---------------------------------------------------------------------------


@router.get("/.well-known/webfinger")
async def webfinger(
    request: Request,
    resource: str = Query(..., min_length=6, max_length=320),
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """RFC 7033 WebFinger discovery returning ``application/jrd+json``."""
    await acheck_rate_limit(request, "webfinger", limit=60, window_seconds=60)
    raw = resource.strip()
    if not raw.lower().startswith("acct:"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="resource must start with acct:",
        )
    acct = raw[5:].strip()
    username, sep, domain = acct.partition("@")
    username = username.strip().lower()
    domain = domain.strip().lower().rstrip(".")
    cfg: Settings = request.app.state.settings
    local_domain = cfg.home_domain.strip().lower()
    if not sep or not username or domain != local_domain:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )
    user = (
        await db.execute(
            select(User).where(
                User.username == username,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    hide_webfinger = user is None
    if user is not None:
        if bool(getattr(user, "federation_discoverability_override", False)):
            hide_webfinger = (
                getattr(user, "federation_discoverability", "leases_only") == "leases_only"
            )
        else:
            mode = (getattr(user, "inbound_reachability", "peered_servers") or "peered_servers")
            hide_webfinger = mode.strip().lower() in ("friends_only", "contact_card_only")
    if hide_webfinger:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Resource not found",
        )
    if cfg.public_base_url and cfg.public_base_url.strip():
        api_base = cfg.public_base_url.strip().rstrip("/")
    else:
        scheme = "http" if local_domain in cfg.federation_allowlist_hosts else "https"
        api_base = f"{scheme}://{local_domain}"
    jrd = {
        "subject": f"acct:{username}@{local_domain}",
        "links": [
            {
                "rel": "self",
                "type": "application/json",
                "href": f"{api_base}/api/v1/federation/users/{username}",
            },
            {
                "rel": "https://campfire.chat/rel/server",
                "type": "application/json",
                "href": f"{api_base}/.well-known/campfire-server",
            },
        ],
    }
    return JSONResponse(content=jrd, media_type="application/jrd+json")


# ---------------------------------------------------------------------------
# 4. Inbound Reachability & PQ Contact Cards (SHA-384 hash-only storage)
# ---------------------------------------------------------------------------


@router.put("/api/v1/users/me/reachability")
async def update_my_reachability(
    payload: UpdateReachabilityRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Set ``inbound_reachability`` and auto-sync ``federation_discoverability``."""
    from campfire_server.db.models import derive_discoverability_from_reachability
    from campfire_server.security.deps import invalidate_auth_cache

    ensure_not_bot(auth, "Bots cannot configure reachability")
    ensure_not_guest(auth, "Guests cannot configure reachability")
    user = await db.get(User, auth.user.id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    user.inbound_reachability = payload.inbound_reachability
    user.federation_discoverability_override = False
    user.federation_discoverability = derive_discoverability_from_reachability(
        payload.inbound_reachability
    )
    if payload.quarantine_unpeered_requests is not None:
        user.quarantine_unpeered_requests = bool(payload.quarantine_unpeered_requests)
    await db.commit()
    invalidate_auth_cache(request, user_id=user.id)
    return {
        "inbound_reachability": user.inbound_reachability,
        "federation_discoverability": user.federation_discoverability,
        "federation_discoverability_override": False,
        "quarantine_unpeered_requests": bool(
            getattr(user, "quarantine_unpeered_requests", True)
        ),
    }


@router.get("/api/v1/users/me/contact-cards", response_model=list[ContactCardPublic])
async def list_my_contact_cards(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ContactCardPublic]:
    """List the caller's PQ Contact Cards (never returns raw intro token or hash)."""
    ensure_not_bot(auth, "Bots cannot manage contact cards")
    ensure_not_guest(auth, "Guests cannot manage contact cards")
    rows = (
        await db.execute(
            select(UserContactCard)
            .where(UserContactCard.user_id == auth.user.id)
            .order_by(UserContactCard.created_at.desc())
        )
    ).scalars().all()
    return [
        ContactCardPublic(
            id=r.id,
            label=r.label,
            max_uses=int(r.max_uses),
            uses_count=int(r.uses_count),
            expires_at=r.expires_at,
            revoked_at=r.revoked_at,
            created_at=r.created_at,
        )
        for r in rows
    ]


@router.post(
    "/api/v1/users/me/contact-cards",
    response_model=ContactCardCreatedResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_contact_card(
    payload: CreateContactCardRequest,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ContactCardCreatedResponse:
    """Create a PQ Contact Card URI, returning the intro token ONCE and storing SHA-384 hash."""
    ensure_not_bot(auth, "Bots cannot create contact cards")
    ensure_not_guest(auth, "Guests cannot create contact cards")
    user = await db.get(User, auth.user.id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="User not found")
    device_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == user.id,
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(UserIdentityKey.created_at.asc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if device_key is None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Active device identity key required to issue a contact card",
        )
    raw_token = secrets.token_urlsafe(32)
    token_hash = hash_intro_token(raw_token)
    expires_at = (
        datetime.now(UTC) + timedelta(hours=payload.expires_in_hours)
        if payload.expires_in_hours is not None
        else None
    )
    card = UserContactCard(
        id=uuid4(),
        user_id=user.id,
        intro_token_hash=token_hash,
        label=payload.label.strip(),
        expires_at=expires_at,
        max_uses=payload.max_uses,
        uses_count=0,
    )
    db.add(card)
    await db.commit()
    await db.refresh(card)

    handle = format_user_handle(user)
    fp = device_key.fingerprint_sha384.lower()
    contact_uri = f"campfire://contact/{handle}?fp={fp}&intro={raw_token}"
    return ContactCardCreatedResponse(
        id=card.id,
        label=card.label,
        max_uses=int(card.max_uses),
        uses_count=int(card.uses_count),
        expires_at=card.expires_at,
        revoked_at=card.revoked_at,
        created_at=card.created_at,
        contact_uri=contact_uri,
        intro_token=raw_token,
    )


@router.delete("/api/v1/users/me/contact-cards/{card_id}")
async def revoke_contact_card(
    card_id: UUID,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Revoke one of the caller's PQ Contact Cards."""
    ensure_not_bot(auth, "Bots cannot revoke contact cards")
    ensure_not_guest(auth, "Guests cannot revoke contact cards")
    card = await db.get(UserContactCard, card_id)
    if card is None or card.user_id != auth.user.id:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Contact card not found")
    if card.revoked_at is None:
        card.revoked_at = datetime.now(UTC)
        await db.commit()
    return {"ok": True, "id": str(card.id), "revoked": True}


# ---------------------------------------------------------------------------
# 5. open_guests & Ephemeral CEK_visit
# ---------------------------------------------------------------------------


@router.put("/api/v1/admin/channels/{channel_id}/federation-access")
async def update_channel_federation_access(
    channel_id: UUID,
    payload: UpdateChannelFedAccessRequest,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Set a channel's ``federation_access`` (``local_only | peered_only | open_guests``)."""
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Channel not found")
    if channel.is_private and payload.federation_access != "local_only":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Private channels must remain local_only",
        )
    was_fed_access = channel.federation_access
    channel.federation_access = payload.federation_access
    if payload.federation_access == "local_only" and channel.is_listed:
        channel.is_listed = False

    guest_eviction_plan = None
    if payload.federation_access == "local_only" and was_fed_access != "local_only":
        guest_eviction_plan = await revoke_guest_grants_matching(db, channel=channel)
    elif was_fed_access == "open_guests" and payload.federation_access == "peered_only":
        peered_stmt = select(FederatedPeer.domain).where(FederatedPeer.status == "peered")
        if channel.type == "text":
            peered_stmt = peered_stmt.where(FederatedPeer.allow_text_channels.is_(True))
        elif channel.type in ("campfire", "video"):
            peered_stmt = peered_stmt.where(FederatedPeer.allow_campfires.is_(True))
        allowed_doms = set((await db.execute(peered_stmt)).scalars().all())
        guest_eviction_plan = await revoke_guest_grants_matching(
            db,
            channel=channel,
            exclude_peer_domains=allowed_doms,
        )

    await db.commit()
    invalidate_local_server_card_cache(request.app.state)
    result = {
        "channel_id": str(channel.id),
        "federation_access": channel.federation_access,
        "is_listed": bool(channel.is_listed),
    }
    await db.close()

    if guest_eviction_plan is not None and (
        guest_eviction_plan.affected_channels or guest_eviction_plan.revoked_user_ids
    ):
        await execute_guest_eviction_post_commit(
            request.app.state,
            guest_eviction_plan,
            reason="federation_access_changed",
        )
    return result


@router.post("/api/v1/channels/{channel_id}/visit-keys")
async def upload_visit_key_envelopes(
    channel_id: UUID,
    payload: UploadVisitKeyEnvelopesRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> dict[str, Any]:
    """Upload ephemeral PQ-wrapped ``CEK_visit`` envelopes (``VISIT_KEY_SIG_DOMAIN``)."""
    ensure_not_bot(auth, "Bots cannot upload visit key envelopes")
    ensure_not_guest(auth, "Guests cannot upload visit key envelopes")
    channel = await _ensure_channel_access(db, channel_id, auth)
    room_state: RoomStateManager = request.app.state.room_state
    if not await _is_active_occupant_or_steward(room_state, channel.id, auth):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Must be an active room occupant or steward to distribute CEK_visit",
        )
    visit_floor = await room_state.get_visit_epoch(channel.id)
    if payload.visit_epoch < visit_floor:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"visit_epoch_stale: current floor is {visit_floor}, got {payload.visit_epoch}",
        )
    if payload.visit_epoch > visit_floor + 1:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"visit_epoch_jump_rejected: expected {visit_floor} or {visit_floor + 1}, "
                f"got {payload.visit_epoch}"
            ),
        )
    sender_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == payload.sender_device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if sender_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active sender device key not found",
        )
    sender_ik_sig_pub = sender_key.ik_sig_pub

    rec_dev_ids = [item.recipient_device_id for item in payload.envelopes]
    rec_key_rows = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.device_id.in_(rec_dev_ids),
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalars().all()
    rec_by_dev = {k.device_id: k for k in rec_key_rows}
    for rec_dev in rec_dev_ids:
        if rec_dev not in rec_by_dev:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail=f"Active recipient device not found: {rec_dev}",
            )

    eligible_user_ids = {str(uid).lower() for uid in await _get_channel_member_ids(db, channel)}
    eligible_user_ids.update(await room_state.aoccupant_ids(channel.id))
    # Also include valid non-expired guest grant holders on private channels (if any).
    now_check = datetime.now(UTC)
    rec_owner_ids = {k.user_id for k in rec_key_rows}
    if rec_owner_ids:
        valid_grant_uids = (
            await db.execute(
                select(FederatedGuestGrant.user_id).where(
                    FederatedGuestGrant.channel_id == channel.id,
                    FederatedGuestGrant.user_id.in_(rec_owner_ids),
                    FederatedGuestGrant.expires_at > now_check,
                )
            )
        ).scalars().all()
        eligible_user_ids.update(str(uid).lower() for uid in valid_grant_uids)
    for rec_dev in rec_dev_ids:
        rec_uid = rec_by_dev[rec_dev].user_id
        if str(rec_uid).lower() not in eligible_user_ids:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Recipient device owner is not eligible for channel visit keys: {rec_dev}",
            )

    decoded: list[tuple[UUID, UUID, bytes, bytes, bytes, bytes]] = []
    for item in payload.envelopes:
        kem_ct = decode_b64_bytes(
            item.kem_ciphertext,
            field_name="kem_ciphertext",
            exact_len=HYBRID_KEM_CT_LEN,
        )
        wrapped_key = decode_b64_bytes(
            item.wrapped_key,
            field_name="wrapped_key",
            min_len=_MIN_WRAPPED_KEY_BYTES,
            max_len=_MAX_WRAPPED_KEY_BYTES,
        )
        sender_sig = decode_b64_bytes(
            item.sender_sig,
            field_name="sender_sig",
            exact_len=HYBRID_SIG_LEN,
        )
        aad = build_visit_key_aad(
            channel.id,
            payload.visit_epoch,
            payload.sender_device_id,
            item.recipient_device_id,
        )
        decoded.append(
            (
                rec_by_dev[item.recipient_device_id].user_id,
                item.recipient_device_id,
                kem_ct,
                wrapped_key,
                sender_sig,
                aad + b"|" + kem_ct + wrapped_key,
            )
        )
    ch_id = channel.id
    sender_uid = auth.user.id
    await db.close()

    sem = asyncio.Semaphore(_SIG_VERIFY_CONCURRENCY)

    async def _verify_one(sig_payload: bytes, sig: bytes) -> bool:
        async with sem:
            return await sig_verify_async(
                sender_ik_sig_pub,
                sig_payload,
                sig,
                domain_prefix=VISIT_KEY_SIG_DOMAIN,
            )

    results = await asyncio.gather(*(_verify_one(d[5], d[4]) for d in decoded))
    if not all(results):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig over visit key envelope",
        )

    now = datetime.now(UTC)
    records = [
        VisitKeyEnvelopeRecord(
            channel_id=str(ch_id).lower(),
            visit_epoch=payload.visit_epoch,
            sender_user_id=str(sender_uid).lower(),
            sender_device_id=str(payload.sender_device_id).lower(),
            sender_ik_sig_pub=sender_ik_sig_pub,
            recipient_device_id=str(rec_dev).lower(),
            kem_ciphertext=kem_ct,
            wrapped_key=wrapped_key,
            sender_sig=sig,
            created_at=now,
        )
        for _rec_uid, rec_dev, kem_ct, wrapped_key, sig, _ in decoded
    ]
    try:
        stored = await room_state.store_visit_key_envelopes(ch_id, payload.visit_epoch, records)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail=str(exc)) from exc

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        for rec_uid, rec_dev, *_ in decoded:
            await ws_hub.send_to_user(
                rec_uid,
                "visit_key_available",
                {
                    "channel_id": str(ch_id).lower(),
                    "visit_epoch": payload.visit_epoch,
                    "recipient_device_id": str(rec_dev).lower(),
                },
                device_id=rec_dev,
            )
    return {"ok": True, "visit_epoch": payload.visit_epoch, "stored_count": len(stored)}


@router.get(
    "/api/v1/channels/{channel_id}/visit-keys",
    response_model=list[VisitKeyEnvelopePublic],
)
async def get_visit_key_envelopes(
    channel_id: UUID,
    request: Request,
    epoch: int | None = Query(default=None, ge=1),
    device_id: UUID = Query(...),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[VisitKeyEnvelopePublic]:
    """Fetch ephemeral ``CEK_visit`` envelope strictly scoped to caller's ``device_id``."""
    ensure_not_bot(auth, "Bots cannot fetch visit key envelopes")
    channel = await _ensure_channel_access(db, channel_id, auth)
    own_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if own_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Device does not belong to caller or is revoked",
        )
    ch_id = channel.id
    await db.close()

    room_state: RoomStateManager = request.app.state.room_state
    records = await room_state.get_visit_key_envelopes(ch_id, device_id, epoch=epoch)
    return [
        VisitKeyEnvelopePublic(
            channel_id=rec.channel_id,
            visit_epoch=rec.visit_epoch,
            sender_user_id=rec.sender_user_id,
            sender_device_id=rec.sender_device_id,
            sender_ik_sig_pub=b64_encode(rec.sender_ik_sig_pub),
            recipient_device_id=rec.recipient_device_id,
            kem_ciphertext=b64_encode(rec.kem_ciphertext),
            wrapped_key=b64_encode(rec.wrapped_key),
            sender_sig=b64_encode(rec.sender_sig),
            created_at=rec.created_at.isoformat(),
        )
        for rec in records
    ]

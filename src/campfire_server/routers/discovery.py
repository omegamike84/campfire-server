"""Phase 9: "The Campsite" discovery graph, PQ Server Cards & opt-in Nexus endpoints."""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    FederatedDomainRule,
    FederatedPeer,
    FederationConstellation,
    FederationDirectoryCard,
    ServerSettings,
)
from campfire_server.federation.crypto import (
    S2S_HEADER_ORIGIN,
    S2S_HEADER_SIGNATURE,
    verify_s2s_request,
)
from campfire_server.federation.discovery import (
    DISCOVERY_MAX_CACHED_CARDS,
    SERVER_CARD_MAX_DESCRIPTION_LEN,
    SERVER_CARD_MAX_PUBLIC_LINK_LEN,
    SERVER_CARD_MAX_TAGS,
    ServerCardValidationError,
    build_and_sign_server_card,
    checkin_to_nexus,
    has_url_query,
    invalidate_local_server_card_cache,
    sync_peer_directory_gossip,
    validate_discovery_tags,
    validate_public_link,
)
from campfire_server.pqc import encrypt_server_secret
from campfire_server.security.deps import (
    AuthContext,
    _resolve_auth,
    ensure_not_bot,
    ensure_not_guest,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.server_secrets import NEXUS_ADMIN_CONTACT_PURPOSE
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)

router = APIRouter(tags=["discovery"])

_DISCOVERY_RATE_LIMIT = 60
_DISCOVERY_RATE_WINDOW_SECONDS = 60


class ServerCardEnvelopeResponse(BaseModel):
    card: dict[str, Any]
    signature: str


class DirectoryCardEntry(BaseModel):
    hop_distance: int
    card: dict[str, Any]
    signature: str


class FederationDirectoryResponse(BaseModel):
    local_card: ServerCardEnvelopeResponse | None = None
    cards: list[DirectoryCardEntry] = Field(default_factory=list)


class DiscoverySettingsResponse(BaseModel):
    nexus_url: str | None = None
    nexus_list_publicly: bool = False
    discovery_gossip_enabled: bool = False
    telemetry_opt_in: bool = False
    discovery_description: str = ""
    discovery_tags: list[str] = Field(default_factory=list)
    discovery_public_link: str | None = None
    has_nexus_admin_contact: bool = False
    federation_enabled: bool = True
    cached_card_count: int = 0
    listed_channel_count: int = 0


class UpdateDiscoverySettingsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nexus_url: str | None = Field(default=None, max_length=512)
    nexus_list_publicly: bool | None = None
    discovery_gossip_enabled: bool | None = None
    telemetry_opt_in: bool | None = None
    discovery_description: str | None = Field(
        default=None, max_length=SERVER_CARD_MAX_DESCRIPTION_LEN
    )
    discovery_tags: list[str] | None = Field(default=None, max_length=SERVER_CARD_MAX_TAGS)
    discovery_public_link: str | None = Field(
        default=None, max_length=SERVER_CARD_MAX_PUBLIC_LINK_LEN
    )
    nexus_admin_contact: str | None = Field(default=None, max_length=254)


class GossipSyncResponse(BaseModel):
    enabled: bool
    peers_queried: int
    cards_verified: int
    cards_upserted: int
    cards_rejected: int
    cards_pruned: int
    errors: list[str] = Field(default_factory=list)


class NexusCheckinResponse(BaseModel):
    listed: bool
    telemetry_sent: bool
    listing_status_code: int | None = None
    telemetry_status_code: int | None = None
    errors: list[str] = Field(default_factory=list)


async def _build_settings_response(
    db: AsyncSession,
    server_cfg: ServerSettings,
) -> DiscoverySettingsResponse:
    now = datetime.now(UTC)
    cached_count = int(
        (
            await db.execute(
                select(func.count(FederationDirectoryCard.domain)).where(
                    FederationDirectoryCard.expires_at > now
                )
            )
        ).scalar_one()
        or 0
    )
    listed_count = int(
        (
            await db.execute(
                select(func.count(Channel.id)).where(
                    Channel.is_listed.is_(True),
                    Channel.is_private.is_(False),
                    Channel.type != "dm",
                    Channel.federation_access != "local_only",
                )
            )
        ).scalar_one()
        or 0
    )
    tags = (
        list(server_cfg.discovery_tags_json)
        if isinstance(server_cfg.discovery_tags_json, list)
        else []
    )
    return DiscoverySettingsResponse(
        nexus_url=server_cfg.nexus_url,
        nexus_list_publicly=bool(server_cfg.nexus_list_publicly),
        discovery_gossip_enabled=bool(server_cfg.discovery_gossip_enabled),
        telemetry_opt_in=bool(server_cfg.telemetry_opt_in),
        discovery_description=server_cfg.discovery_description or "",
        discovery_tags=tags,
        discovery_public_link=server_cfg.discovery_public_link,
        has_nexus_admin_contact=bool(server_cfg.nexus_admin_contact_enc),
        federation_enabled=bool(server_cfg.federation_enabled),
        cached_card_count=cached_count,
        listed_channel_count=listed_count,
    )


def _extract_bearer_credentials(request: Request) -> HTTPAuthorizationCredentials | None:
    auth_header = (request.headers.get("authorization") or "").strip()
    if not auth_header:
        return None
    scheme, _, token = auth_header.partition(" ")
    if not scheme or not token:
        return None
    return HTTPAuthorizationCredentials(scheme=scheme, credentials=token.strip())


# ---------------------------------------------------------------------------
# 1. Public PQ-Signed Server Card
# ---------------------------------------------------------------------------


@router.get("/api/v1/federation/card", response_model=ServerCardEnvelopeResponse)
async def get_server_card(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ServerCardEnvelopeResponse:
    """Return this server's PQ-signed Server Card if explicitly opted in."""
    await acheck_rate_limit(
        request,
        "federation_card",
        limit=_DISCOVERY_RATE_LIMIT,
        window_seconds=_DISCOVERY_RATE_WINDOW_SECONDS,
    )
    server_cfg = await db.get(ServerSettings, 1)
    if (
        server_cfg is None
        or not server_cfg.federation_enabled
        or (not server_cfg.nexus_list_publicly and not server_cfg.discovery_gossip_enabled)
    ):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="card_not_listed",
        )
    envelope = await build_and_sign_server_card(request.app.state, db)
    return ServerCardEnvelopeResponse(
        card=envelope["card"],
        signature=envelope["signature"],
    )


# ---------------------------------------------------------------------------
# 2. Local Auth or S2S Discovery Directory (1-2 hop gossip cache)
# ---------------------------------------------------------------------------


@router.get("/api/v1/federation/directory", response_model=FederationDirectoryResponse)
async def get_federation_directory(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> FederationDirectoryResponse:
    """Return local card (if opted in) and cached verified 1-2 hop peer cards."""
    await acheck_rate_limit(
        request,
        "federation_directory",
        limit=_DISCOVERY_RATE_LIMIT,
        window_seconds=_DISCOVERY_RATE_WINDOW_SECONDS,
    )

    is_s2s = bool(
        request.headers.get(S2S_HEADER_SIGNATURE) or request.headers.get(S2S_HEADER_ORIGIN)
    )
    if is_s2s:
        await verify_s2s_request(request, db, require_peered=True)
    else:
        creds = _extract_bearer_credentials(request)
        auth = await _resolve_auth(request, creds, db, allow_unregistered_bot=False)
        ensure_not_guest(auth)
        ensure_not_bot(auth)

    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="federation_disabled",
        )

    local_card_resp: ServerCardEnvelopeResponse | None = None
    if server_cfg.nexus_list_publicly or server_cfg.discovery_gossip_enabled:
        env = await build_and_sign_server_card(request.app.state, db)
        local_card_resp = ServerCardEnvelopeResponse(
            card=env["card"],
            signature=env["signature"],
        )

    now = datetime.now(UTC)
    blocked_domains = {
        str(d).strip().lower()
        for d in (
            await db.execute(
                select(FederatedDomainRule.domain).where(FederatedDomainRule.rule == "block")
            )
        ).scalars().all()
    }
    suspended_domains = {
        str(d).strip().lower()
        for d in (
            await db.execute(
                select(FederatedPeer.domain).where(FederatedPeer.status == "suspended")
            )
        ).scalars().all()
    }
    excluded = blocked_domains | suspended_domains

    query = select(FederationDirectoryCard).where(FederationDirectoryCard.expires_at > now)
    if excluded:
        query = query.where(FederationDirectoryCard.domain.notin_(excluded))
    query = query.order_by(
        FederationDirectoryCard.hop_distance.asc(),
        FederationDirectoryCard.domain.asc(),
    ).limit(DISCOVERY_MAX_CACHED_CARDS)

    rows = (await db.execute(query)).scalars().all()
    cards = [
        DirectoryCardEntry(
            hop_distance=int(row.hop_distance),
            card=row.card_json,
            signature=row.signature_b64,
        )
        for row in rows
    ]
    return FederationDirectoryResponse(local_card=local_card_resp, cards=cards)


# ---------------------------------------------------------------------------
# 3. Admin Discovery / Gossip / Nexus Settings & Actions
# ---------------------------------------------------------------------------


@router.get("/api/v1/admin/discovery/settings", response_model=DiscoverySettingsResponse)
async def get_admin_discovery_settings(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DiscoverySettingsResponse:
    """Return discovery, gossip, Nexus listing, and telemetry settings (never contact plaintext)."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server settings not initialized",
        )
    return await _build_settings_response(db, server_cfg)


@router.patch("/api/v1/admin/discovery/settings", response_model=DiscoverySettingsResponse)
async def update_admin_discovery_settings(
    payload: UpdateDiscoverySettingsRequest,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> DiscoverySettingsResponse:
    """Update discovery card metadata, gossip/Nexus opt-ins, telemetry & encrypted contact."""
    cfg: Settings = request.app.state.settings
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server settings not initialized",
        )

    fields = payload.model_fields_set

    if "nexus_url" in fields:
        if payload.nexus_url is None or not payload.nexus_url.strip():
            server_cfg.nexus_url = None
        else:
            try:
                normalized_url, _ = validate_and_resolve_federation_url(
                    payload.nexus_url,
                    allowlist=cfg.federation_allowlist_hosts,
                    resolve_dns=False,
                )
            except SsrfValidationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Invalid nexus_url: {exc}",
                ) from exc
            if has_url_query(payload.nexus_url, normalized_url):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="Invalid nexus_url: nexus_url must not contain a query string",
                )
            server_cfg.nexus_url = normalized_url.rstrip("/")

    if "nexus_list_publicly" in fields and payload.nexus_list_publicly is not None:
        server_cfg.nexus_list_publicly = payload.nexus_list_publicly

    if "discovery_gossip_enabled" in fields and payload.discovery_gossip_enabled is not None:
        server_cfg.discovery_gossip_enabled = payload.discovery_gossip_enabled

    if "telemetry_opt_in" in fields and payload.telemetry_opt_in is not None:
        server_cfg.telemetry_opt_in = payload.telemetry_opt_in

    if "discovery_description" in fields:
        server_cfg.discovery_description = (payload.discovery_description or "").strip()

    if "discovery_tags" in fields:
        if payload.discovery_tags is None:
            server_cfg.discovery_tags_json = []
        else:
            try:
                server_cfg.discovery_tags_json = validate_discovery_tags(payload.discovery_tags)
            except ServerCardValidationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=str(exc),
                ) from exc

    if "discovery_public_link" in fields:
        try:
            server_cfg.discovery_public_link = validate_public_link(payload.discovery_public_link)
        except ServerCardValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

    if "nexus_admin_contact" in fields:
        raw_contact = payload.nexus_admin_contact
        if raw_contact is None or not raw_contact.strip():
            server_cfg.nexus_admin_contact_enc = None
        else:
            server_cfg.nexus_admin_contact_enc = encrypt_server_secret(
                cfg.secret_key_bytes,
                NEXUS_ADMIN_CONTACT_PURPOSE,
                raw_contact.strip().encode("utf-8"),
            )

    await db.commit()
    await db.refresh(server_cfg)
    invalidate_local_server_card_cache(request.app.state)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    return await _build_settings_response(db, server_cfg)


@router.post("/api/v1/admin/discovery/gossip/sync", response_model=GossipSyncResponse)
async def trigger_gossip_sync(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
) -> GossipSyncResponse:
    """Trigger an immediate 1-2 hop peer directory gossip sync."""
    summary = await sync_peer_directory_gossip(
        request.app.state,
        request.app.state.db_session_factory,
    )
    return GossipSyncResponse(**summary)


@router.post("/api/v1/admin/discovery/nexus/checkin", response_model=NexusCheckinResponse)
async def trigger_nexus_checkin(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
) -> NexusCheckinResponse:
    """Trigger an immediate opt-in Nexus listing check-in and/or anonymous telemetry ping."""
    summary = await checkin_to_nexus(
        request.app.state,
        request.app.state.db_session_factory,
    )
    return NexusCheckinResponse(**summary)


# ---------------------------------------------------------------------------
# Phase 19: Multi-Nexus Constellation Hubs (max 5, 3-way opt-in)
# ---------------------------------------------------------------------------


class EndorsedMeshPeerPublic(BaseModel):
    nexus_id: str
    url: str
    accept_failover: bool = True
    roster_expires_at: int | None = None


class ConstellationHubPublic(BaseModel):
    id: UUID
    nexus_url: str
    nexus_id: str | None = None
    endorsed_mesh_peers_count: int = 0
    endorsed_mesh_peers: list[EndorsedMeshPeerPublic] = Field(default_factory=list)
    active_failover_url: str | None = None
    active_failover_nexus_id: str | None = None
    send_telemetry: bool = False
    list_publicly: bool = False
    enable_constellation_dms: bool = False
    trust_hop1_vouchers: bool = True
    has_cached_voucher: bool = False
    voucher_expires_at: datetime | None = None
    last_synced_at: datetime | None = None
    last_error: str | None = None
    created_at: datetime
    updated_at: datetime


class CreateConstellationHubRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    nexus_url: str = Field(min_length=1, max_length=512)
    send_telemetry: bool = False
    list_publicly: bool = False
    enable_constellation_dms: bool = False
    trust_hop1_vouchers: bool = True
    bootstrap: bool = True
    invite_token: str | None = Field(default=None, max_length=256)


class UpdateConstellationHubRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    send_telemetry: bool | None = None
    list_publicly: bool | None = None
    enable_constellation_dms: bool | None = None
    trust_hop1_vouchers: bool | None = None
    invite_token: str | None = Field(default=None, max_length=256)


class ConstellationSyncResponse(BaseModel):
    synced: int = 0
    failed_over: int = 0
    failed_back: int = 0
    delisted: int = 0
    errors: list[str] = Field(default_factory=list)


def _hub_to_public(hub: FederationConstellation) -> ConstellationHubPublic:
    endorsed: list[EndorsedMeshPeerPublic] = []
    for raw_peer in hub.endorsed_mesh_peers_json or []:
        if not isinstance(raw_peer, dict):
            continue
        pid = str(raw_peer.get("nexus_id") or "").strip().lower()
        purl = str(raw_peer.get("url") or "").strip()
        if not pid or not purl:
            continue
        r_exp = raw_peer.get("roster_expires_at")
        endorsed.append(
            EndorsedMeshPeerPublic(
                nexus_id=pid,
                url=purl,
                accept_failover=bool(raw_peer.get("accept_failover", True)),
                roster_expires_at=(
                    r_exp if isinstance(r_exp, int) and not isinstance(r_exp, bool) else None
                ),
            )
        )
    return ConstellationHubPublic(
        id=hub.id,
        nexus_url=hub.nexus_url,
        nexus_id=hub.nexus_id,
        endorsed_mesh_peers_count=len(endorsed),
        endorsed_mesh_peers=endorsed,
        active_failover_url=hub.active_failover_url,
        active_failover_nexus_id=hub.active_failover_nexus_id,
        send_telemetry=bool(hub.send_telemetry),
        list_publicly=bool(hub.list_publicly),
        enable_constellation_dms=bool(hub.enable_constellation_dms),
        trust_hop1_vouchers=bool(getattr(hub, "trust_hop1_vouchers", True)),
        has_cached_voucher=bool(hub.cached_voucher_json),
        voucher_expires_at=hub.voucher_expires_at,
        last_synced_at=hub.last_synced_at,
        last_error=hub.last_error,
        created_at=hub.created_at,
        updated_at=hub.updated_at,
    )


@router.get("/api/v1/admin/constellations", response_model=list[ConstellationHubPublic])
async def list_constellation_hubs(
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ConstellationHubPublic]:
    rows = (
        await db.execute(
            select(FederationConstellation).order_by(FederationConstellation.created_at.asc())
        )
    ).scalars().all()
    return [_hub_to_public(r) for r in rows]


@router.post(
    "/api/v1/admin/constellations",
    response_model=ConstellationHubPublic,
    status_code=status.HTTP_201_CREATED,
)
async def add_constellation_hub(
    payload: CreateConstellationHubRequest,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ConstellationHubPublic:
    from campfire_server.federation.constellation import (
        MAX_CONSTELLATION_HUBS,
        bootstrap_hub_identity,
        validate_nexus_hub_url,
    )

    cfg: Settings = request.app.state.settings
    try:
        clean_url = validate_nexus_hub_url(payload.nexus_url, cfg)
    except (SsrfValidationError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid nexus_url: {exc}",
        ) from exc

    existing = (
        await db.execute(
            select(FederationConstellation).where(FederationConstellation.nexus_url == clean_url)
        )
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Constellation hub URL already configured",
        )

    current_count = (
        await db.execute(select(func.count()).select_from(FederationConstellation))
    ).scalar_one()
    if int(current_count) >= MAX_CONSTELLATION_HUBS:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Maximum of {MAX_CONSTELLATION_HUBS} Constellation hubs reached",
        )

    now = datetime.now(UTC)
    hub = FederationConstellation(
        id=uuid4(),
        nexus_url=clean_url,
        endorsed_mesh_peers_json=[],
        send_telemetry=bool(payload.send_telemetry),
        list_publicly=bool(payload.list_publicly),
        enable_constellation_dms=bool(payload.enable_constellation_dms),
        trust_hop1_vouchers=bool(payload.trust_hop1_vouchers),
        created_at=now,
        updated_at=now,
    )
    if payload.bootstrap:
        await bootstrap_hub_identity(request.app.state, hub)
    db.add(hub)
    await db.commit()
    await db.refresh(hub)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    hub_id = hub.id
    if (
        payload.bootstrap
        and (hub.send_telemetry or hub.list_publicly or hub.enable_constellation_dms)
        and getattr(request.app.state, "db_session_factory", None) is not None
    ):
        from campfire_server.federation.constellation import sync_constellation_hubs

        invite_map = (
            {hub_id: payload.invite_token.strip()}
            if (payload.invite_token and payload.invite_token.strip())
            else None
        )
        await sync_constellation_hubs(
            request.app.state,
            request.app.state.db_session_factory,
            invite_tokens_by_hub_id=invite_map,
        )
        hub = await db.get(FederationConstellation, hub_id) or hub
    return _hub_to_public(hub)


@router.patch(
    "/api/v1/admin/constellations/{hub_id}",
    response_model=ConstellationHubPublic,
)
async def update_constellation_hub(
    hub_id: UUID,
    payload: UpdateConstellationHubRequest,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ConstellationHubPublic:
    hub = await db.get(FederationConstellation, hub_id)
    if hub is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Constellation hub not found",
        )
    fields = payload.model_fields_set
    should_sync = False
    if "send_telemetry" in fields and payload.send_telemetry is not None:
        hub.send_telemetry = payload.send_telemetry
        should_sync = should_sync or payload.send_telemetry
    if "list_publicly" in fields and payload.list_publicly is not None:
        hub.list_publicly = payload.list_publicly
        should_sync = should_sync or payload.list_publicly
    should_invalidate_sessions = False
    if "enable_constellation_dms" in fields and payload.enable_constellation_dms is not None:
        hub.enable_constellation_dms = payload.enable_constellation_dms
        should_invalidate_sessions = True
        if not payload.enable_constellation_dms:
            hub.cached_voucher_json = None
            hub.voucher_expires_at = None
        else:
            should_sync = True
    if "trust_hop1_vouchers" in fields and payload.trust_hop1_vouchers is not None:
        hub.trust_hop1_vouchers = payload.trust_hop1_vouchers
        should_invalidate_sessions = True
    if payload.invite_token and payload.invite_token.strip():
        should_sync = True
    hub.updated_at = datetime.now(UTC)
    await db.commit()
    await db.refresh(hub)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    if should_invalidate_sessions:
        from campfire_server.federation.constellation import invalidate_voucher_sessions

        invalidate_voucher_sessions(request.app.state, clear_all=True)
    if should_sync and getattr(request.app.state, "db_session_factory", None) is not None:
        from campfire_server.federation.constellation import sync_constellation_hubs

        invite_map = (
            {hub_id: payload.invite_token.strip()}
            if (payload.invite_token and payload.invite_token.strip())
            else None
        )
        await sync_constellation_hubs(
            request.app.state,
            request.app.state.db_session_factory,
            invite_tokens_by_hub_id=invite_map,
        )
        hub = await db.get(FederationConstellation, hub_id) or hub
    return _hub_to_public(hub)


@router.delete(
    "/api/v1/admin/constellations/{hub_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_constellation_hub(
    hub_id: UUID,
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> None:
    hub = await db.get(FederationConstellation, hub_id)
    if hub is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Constellation hub not found",
        )
    await db.delete(hub)
    await db.commit()
    from campfire_server.federation.constellation import invalidate_voucher_sessions
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    invalidate_voucher_sessions(request.app.state, clear_all=True)


@router.post("/api/v1/admin/constellations/sync", response_model=ConstellationSyncResponse)
async def trigger_constellation_sync(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
) -> ConstellationSyncResponse:
    from campfire_server.federation.constellation import sync_constellation_hubs

    summary = await sync_constellation_hubs(
        request.app.state,
        request.app.state.db_session_factory,
    )
    return ConstellationSyncResponse(**summary)

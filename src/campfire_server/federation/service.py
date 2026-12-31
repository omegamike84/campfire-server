"""Federation business logic: discovery, shadow users, default-deny ACLs, outbox."""

from __future__ import annotations

import asyncio
import hmac
import json
import logging
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import HTTPException, Request, status
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    ChannelFederationPeer,
    ChannelKeyEnvelope,
    FederatedDomainRule,
    FederatedGuestGrant,
    FederatedPeer,
    FederationDmOutbox,
    Message,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.federation.crypto import (
    make_shadow_username,
    sign_s2s_request,
)
from campfire_server.federation.transport import (
    FederationClientProtocol,
    FederationTransportError,
    HttpFederationClient,
)
from campfire_server.pqc import (
    HYBRID_KEM_PUB_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    PQC_SUITE_VERSION,
    sig_fingerprint_sha384,
    sig_verify_async,
)
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import (
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    decode_b64_bytes,
    ensure_utc,
)

logger = logging.getLogger("campfire_server.federation.service")

GUEST_GRANT_TTL_SECONDS: Final[int] = 3600  # 1 hour max per grant / guest session
OUTBOX_BASE_BACKOFF_SECONDS: Final[int] = 15
OUTBOX_MAX_BACKOFF_SECONDS: Final[int] = 3600
OUTBOX_LEASE_SECONDS: Final[int] = 60
OUTBOX_DELIVERY_CONCURRENCY: Final[int] = 8
DISCOVERY_CACHE_POS_TTL_SECONDS: Final[float] = 60.0
DISCOVERY_CACHE_NEG_TTL_SECONDS: Final[float] = 15.0
DISCOVERY_CACHE_MAX_ENTRIES: Final[int] = 512


@dataclass(frozen=True, slots=True)
class DiscoveredPeerInfo:
    domain: str
    base_url: str
    community_name: str
    server_sig_public_key: bytes
    fingerprint_sha384: str
    pqc_suite_version: str
    constellation_nexus_ids: tuple[str, ...] = ()
    s2s_intro_pow_difficulty_bits: int = 0


@dataclass(slots=True)
class GuestEvictionPlan:
    """Result of revoking guest grants/envelopes before post-commit WS/LiveKit eviction."""

    affected_channels: list[tuple[UUID, int]] = field(default_factory=list)
    revoked_user_ids: list[UUID] = field(default_factory=list)
    per_channel_users: dict[UUID, set[UUID]] = field(default_factory=dict)


def _get_discovery_cache(
    app_state: Any,
) -> dict[tuple[str, str], tuple[float, DiscoveredPeerInfo | tuple[int, str]]]:
    cache = getattr(app_state, "federation_discovery_cache", None)
    if cache is None:
        cache = {}
        app_state.federation_discovery_cache = cache
    return cache


def _cache_put_discovery(
    cache: dict[tuple[str, str], tuple[float, DiscoveredPeerInfo | tuple[int, str]]],
    key: tuple[str, str],
    value: DiscoveredPeerInfo | tuple[int, str],
    ttl_seconds: float,
) -> None:
    now = time.monotonic()
    if len(cache) >= DISCOVERY_CACHE_MAX_ENTRIES:
        expired = [k for k, (exp, _) in cache.items() if exp <= now]
        for k in expired:
            cache.pop(k, None)
        while len(cache) >= DISCOVERY_CACHE_MAX_ENTRIES:
            oldest_key = next(iter(cache))
            cache.pop(oldest_key, None)
    cache[key] = (now + ttl_seconds, value)


def get_federation_client(app_state: Any) -> FederationClientProtocol:
    client = getattr(app_state, "federation_client", None)
    if client is None:
        client = HttpFederationClient()
        app_state.federation_client = client
    return client


def normalize_base_url(raw_url: str) -> str:
    return raw_url.strip().rstrip("/")


def _extract_app_state(request_or_state: Any) -> Any:
    app = getattr(request_or_state, "app", None)
    return app.state if app is not None else request_or_state


def _get_discovery_locks(app_state: Any) -> dict[tuple[str, str], asyncio.Lock]:
    locks = getattr(app_state, "federation_discovery_locks", None)
    if locks is None:
        locks = {}
        app_state.federation_discovery_locks = locks
    return locks


def is_discovery_cached(
    request_or_state: Any,
    *,
    domain: str,
    base_url: str | None = None,
) -> bool:
    """Return ``True`` if a fresh positive or negative discovery entry is cached."""
    app_state = _extract_app_state(request_or_state)
    norm_domain = domain.strip().lower().rstrip(".")
    norm_base = normalize_base_url(base_url) if (base_url and base_url.strip()) else ""
    cache = _get_discovery_cache(app_state)
    cached = cache.get((norm_domain, norm_base))
    return cached is not None and cached[0] > time.monotonic()


async def discover_and_verify_peer(
    request_or_state: Any,
    *,
    domain: str,
    base_url: str | None = None,
    use_cache: bool = True,
) -> DiscoveredPeerInfo:
    """Discover ``/.well-known/campfire-server`` -> ``/api/v1/info`` and verify PQ key."""
    app_state = _extract_app_state(request_or_state)
    cfg: Settings = app_state.settings
    allowlist = cfg.federation_allowlist_hosts
    client = get_federation_client(app_state)

    norm_domain = domain.strip().lower().rstrip(".")
    if not norm_domain:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid peer domain",
        )

    explicit_base_host: str | None = None
    candidate_base: str
    if base_url is not None and base_url.strip():
        candidate_base = normalize_base_url(base_url)
        explicit_base_host = (urlsplit(candidate_base).hostname or "").strip().lower().rstrip(".")
    else:
        scheme = "http" if norm_domain in allowlist else "https"
        candidate_base = f"{scheme}://{norm_domain}"

    cache_key = (
        norm_domain,
        normalize_base_url(base_url) if (base_url and base_url.strip()) else "",
    )
    cache = _get_discovery_cache(app_state)
    if use_cache:
        cached = cache.get(cache_key)
        if cached is not None:
            exp, cached_val = cached
            if exp > time.monotonic():
                if isinstance(cached_val, DiscoveredPeerInfo):
                    return cached_val
                raise HTTPException(status_code=cached_val[0], detail=cached_val[1])
            cache.pop(cache_key, None)

    locks = _get_discovery_locks(app_state)
    if len(locks) >= DISCOVERY_CACHE_MAX_ENTRIES:
        stale_keys = [k for k, lk in locks.items() if not lk.locked() and k != cache_key]
        for k in stale_keys:
            locks.pop(k, None)
    lock = locks.get(cache_key)
    if lock is None:
        lock = asyncio.Lock()
        locks[cache_key] = lock

    async with lock:
        if use_cache:
            cached = cache.get(cache_key)
            if cached is not None:
                exp, cached_val = cached
                if exp > time.monotonic():
                    if isinstance(cached_val, DiscoveredPeerInfo):
                        return cached_val
                    raise HTTPException(status_code=cached_val[0], detail=cached_val[1])
                cache.pop(cache_key, None)

        return await _discover_and_verify_peer_uncached(
            client=client,
            allowlist=allowlist,
            cache=cache,
            cache_key=cache_key,
            norm_domain=norm_domain,
            candidate_base=candidate_base,
            explicit_base_host=explicit_base_host,
            use_cache=use_cache,
        )


async def _discover_and_verify_peer_uncached(
    *,
    client: FederationClientProtocol,
    allowlist: tuple[str, ...],
    cache: dict[tuple[str, str], tuple[float, DiscoveredPeerInfo | tuple[int, str]]],
    cache_key: tuple[str, str],
    norm_domain: str,
    candidate_base: str,
    explicit_base_host: str | None,
    use_cache: bool,
) -> DiscoveredPeerInfo:

    def _neg(code: int, detail: str) -> HTTPException:
        if use_cache:
            _cache_put_discovery(cache, cache_key, (code, detail), DISCOVERY_CACHE_NEG_TTL_SECONDS)
        return HTTPException(status_code=code, detail=detail)

    try:
        candidate_base, _ = validate_and_resolve_federation_url(
            candidate_base,
            allowlist=allowlist,
            resolve_dns=False,
        )
    except SsrfValidationError as exc:
        raise _neg(status.HTTP_400_BAD_REQUEST, f"Peer URL rejected by SSRF guard: {exc}") from exc

    allowed_api_hosts = {norm_domain}
    if explicit_base_host:
        allowed_api_hosts.add(explicit_base_host)

    well_known_url = f"{candidate_base.rstrip('/')}/.well-known/campfire-server"
    try:
        wk_resp = await client.request("GET", well_known_url, allowlist=allowlist)
    except FederationTransportError as exc:
        raise _neg(
            status.HTTP_502_BAD_GATEWAY,
            f"Failed contacting peer discovery endpoint: {type(exc).__name__}",
        ) from exc

    api_base_url = candidate_base.rstrip("/")
    wk_fp: str | None = None
    wk_delegated_sig_b64: str | None = None
    wk_data_obj: dict[str, Any] | None = None
    if wk_resp.status_code == 200:
        try:
            wk_data = json.loads(wk_resp.content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise _neg(
                status.HTTP_502_BAD_GATEWAY,
                "Peer .well-known response was not valid JSON",
            ) from exc
        if not isinstance(wk_data, dict):
            raise _neg(
                status.HTTP_502_BAD_GATEWAY,
                "Peer .well-known response must be a JSON object",
            )
        wk_data_obj = wk_data
        if wk_data.get("federation_enabled") is False:
            raise _neg(
                status.HTTP_403_FORBIDDEN,
                "Remote peer has federation disabled",
            )
        if "domain" in wk_data and wk_data.get("domain") is not None:
            wk_domain = str(wk_data.get("domain") or "").strip().lower().rstrip(".")
            if wk_domain != norm_domain:
                raise _neg(
                    status.HTTP_400_BAD_REQUEST,
                    "Peer .well-known domain mismatch",
                )
        wk_api_base = wk_data.get("api_base_url")
        if isinstance(wk_api_base, str) and wk_api_base.strip():
            api_base_url = normalize_base_url(wk_api_base)
            try:
                api_base_url, _ = validate_and_resolve_federation_url(
                    api_base_url,
                    allowlist=allowlist,
                    resolve_dns=False,
                )
            except SsrfValidationError as exc:
                raise _neg(
                    status.HTTP_400_BAD_REQUEST,
                    f"Peer api_base_url rejected by SSRF guard: {exc}",
                ) from exc
            api_host = (urlsplit(api_base_url).hostname or "").strip().lower().rstrip(".")
            is_subdomain_delegation = api_host.endswith(f".{norm_domain}")
            if api_host not in allowed_api_hosts and not is_subdomain_delegation:
                raise _neg(
                    status.HTTP_400_BAD_REQUEST,
                    "Peer .well-known api_base_url host mismatch",
                )
        raw_wk_fp = wk_data.get("server_sig_fingerprint_sha384")
        if isinstance(raw_wk_fp, str) and raw_wk_fp.strip():
            wk_fp = raw_wk_fp.strip().lower()
        raw_wk_sig = wk_data.get("signature")
        if isinstance(raw_wk_sig, str) and raw_wk_sig.strip():
            wk_delegated_sig_b64 = raw_wk_sig.strip()
    elif wk_resp.status_code != 404:
        raise _neg(
            status.HTTP_502_BAD_GATEWAY,
            f"Peer .well-known returned HTTP {wk_resp.status_code}",
        )

    info_url = f"{api_base_url.rstrip('/')}/api/v1/info"
    try:
        info_resp = await client.request("GET", info_url, allowlist=allowlist)
    except FederationTransportError as exc:
        raise _neg(
            status.HTTP_502_BAD_GATEWAY,
            f"Failed fetching peer /api/v1/info: {type(exc).__name__}",
        ) from exc
    if info_resp.status_code != 200:
        raise _neg(
            status.HTTP_502_BAD_GATEWAY,
            f"Peer /api/v1/info returned HTTP {info_resp.status_code}",
        )
    try:
        info = json.loads(info_resp.content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise _neg(
            status.HTTP_502_BAD_GATEWAY,
            "Peer /api/v1/info response was not valid JSON",
        ) from exc
    if not isinstance(info, dict):
        raise _neg(
            status.HTTP_502_BAD_GATEWAY,
            "Peer /api/v1/info must be a JSON object",
        )

    info_domain = str(info.get("home_domain") or "").strip().lower().rstrip(".")
    if info_domain != norm_domain:
        raise _neg(
            status.HTTP_400_BAD_REQUEST,
            "Peer /api/v1/info home_domain mismatch",
        )
    if info.get("federation_enabled") is not True:
        raise _neg(
            status.HTTP_403_FORBIDDEN,
            "Remote peer has federation disabled",
        )

    pqc_suite = str(info.get("pqc_suite_version") or "")
    if pqc_suite != PQC_SUITE_VERSION:
        raise _neg(
            status.HTTP_400_BAD_REQUEST,
            f"Incompatible peer PQC suite: {pqc_suite}",
        )
    try:
        sig_pub = decode_b64_bytes(
            str(info.get("server_sig_public_key") or ""),
            field_name="server_sig_public_key",
            exact_len=HYBRID_SIG_PUB_LEN,
        )
    except HTTPException as exc:
        raise _neg(exc.status_code, str(exc.detail)) from exc
    computed_fp = sig_fingerprint_sha384(sig_pub).hex().lower()
    advertised_fp = str(info.get("server_sig_fingerprint_sha384") or "").strip().lower()
    if not hmac.compare_digest(computed_fp, advertised_fp):
        raise _neg(
            status.HTTP_400_BAD_REQUEST,
            "Peer server_sig_fingerprint_sha384 mismatch",
        )
    if wk_fp is not None and not hmac.compare_digest(wk_fp, computed_fp):
        raise _neg(
            status.HTTP_400_BAD_REQUEST,
            "Peer .well-known fingerprint does not match /api/v1/info key",
        )
    api_host_final = (urlsplit(api_base_url).hostname or "").strip().lower().rstrip(".")
    if api_host_final not in allowed_api_hosts and api_host_final.endswith(f".{norm_domain}"):
        # Subdomain delegation requires pinning to the apex .well-known fingerprint
        # AND verifying a Hybrid PQ signature under WELL_KNOWN_SIG_DOMAIN (fail closed).
        if wk_fp is None:
            raise _neg(
                status.HTTP_400_BAD_REQUEST,
                "Delegated .well-known api_base_url requires server_sig_fingerprint_sha384",
            )
        if wk_delegated_sig_b64 is None or wk_data_obj is None:
            raise _neg(
                status.HTTP_400_BAD_REQUEST,
                "Delegated .well-known api_base_url requires a valid hybrid PQ signature",
            )
        from campfire_server.pqc import WELL_KNOWN_SIG_DOMAIN, canonical_json_compact

        unsigned_wk = {k: v for k, v in wk_data_obj.items() if k != "signature"}
        try:
            sig_bytes = decode_b64_bytes(
                wk_delegated_sig_b64,
                field_name="signature",
                exact_len=HYBRID_SIG_LEN,
            )
        except HTTPException as exc:
            raise _neg(exc.status_code, str(exc.detail)) from exc
        if not await sig_verify_async(
            sig_pub,
            canonical_json_compact(unsigned_wk).encode("utf-8"),
            sig_bytes,
            domain_prefix=WELL_KNOWN_SIG_DOMAIN,
        ):
            raise _neg(
                status.HTTP_400_BAD_REQUEST,
                "Invalid hybrid PQ signature on delegated .well-known record",
            )

    community_name = str(info.get("community_name") or norm_domain).strip()[:120] or norm_domain
    raw_nexus_ids = info.get("constellation_nexus_ids")
    adv_nexus_ids: tuple[str, ...] = ()
    if isinstance(raw_nexus_ids, list):
        adv_nexus_ids = tuple(
            str(x).strip().lower() for x in raw_nexus_ids[:32] if isinstance(x, str) and x.strip()
        )
    raw_pow_bits = info.get("s2s_intro_pow_difficulty_bits", 0)
    pow_bits = (
        int(raw_pow_bits)
        if (
            isinstance(raw_pow_bits, int)
            and not isinstance(raw_pow_bits, bool)
            and 0 <= raw_pow_bits <= 24
        )
        else 0
    )
    discovered = DiscoveredPeerInfo(
        domain=norm_domain,
        base_url=api_base_url.rstrip("/"),
        community_name=community_name,
        server_sig_public_key=sig_pub,
        fingerprint_sha384=computed_fp,
        pqc_suite_version=pqc_suite,
        constellation_nexus_ids=adv_nexus_ids,
        s2s_intro_pow_difficulty_bits=pow_bits,
    )
    if use_cache:
        _cache_put_discovery(cache, cache_key, discovered, DISCOVERY_CACHE_POS_TTL_SECONDS)
    return discovered


async def check_dm_domain_allowed(
    db: AsyncSession,
    domain: str,
    *,
    trust_tier: str | None = None,
    local_user_id: UUID | None = None,
    peer_handle: str | None = None,
    has_intro_token: bool = False,
) -> tuple[bool, str | None]:
    """Check ``federation_enabled``, domain block/allow rules, peer status, DM policy & leases."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        return False, "federation_disabled"

    norm_domain = domain.strip().lower()
    rule = await db.get(FederatedDomainRule, norm_domain)
    if rule is not None:
        rule_exp = getattr(rule, "expires_at", None)
        if rule_exp is not None and ensure_utc(rule_exp) <= datetime.now(UTC):
            rule = None
    if rule is not None and rule.rule == "block":
        return False, "domain_blocked"

    peer = await db.get(FederatedPeer, norm_domain)
    if peer is not None and peer.status == "suspended":
        return False, "peer_suspended"

    policy = (server_cfg.dm_federation_policy or "peered_only").strip().lower()
    if policy == "local_only":
        return False, "federated_dms_disabled"

    is_peered = peer is not None and peer.status == "peered"
    is_allow_rule = rule is not None and rule.rule == "allow"
    if is_peered or is_allow_rule:
        return True, None
    if policy == "open":
        return True, None

    from campfire_server.federation.constellation import (
        has_active_dm_lease,
        has_enabled_constellation_hub,
        is_contact_card_intro_allowed,
    )

    if policy == "constellation":
        if trust_tier == "constellation":
            return True, None
        if trust_tier is None and await has_enabled_constellation_hub(db):
            return True, None

    # Phase 28 (CF-1): Active pair-scoped leases are honored across all non-local_only policies
    # regardless of allow_contact_card_dms or Constellation hub uptime.
    if (
        local_user_id is not None
        and peer_handle
        and await has_active_dm_lease(db, local_user_id, peer_handle, norm_domain)
    ):
        return True, None
    if trust_tier == "lease" and local_user_id is None and peer_handle is None:
        return True, None

    if is_contact_card_intro_allowed(server_cfg) and (
        has_intro_token or trust_tier == "contact_card_intro"
    ):
        return True, None

    return False, "peer_not_trusted"


async def resolve_peer_base_url(
    db: AsyncSession,
    cfg: Settings,
    domain: str,
    *,
    app_state: Any | None = None,
) -> str:
    from campfire_server.federation.constellation import (
        is_community_id_target,
        resolve_domain_via_constellations,
    )

    norm_domain = domain.strip().lower().rstrip(".")
    peer = await db.get(FederatedPeer, norm_domain)
    if peer is not None and peer.base_url:
        return normalize_base_url(peer.base_url)

    # Phase 28 (CF-3): 96-hex community_id migration lookups resolve directly via Nexus hubs.
    if is_community_id_target(norm_domain):
        if app_state is not None and db is not None:
            resolved = await resolve_domain_via_constellations(app_state, db, norm_domain)
            if resolved:
                return normalize_base_url(resolved)
        scheme = "http" if norm_domain in cfg.federation_allowlist_hosts else "https"
        return f"{scheme}://{norm_domain}"

    # Origin-anchored .well-known discovery FIRST (zero Nexus queries + delegation support).
    if app_state is not None:
        try:
            discovered = await discover_and_verify_peer(
                app_state,
                domain=norm_domain,
                base_url=None,
                use_cache=True,
            )
            if discovered.base_url:
                return normalize_base_url(discovered.base_url)
        except (HTTPException, FederationTransportError) as exc:
            logger.debug(
                "origin .well-known discovery failed",
                extra={"domain": norm_domain, "error": type(exc).__name__},
            )
        server_cfg = await db.get(ServerSettings, 1) if db is not None else None
        if server_cfg is not None and bool(
            getattr(server_cfg, "allow_nexus_domain_fallback", False)
        ):
            resolved = await resolve_domain_via_constellations(app_state, db, norm_domain)
            if resolved:
                return normalize_base_url(resolved)
    scheme = "http" if norm_domain in cfg.federation_allowlist_hosts else "https"
    return f"{scheme}://{norm_domain}"


def _parse_voucher_cached_header(headers: Any) -> int | None:
    if not headers:
        return None
    raw_val: str | None = None
    if hasattr(headers, "items"):
        for k, v in headers.items():
            if str(k).lower() == "x-campfire-voucher-cached":
                raw_val = str(v).strip()
                break
    if not raw_val:
        return None
    try:
        parsed = int(raw_val)
    except ValueError:
        return None
    return parsed if parsed > 0 else None


def _is_voucher_required_detail(content: bytes | None) -> bool:
    if not content:
        return False
    try:
        obj = json.loads(content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return False
    return isinstance(obj, dict) and obj.get("detail") == "voucher_required"


def get_cached_peer_constellation_ids(app_state: Any, domain: str) -> set[str] | None:
    """Return cached advertised constellation_nexus_ids for ``domain`` if available."""
    cache = _get_discovery_cache(app_state)
    norm_domain = domain.strip().lower().rstrip(".")
    now = time.monotonic()
    for (cached_dom, _), (exp, val) in cache.items():
        if (
            cached_dom == norm_domain
            and exp > now
            and isinstance(val, DiscoveredPeerInfo)
            and val.constellation_nexus_ids
        ):
            return set(val.constellation_nexus_ids)
    return None


async def signed_s2s_call(
    request_or_state: Any,
    db: AsyncSession,
    *,
    target_domain: str,
    method: str,
    endpoint_path: str,
    body_bytes: bytes = b"",
    base_url_override: str | None = None,
    max_bytes: int | None = None,
    extra_headers: dict[str, str] | None = None,
    voucher_header_override: str | None = None,
    intro_pow_context: dict[str, Any] | None = None,
) -> Any:
    """Issue a signed S2S HTTP call to ``target_domain`` with voucher caching & PoW auto-solve."""
    from campfire_server.federation.constellation import (
        CONSTELLATION_VOUCHER_HEADER,
        get_outbound_constellation_voucher_header,
        get_outbound_voucher_session_cache,
    )
    from campfire_server.federation.pow import (
        INTRO_POW_DIFFICULTY_HEADER,
        INTRO_POW_HEADER,
        MAX_POW_BITS,
        solve_intro_pow,
    )

    state = getattr(request_or_state, "app", None)
    app_state = state.state if state is not None else request_or_state
    cfg: Settings = app_state.settings
    server_identity = app_state.server_identity
    server_fp = app_state.server_sig_fingerprint_sha384
    client = get_federation_client(app_state)

    norm_target = target_domain.strip().lower()
    base_url = (
        normalize_base_url(base_url_override)
        if base_url_override
        else await resolve_peer_base_url(db, cfg, norm_target, app_state=app_state)
    )
    path_with_query = endpoint_path if endpoint_path.startswith("/") else f"/{endpoint_path}"
    full_url = f"{base_url}{path_with_query}"

    async def _maybe_attach_pow(hdrs: dict[str, str], bits: int) -> None:
        if bits <= 0 or not intro_pow_context:
            return
        if bits > MAX_POW_BITS:
            return
        pow_val = await asyncio.to_thread(
            solve_intro_pow,
            difficulty_bits=bits,
            origin_domain=cfg.home_domain,
            target_domain=norm_target,
            from_handle=str(intro_pow_context.get("from_handle") or ""),
            to_username=str(intro_pow_context.get("to_username") or ""),
            timestamp=hdrs["X-Campfire-Timestamp"],
            s2s_nonce=hdrs["X-Campfire-Nonce"],
        )
        hdrs[INTRO_POW_HEADER] = pow_val

    def _extract_pow_bits(response: Any) -> int:
        raw_hdr = ""
        resp_hdrs = getattr(response, "headers", None) or {}
        for k, v in resp_hdrs.items():
            if str(k).lower() == INTRO_POW_DIFFICULTY_HEADER.lower():
                raw_hdr = str(v).strip()
                break
        if raw_hdr.isdigit():
            val = int(raw_hdr)
            if 1 <= val <= MAX_POW_BITS:
                return val
        try:
            body_obj = json.loads((response.content or b"{}").decode("utf-8"))
            detail = body_obj.get("detail") if isinstance(body_obj, dict) else None
            if isinstance(detail, dict):
                val = detail.get("difficulty_bits")
                if isinstance(val, int) and not isinstance(val, bool) and 1 <= val <= MAX_POW_BITS:
                    return val
        except (UnicodeDecodeError, json.JSONDecodeError):
            pass
        return 0

    sig_headers = await sign_s2s_request(
        server_sig_priv=server_identity.private_key,
        server_sig_fp_hex=server_fp,
        method=method,
        path_with_query=path_with_query,
        origin_domain=cfg.home_domain,
        target_domain=norm_target,
        raw_body=body_bytes,
    )
    headers = {**sig_headers}
    if extra_headers:
        headers.update(extra_headers)
    init_pow_bits = (
        int(intro_pow_context.get("difficulty_bits") or 0) if intro_pow_context else 0
    )
    await _maybe_attach_pow(headers, init_pow_bits)

    out_cache = get_outbound_voucher_session_cache(app_state)
    candidate_voucher_hdr: str | None = None
    explicit_voucher = CONSTELLATION_VOUCHER_HEADER in headers
    if not explicit_voucher:
        if voucher_header_override:
            candidate_voucher_hdr = voucher_header_override
        elif db is not None:
            peer = await db.get(FederatedPeer, norm_target)
            if peer is None:
                candidate_voucher_hdr = await get_outbound_constellation_voucher_header(
                    db,
                    preferred_nexus_ids=get_cached_peer_constellation_ids(app_state, norm_target),
                )
    omitted_voucher = bool(candidate_voucher_hdr) and out_cache.is_active(norm_target)
    if candidate_voucher_hdr and not omitted_voucher:
        headers[CONSTELLATION_VOUCHER_HEADER] = candidate_voucher_hdr
    if body_bytes:
        headers["Content-Type"] = "application/json"

    req_kwargs: dict[str, Any] = {
        "headers": headers,
        "content": body_bytes if body_bytes else None,
        "allowlist": cfg.federation_allowlist_hosts,
    }
    if max_bytes is not None:
        req_kwargs["max_bytes"] = max_bytes
    resp = await client.request(method, full_url, **req_kwargs)

    # Single transparent retry with fresh S2S nonce & full cfv2 voucher if peer cache evicted.
    voucher_retried = False
    if (
        omitted_voucher
        and candidate_voucher_hdr
        and resp.status_code == 403
        and _is_voucher_required_detail(resp.content)
    ):
        voucher_retried = True
        out_cache.invalidate(norm_target)
        retry_sig_headers = await sign_s2s_request(
            server_sig_priv=server_identity.private_key,
            server_sig_fp_hex=server_fp,
            method=method,
            path_with_query=path_with_query,
            origin_domain=cfg.home_domain,
            target_domain=norm_target,
            raw_body=body_bytes,
        )
        retry_headers = {**retry_sig_headers}
        if extra_headers:
            retry_headers.update(extra_headers)
        retry_headers[CONSTELLATION_VOUCHER_HEADER] = candidate_voucher_hdr
        await _maybe_attach_pow(retry_headers, init_pow_bits)
        if body_bytes:
            retry_headers["Content-Type"] = "application/json"
        retry_kwargs: dict[str, Any] = {
            "headers": retry_headers,
            "content": body_bytes if body_bytes else None,
            "allowlist": cfg.federation_allowlist_hosts,
        }
        if max_bytes is not None:
            retry_kwargs["max_bytes"] = max_bytes
        resp = await client.request(method, full_url, **retry_kwargs)

    # Phase 29 (CF-7): Single transparent retry solving stateless SHA-384 intro PoW on 428.
    if resp.status_code == 428 and intro_pow_context:
        req_bits = _extract_pow_bits(resp)
        if req_bits > 0:
            pow_sig_headers = await sign_s2s_request(
                server_sig_priv=server_identity.private_key,
                server_sig_fp_hex=server_fp,
                method=method,
                path_with_query=path_with_query,
                origin_domain=cfg.home_domain,
                target_domain=norm_target,
                raw_body=body_bytes,
            )
            pow_headers = {**pow_sig_headers}
            if extra_headers:
                pow_headers.update(extra_headers)
            if candidate_voucher_hdr and (voucher_retried or not omitted_voucher):
                pow_headers[CONSTELLATION_VOUCHER_HEADER] = candidate_voucher_hdr
            await _maybe_attach_pow(pow_headers, req_bits)
            if body_bytes:
                pow_headers["Content-Type"] = "application/json"
            pow_kwargs: dict[str, Any] = {
                "headers": pow_headers,
                "content": body_bytes if body_bytes else None,
                "allowlist": cfg.federation_allowlist_hosts,
            }
            if max_bytes is not None:
                pow_kwargs["max_bytes"] = max_bytes
            resp = await client.request(method, full_url, **pow_kwargs)

    if 200 <= resp.status_code < 300:
        cached_exp = _parse_voucher_cached_header(resp.headers)
        if cached_exp is not None:
            out_cache.record(norm_target, cached_exp)
    return resp


async def signed_s2s_stream(
    request_or_state: Any,
    db: AsyncSession,
    *,
    target_domain: str,
    method: str,
    endpoint_path: str,
    body_bytes: bytes = b"",
    base_url_override: str | None = None,
    max_bytes: int | None = None,
) -> Any:
    """Issue a signed streaming S2S HTTP call (up to 60 MiB) to ``target_domain``."""
    from campfire_server.federation.constellation import (
        CONSTELLATION_VOUCHER_HEADER,
        get_outbound_constellation_voucher_header,
        get_outbound_voucher_session_cache,
    )
    from campfire_server.federation.transport import (
        FEDERATION_MAX_STREAM_BYTES,
        FederationStreamResponse,
    )

    state = getattr(request_or_state, "app", None)
    app_state = state.state if state is not None else request_or_state
    cfg: Settings = app_state.settings
    server_identity = app_state.server_identity
    server_fp = app_state.server_sig_fingerprint_sha384
    client = get_federation_client(app_state)

    norm_target = target_domain.strip().lower()
    base_url = (
        normalize_base_url(base_url_override)
        if base_url_override
        else await resolve_peer_base_url(db, cfg, norm_target, app_state=app_state)
    )
    path_with_query = endpoint_path if endpoint_path.startswith("/") else f"/{endpoint_path}"
    full_url = f"{base_url}{path_with_query}"
    sig_headers = await sign_s2s_request(
        server_sig_priv=server_identity.private_key,
        server_sig_fp_hex=server_fp,
        method=method,
        path_with_query=path_with_query,
        origin_domain=cfg.home_domain,
        target_domain=norm_target,
        raw_body=body_bytes,
    )
    headers = {**sig_headers}
    out_cache = get_outbound_voucher_session_cache(app_state)
    candidate_voucher_hdr: str | None = None
    if db is not None:
        peer = await db.get(FederatedPeer, norm_target)
        if peer is None:
            candidate_voucher_hdr = await get_outbound_constellation_voucher_header(
                db, preferred_nexus_ids=get_cached_peer_constellation_ids(app_state, norm_target)
            )
    omitted_voucher = bool(candidate_voucher_hdr) and out_cache.is_active(norm_target)
    if (
        candidate_voucher_hdr
        and not omitted_voucher
        and CONSTELLATION_VOUCHER_HEADER not in headers
    ):
        headers[CONSTELLATION_VOUCHER_HEADER] = candidate_voucher_hdr
    if body_bytes:
        headers["Content-Type"] = "application/json"

    bounded_max = min(
        max(int(max_bytes if max_bytes is not None else FEDERATION_MAX_STREAM_BYTES), 1024),
        FEDERATION_MAX_STREAM_BYTES,
    )
    stream_fn = getattr(client, "stream_request", None)
    if stream_fn is not None:
        s_resp = await stream_fn(
            method,
            full_url,
            headers=headers,
            content=body_bytes if body_bytes else None,
            allowlist=cfg.federation_allowlist_hosts,
            max_bytes=bounded_max,
        )
        if omitted_voucher and candidate_voucher_hdr and s_resp.status_code == 403:
            chunks: list[bytes] = []
            async for chunk in s_resp.body_iter:
                chunks.append(chunk)
                if sum(len(c) for c in chunks) > 8192:
                    break
            await s_resp.aclose()
            raw_err = b"".join(chunks)
            if _is_voucher_required_detail(raw_err):
                out_cache.invalidate(norm_target)
                retry_sig = await sign_s2s_request(
                    server_sig_priv=server_identity.private_key,
                    server_sig_fp_hex=server_fp,
                    method=method,
                    path_with_query=path_with_query,
                    origin_domain=cfg.home_domain,
                    target_domain=norm_target,
                    raw_body=body_bytes,
                )
                retry_headers = {**retry_sig, CONSTELLATION_VOUCHER_HEADER: candidate_voucher_hdr}
                if body_bytes:
                    retry_headers["Content-Type"] = "application/json"
                s_resp = await stream_fn(
                    method,
                    full_url,
                    headers=retry_headers,
                    content=body_bytes if body_bytes else None,
                    allowlist=cfg.federation_allowlist_hosts,
                    max_bytes=bounded_max,
                )
            else:

                async def _replay_err():
                    yield raw_err

                async def _noop_err() -> None:
                    return None

                return FederationStreamResponse(
                    status_code=s_resp.status_code,
                    headers=s_resp.headers,
                    body_iter=_replay_err(),
                    close_cb=_noop_err,
                )
        if 200 <= s_resp.status_code < 300:
            cached_exp = _parse_voucher_cached_header(s_resp.headers)
            if cached_exp is not None:
                out_cache.record(norm_target, cached_exp)
        return s_resp

    # Compatibility fallback for minimal test doubles implementing only request().
    resp = await client.request(
        method,
        full_url,
        headers=headers,
        content=body_bytes if body_bytes else None,
        allowlist=cfg.federation_allowlist_hosts,
        max_bytes=bounded_max,
    )
    if (
        omitted_voucher
        and candidate_voucher_hdr
        and resp.status_code == 403
        and _is_voucher_required_detail(resp.content)
    ):
        out_cache.invalidate(norm_target)
        retry_sig = await sign_s2s_request(
            server_sig_priv=server_identity.private_key,
            server_sig_fp_hex=server_fp,
            method=method,
            path_with_query=path_with_query,
            origin_domain=cfg.home_domain,
            target_domain=norm_target,
            raw_body=body_bytes,
        )
        retry_headers = {**retry_sig, CONSTELLATION_VOUCHER_HEADER: candidate_voucher_hdr}
        if body_bytes:
            retry_headers["Content-Type"] = "application/json"
        resp = await client.request(
            method,
            full_url,
            headers=retry_headers,
            content=body_bytes if body_bytes else None,
            allowlist=cfg.federation_allowlist_hosts,
            max_bytes=bounded_max,
        )
    if 200 <= resp.status_code < 300:
        cached_exp = _parse_voucher_cached_header(resp.headers)
        if cached_exp is not None:
            out_cache.record(norm_target, cached_exp)

    async def _chunk_bytes():
        data = resp.content
        for offset in range(0, len(data), 64 * 1024):
            yield data[offset : offset + 64 * 1024]

    async def _noop() -> None:
        return None

    return FederationStreamResponse(
        status_code=resp.status_code,
        headers=resp.headers,
        body_iter=_chunk_bytes(),
        close_cb=_noop,
    )


async def upsert_shadow_user_and_keys(
    db: AsyncSession,
    *,
    remote_user_id: UUID,
    remote_username: str,
    remote_domain: str,
    display_name: str,
    devices: list[dict[str, Any]],
    avatar_sha256: str | None = None,
    authoritative_sync: bool = False,
) -> User:
    """Create or update a remote shadow user & verify ``device_self_sig`` on every key."""
    norm_user = remote_username.strip().lower()
    norm_domain = remote_domain.strip().lower()
    canonical_handle = f"{norm_user}@{norm_domain}"
    shadow_username = make_shadow_username(canonical_handle)

    existing_by_id = await db.get(User, remote_user_id)
    if existing_by_id is not None:
        if not existing_by_id.is_remote:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Remote user UUID collides with an existing local user",
            )
        if existing_by_id.home_domain.lower() != norm_domain or (
            (existing_by_id.remote_username or "").lower() != norm_user
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Remote user UUID is already bound to a different handle",
            )
        user = existing_by_id
        user.display_name = (display_name.strip() or norm_user)[:64]
        if avatar_sha256 is not None:
            user.avatar_sha256 = avatar_sha256
    else:
        existing_by_identity = (
            await db.execute(
                select(User).where(
                    User.is_remote.is_(True),
                    User.remote_username == norm_user,
                    User.home_domain == norm_domain,
                )
            )
        ).scalar_one_or_none()
        if existing_by_identity is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Remote identity already mapped to a different user UUID",
            )
        user = User(
            id=remote_user_id,
            username=shadow_username,
            remote_username=norm_user,
            home_domain=norm_domain,
            auth_salt=b"\x00" * 16,
            password_hash=None,
            recovery_salt=None,
            recovery_auth_hash=None,
            display_name=(display_name.strip() or norm_user)[:64],
            role="guest",
            status="active",
            is_bot=False,
            is_remote=True,
            is_banned=False,
            avatar_sha256=avatar_sha256,
        )
        db.add(user)
        await db.flush()

    # Verify EVERY remote device key's Hybrid Ed25519+ML-DSA-65 device_self_sig.
    user_is_banned = bool(user.is_banned or user.status != "active")
    now = datetime.now(UTC)
    active_dev_ids: set[UUID] = set()
    for dev in devices:
        dev_id = UUID(str(dev["device_id"]))
        ik_sig_pub = decode_b64_bytes(
            str(dev["ik_sig_pub"]),
            field_name="ik_sig_pub",
            exact_len=HYBRID_SIG_PUB_LEN,
        )
        dk_kem_pub = decode_b64_bytes(
            str(dev["dk_kem_pub"]),
            field_name="dk_kem_pub",
            exact_len=HYBRID_KEM_PUB_LEN,
        )
        device_self_sig = decode_b64_bytes(
            str(dev["device_self_sig"]),
            field_name="device_self_sig",
            exact_len=HYBRID_SIG_LEN,
        )
        signed_msg = build_device_self_sig_message(dev_id, ik_sig_pub, dk_kem_pub)
        if not await sig_verify_async(
            ik_sig_pub,
            signed_msg,
            device_self_sig,
            domain_prefix=DEVICE_SELF_SIG_DOMAIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid remote device_self_sig for device {dev_id}",
            )
        fp_hex = sig_fingerprint_sha384(ik_sig_pub).hex().lower()
        advertised_fp = dev.get("fingerprint_sha384")
        if advertised_fp and not hmac.compare_digest(str(advertised_fp).lower(), fp_hex):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Remote device fingerprint mismatch for device {dev_id}",
            )
        if not dev.get("revoked_at"):
            active_dev_ids.add(dev_id)
        existing_key = (
            await db.execute(
                select(UserIdentityKey).where(UserIdentityKey.device_id == dev_id)
            )
        ).scalar_one_or_none()
        if existing_key is not None:
            if existing_key.user_id != user.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Device ID {dev_id} is already registered to another account",
                )
            existing_key.ik_sig_pub = ik_sig_pub
            existing_key.dk_kem_pub = dk_kem_pub
            existing_key.device_self_sig = device_self_sig
            existing_key.fingerprint_sha384 = fp_hex
            if dev.get("revoked_at"):
                existing_key.revoked_at = existing_key.revoked_at or now
            elif not user_is_banned:
                # Never resurrect revoked keys for banned/inactive remote users.
                existing_key.revoked_at = None
        else:
            db.add(
                UserIdentityKey(
                    id=uuid4(),
                    user_id=user.id,
                    device_id=dev_id,
                    device_label_ciphertext=b"remote",
                    ik_sig_pub=ik_sig_pub,
                    dk_kem_pub=dk_kem_pub,
                    device_self_sig=device_self_sig,
                    fingerprint_sha384=fp_hex,
                    revoked_at=now if (dev.get("revoked_at") or user_is_banned) else None,
                )
            )

    # On full authoritative sync from the remote home server, propagate device revocations.
    if authoritative_sync:
        existing_active_keys = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == user.id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalars().all()
        for key_row in existing_active_keys:
            if key_row.device_id not in active_dev_ids:
                key_row.revoked_at = now
    await db.flush()
    return user


async def fetch_and_sync_remote_user(
    request: Request,
    db: AsyncSession,
    *,
    remote_username: str,
    remote_domain: str,
    intro_token: str | None = None,
) -> tuple[User, list[dict[str, Any]]]:
    """Fetch remote user profile + verified PQ device keys via signed S2S call."""
    norm_user = remote_username.strip().lower()
    norm_domain = remote_domain.strip().lower()
    endpoint = f"/api/v1/federation/users/{norm_user}/keys"
    extra_headers: dict[str, str] | None = None
    if intro_token and intro_token.strip():
        from campfire_server.federation.constellation import INTRO_TOKEN_HEADER

        extra_headers = {INTRO_TOKEN_HEADER: intro_token.strip()}
    try:
        resp = await signed_s2s_call(
            request,
            db,
            target_domain=norm_domain,
            method="GET",
            endpoint_path=endpoint,
            extra_headers=extra_headers,
        )
    except FederationTransportError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed fetching remote user keys: {exc}",
        ) from exc

    if resp.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remote user not found",
        )
    if resp.status_code == 403:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Remote server rejected federation key lookup",
        )
    if resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Remote user key lookup returned HTTP {resp.status_code}",
        )
    try:
        data = json.loads(resp.content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Remote user key lookup returned invalid JSON",
        ) from exc

    devices = data.get("devices")
    if not isinstance(devices, list):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Remote user key lookup missing devices list",
        )
    resp_user = str(data.get("username") or norm_user).strip().lower()
    resp_domain = str(data.get("home_domain") or norm_domain).strip().lower().rstrip(".")
    cfg: Settings = request.app.state.settings
    if (
        resp_user != norm_user
        or resp_domain != norm_domain
        or resp_domain == cfg.home_domain.lower()
    ):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Remote user identity domain mismatch",
        )
    user = await upsert_shadow_user_and_keys(
        db,
        remote_user_id=UUID(str(data["user_id"])),
        remote_username=resp_user,
        remote_domain=resp_domain,
        display_name=str(data.get("display_name") or norm_user),
        devices=devices,
        avatar_sha256=data.get("avatar_sha256"),
        authoritative_sync=True,
    )
    return user, devices


async def can_guest_access_channel(
    db: AsyncSession,
    user: User,
    channel: Channel,
    *,
    peer: FederatedPeer | None = None,
    server_cfg: ServerSettings | None = None,
) -> bool:
    """Strict default-deny check for visiting federated guests."""
    if not (user.is_remote or user.role == "guest"):
        return False
    if user.is_banned or user.status != "active":
        return False
    if channel.type == "dm" or channel.is_private:
        return False
    if channel.federation_access == "local_only":
        return False

    cfg_row = server_cfg if server_cfg is not None else await db.get(ServerSettings, 1)
    if cfg_row is None or not cfg_row.federation_enabled:
        return False

    peer_domain = user.home_domain.strip().lower()
    peer_row = peer if peer is not None else await db.get(FederatedPeer, peer_domain)
    if peer_row is not None and peer_row.status == "suspended":
        return False

    if channel.federation_access == "open_guests":
        block_rule = await db.get(FederatedDomainRule, peer_domain)
        return not (block_rule is not None and block_rule.rule == "block")

    if peer_row is None or peer_row.status != "peered":
        return False

    if channel.type == "text" and not peer_row.allow_text_channels:
        return False
    if channel.type in ("campfire", "video") and not peer_row.allow_campfires:
        return False

    if channel.federation_access == "federated_allowlist":
        allow_row = await db.get(ChannelFederationPeer, (channel.id, peer_domain))
        if allow_row is None:
            return False
    elif channel.federation_access not in ("federated_public", "peered_only"):
        return False

    return True


async def list_guest_accessible_channels(
    db: AsyncSession,
    user: User,
) -> list[Channel]:
    """List all channels a federated guest is permitted to discover/enter."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        return []
    peer_domain = user.home_domain.strip().lower()
    peer = await db.get(FederatedPeer, peer_domain)
    if peer is not None and peer.status == "suspended":
        return []
    block_rule = await db.get(FederatedDomainRule, peer_domain)
    if block_rule is not None and block_rule.rule == "block":
        return []

    rows = (
        await db.execute(
            select(Channel)
            .where(
                Channel.type != "dm",
                Channel.is_private.is_(False),
                Channel.federation_access != "local_only",
            )
            .order_by(Channel.position.asc(), Channel.created_at.asc())
        )
    ).scalars().all()
    allowed: list[Channel] = []
    for ch in rows:
        if await can_guest_access_channel(db, user, ch, peer=peer, server_cfg=server_cfg):
            allowed.append(ch)
    return allowed


async def get_active_guest_grant(
    db: AsyncSession,
    user_id: UUID,
    channel_id: UUID,
) -> FederatedGuestGrant | None:
    """Return active non-expired ``FederatedGuestGrant`` for ``(user_id, channel_id)``."""
    grant = await db.get(FederatedGuestGrant, (user_id, channel_id))
    if grant is None:
        return None
    if ensure_utc(grant.expires_at) <= datetime.now(UTC):
        return None
    return grant


async def compute_guest_min_epoch(db: AsyncSession, channel: Channel) -> int:
    """Return ``current_key_epoch + 1`` if ANY messages exist in the current epoch."""
    msg_count = (
        await db.execute(
            select(func.count(Message.id)).where(
                Message.channel_id == channel.id,
                Message.epoch == channel.current_key_epoch,
            )
        )
    ).scalar_one()
    if int(msg_count or 0) > 0:
        return int(channel.current_key_epoch) + 1
    return int(channel.current_key_epoch)


async def revoke_guest_channel_grant(
    db: AsyncSession,
    *,
    user_id: UUID,
    channel: Channel,
    reason: str,
) -> tuple[bool, int]:
    """Delete guest grant + guest's CEK envelopes for ``channel`` and flag rotation."""
    del_grant = await db.execute(
        delete(FederatedGuestGrant).where(
            FederatedGuestGrant.user_id == user_id,
            FederatedGuestGrant.channel_id == channel.id,
        )
    )
    had_grant = (del_grant.rowcount or 0) > 0

    guest_device_ids = (
        await db.execute(
            select(UserIdentityKey.device_id).where(UserIdentityKey.user_id == user_id)
        )
    ).scalars().all()
    if guest_device_ids:
        await db.execute(
            delete(ChannelKeyEnvelope).where(
                ChannelKeyEnvelope.channel_id == channel.id,
                ChannelKeyEnvelope.recipient_device_id.in_(guest_device_ids),
            )
        )
    if had_grant:
        channel.cek_rotation_pending = True
    _ = reason
    return had_grant, int(channel.current_key_epoch)


async def enqueue_federation_outbox(
    db: AsyncSession,
    *,
    target_domain: str,
    endpoint_path: str,
    payload: dict[str, Any],
    max_attempts: int = 8,
) -> FederationDmOutbox:
    """Persist an outbound signed S2S payload for store-and-forward retry delivery."""
    now = datetime.now(UTC)
    row = FederationDmOutbox(
        id=uuid4(),
        target_domain=target_domain.strip().lower(),
        endpoint_path=endpoint_path,
        payload_json=payload,
        status="pending",
        attempts=0,
        max_attempts=max_attempts,
        next_attempt_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    await db.flush()
    return row


async def flush_federation_outbox(
    app_state: Any,
    session_factory: Any,
    *,
    batch_size: int = 50,
    only_ids: set[UUID] | None = None,
) -> dict[str, int]:
    """Claim due ``federation_dm_outbox`` items, close DB, and deliver concurrently."""
    delivered = 0
    retried = 0
    failed = 0
    now = datetime.now(UTC)
    lease_until = now + timedelta(seconds=OUTBOX_LEASE_SECONDS)

    claimed: list[tuple[UUID, str, str, bytes, int, int, str]] = []
    async with session_factory() as db:
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is None or not server_cfg.federation_enabled:
            return {"delivered": 0, "retried": 0, "failed": 0}
        if only_ids is not None and not only_ids:
            return {"delivered": 0, "retried": 0, "failed": 0}

        cfg: Settings = app_state.settings
        bind = db.get_bind() if hasattr(db, "get_bind") else None
        is_postgres = bind is not None and bind.dialect.name == "postgresql"

        stmt = select(FederationDmOutbox).where(
            FederationDmOutbox.status == "pending",
            FederationDmOutbox.next_attempt_at <= now,
        )
        if only_ids is not None:
            stmt = stmt.where(FederationDmOutbox.id.in_(only_ids))
        stmt = stmt.order_by(FederationDmOutbox.next_attempt_at.asc()).limit(batch_size)
        if is_postgres:
            stmt = stmt.with_for_update(skip_locked=True)
        items = list((await db.execute(stmt)).scalars().all())
        if not items:
            return {"delivered": 0, "retried": 0, "failed": 0}

        target_domains = {item.target_domain.strip().lower().rstrip(".") for item in items}
        peer_rows = (
            await db.execute(
                select(FederatedPeer.domain, FederatedPeer.base_url).where(
                    FederatedPeer.domain.in_(target_domains)
                )
            )
        ).all()
        base_url_map = {
            dom.strip().lower().rstrip("."): normalize_base_url(url)
            for dom, url in peer_rows
            if url
        }

        from campfire_server.federation.constellation import (
            get_outbound_constellation_voucher_header,
            is_community_id_target,
        )

        s_cfg = await db.get(ServerSettings, 1)
        allow_nexus_fallback = bool(getattr(s_cfg, "allow_nexus_domain_fallback", False))
        outbox_voucher_hdr = await get_outbound_constellation_voucher_header(db)

        for item in items:
            norm_dom = item.target_domain.strip().lower().rstrip(".")
            if is_postgres:
                item.next_attempt_at = lease_until
                item.updated_at = now
                claimed_ok = True
            else:
                cas = await db.execute(
                    update(FederationDmOutbox)
                    .where(
                        FederationDmOutbox.id == item.id,
                        FederationDmOutbox.status == "pending",
                        FederationDmOutbox.next_attempt_at <= now,
                    )
                    .values(next_attempt_at=lease_until, updated_at=now)
                    .execution_options(synchronize_session=False)
                )
                claimed_ok = (cas.rowcount or 0) == 1
            if not claimed_ok:
                continue
            scheme = "http" if norm_dom in cfg.federation_allowlist_hosts else "https"
            resolved_base = base_url_map.get(norm_dom, f"{scheme}://{norm_dom}")
            item_voucher_hdr = outbox_voucher_hdr
            item_pow_bits = 0
            if norm_dom not in base_url_map:
                try:
                    discovered = await discover_and_verify_peer(
                        app_state,
                        domain=norm_dom,
                        base_url=None,
                        use_cache=True,
                    )
                    if discovered.api_base_url:
                        resolved_base = normalize_base_url(discovered.api_base_url)
                    item_pow_bits = int(
                        getattr(discovered, "s2s_intro_pow_difficulty_bits", 0) or 0
                    )
                    if discovered.constellation_nexus_ids:
                        item_voucher_hdr = await get_outbound_constellation_voucher_header(
                            db, preferred_nexus_ids=set(discovered.constellation_nexus_ids)
                        ) or outbox_voucher_hdr
                except Exception as exc:
                    logger.debug(
                        "outbox origin discovery failed",
                        extra={"domain": norm_dom, "error": type(exc).__name__},
                    )
                    if is_community_id_target(norm_dom) or allow_nexus_fallback:
                        from campfire_server.federation.constellation import (
                            resolve_domain_via_constellations,
                        )

                        const_url = await resolve_domain_via_constellations(
                            app_state, db, norm_dom
                        )
                        if const_url:
                            resolved_base = const_url
            raw_body = json.dumps(item.payload_json, separators=(",", ":")).encode("utf-8")
            voucher_override = (
                item_voucher_hdr if (norm_dom not in base_url_map and item_voucher_hdr) else None
            )
            intro_pow_ctx: dict[str, Any] | None = None
            if (
                item.endpoint_path == "/api/v1/federation/friend-requests"
                and isinstance(item.payload_json, dict)
                and str(item.payload_json.get("action") or "request").strip().lower() == "request"
            ):
                fu = str(item.payload_json.get("from_username") or "").strip().lower()
                fd = str(item.payload_json.get("from_domain") or cfg.home_domain).strip().lower()
                tu = str(item.payload_json.get("to_username") or "").strip().lower()
                intro_pow_ctx = {
                    "from_handle": f"{fu}@{fd}",
                    "to_username": tu,
                    "difficulty_bits": item_pow_bits,
                }
            claimed.append(
                (
                    item.id,
                    norm_dom,
                    item.endpoint_path,
                    raw_body,
                    int(item.attempts),
                    int(item.max_attempts),
                    resolved_base,
                    voucher_override,
                    intro_pow_ctx,
                )
            )
        await db.commit()
    # DB session is now closed before any outbound S2S network I/O.

    if not claimed:
        return {"delivered": 0, "retried": 0, "failed": 0}

    sem = asyncio.Semaphore(OUTBOX_DELIVERY_CONCURRENCY)

    async def _deliver_one(
        entry: tuple[UUID, str, str, bytes, int, int, str, str | None, dict[str, Any] | None],
    ) -> tuple[UUID, str, int, str | None, datetime | None]:
        (
            item_id,
            target_domain,
            endpoint_path,
            raw_body,
            prev_attempts,
            max_attempts,
            base_url,
            voucher_override,
            intro_pow_ctx,
        ) = entry
        next_attempts = prev_attempts + 1
        async with sem:
            try:
                resp = await signed_s2s_call(
                    app_state,
                    None,  # type: ignore[arg-type]
                    target_domain=target_domain,
                    method="POST",
                    endpoint_path=endpoint_path,
                    body_bytes=raw_body,
                    base_url_override=base_url,
                    voucher_header_override=voucher_override,
                    intro_pow_context=intro_pow_ctx,
                )
                status_code = resp.status_code
                if 200 <= status_code < 300:
                    return item_id, "delivered", next_attempts, None, None
                err_text = f"HTTP {status_code}"
                permanent = 400 <= status_code < 500 and status_code not in (408, 428, 429)
            except Exception as exc:
                err_text = type(exc).__name__
                permanent = False

        if permanent or next_attempts >= max_attempts:
            return item_id, "failed", next_attempts, err_text[:512], None
        delay = min(
            OUTBOX_BASE_BACKOFF_SECONDS * (2 ** max(0, next_attempts - 1)),
            OUTBOX_MAX_BACKOFF_SECONDS,
        )
        return (
            item_id,
            "pending",
            next_attempts,
            err_text[:512],
            datetime.now(UTC) + timedelta(seconds=delay),
        )

    outcomes = await asyncio.gather(*(_deliver_one(entry) for entry in claimed))
    finish_now = datetime.now(UTC)
    async with session_factory() as db:
        for item_id, new_status, new_attempts, last_error, next_attempt_at in outcomes:
            values: dict[str, Any] = {
                "status": new_status,
                "attempts": new_attempts,
                "last_error": last_error,
                "updated_at": finish_now,
            }
            if next_attempt_at is not None:
                values["next_attempt_at"] = next_attempt_at
            await db.execute(
                update(FederationDmOutbox)
                .where(FederationDmOutbox.id == item_id)
                .values(**values)
            )
            if new_status == "delivered":
                delivered += 1
            elif new_status == "failed":
                failed += 1
            else:
                retried += 1
        await db.commit()

    return {"delivered": delivered, "retried": retried, "failed": failed}


async def revoke_all_peer_guests(
    db: AsyncSession,
    *,
    peer_domain: str,
) -> tuple[list[tuple[UUID, int]], list[UUID]]:
    """Revoke all guest grants, envelopes & sessions for ``peer_domain``.

    Returns ``(affected_channels[(channel_id, current_epoch)], revoked_user_ids)``.
    """
    norm_domain = peer_domain.strip().lower()
    grant_rows = (
        await db.execute(
            select(FederatedGuestGrant).where(
                FederatedGuestGrant.peer_domain == norm_domain
            )
        )
    ).scalars().all()
    affected_ch_ids = {g.channel_id for g in grant_rows}
    guest_users = (
        await db.execute(
            select(User.id).where(
                User.is_remote.is_(True),
                User.home_domain == norm_domain,
            )
        )
    ).scalars().all()
    revoked_user_ids = list(guest_users)

    if affected_ch_ids and revoked_user_ids:
        guest_device_ids = (
            await db.execute(
                select(UserIdentityKey.device_id).where(
                    UserIdentityKey.user_id.in_(revoked_user_ids)
                )
            )
        ).scalars().all()
        if guest_device_ids:
            await db.execute(
                delete(ChannelKeyEnvelope).where(
                    ChannelKeyEnvelope.channel_id.in_(affected_ch_ids),
                    ChannelKeyEnvelope.recipient_device_id.in_(guest_device_ids),
                )
            )

    await db.execute(
        delete(FederatedGuestGrant).where(
            FederatedGuestGrant.peer_domain == norm_domain
        )
    )

    from campfire_server.db.models import Session

    if revoked_user_ids:
        await db.execute(
            update(Session)
            .where(
                Session.user_id.in_(revoked_user_ids),
                Session.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(UTC))
        )

    affected_channels: list[tuple[UUID, int]] = []
    if affected_ch_ids:
        ch_rows = (
            await db.execute(select(Channel).where(Channel.id.in_(affected_ch_ids)))
        ).scalars().all()
        for ch in ch_rows:
            ch.cek_rotation_pending = True
            affected_channels.append((ch.id, int(ch.current_key_epoch)))

    return affected_channels, revoked_user_ids


async def _delete_guest_envelopes(
    db: AsyncSession,
    *,
    channel_ids: set[UUID],
    user_ids: set[UUID],
) -> None:
    if not channel_ids or not user_ids:
        return
    guest_device_ids = (
        await db.execute(
            select(UserIdentityKey.device_id).where(UserIdentityKey.user_id.in_(user_ids))
        )
    ).scalars().all()
    if guest_device_ids:
        await db.execute(
            delete(ChannelKeyEnvelope).where(
                ChannelKeyEnvelope.channel_id.in_(channel_ids),
                ChannelKeyEnvelope.recipient_device_id.in_(guest_device_ids),
            )
        )


async def revoke_guest_grants_matching(
    db: AsyncSession,
    *,
    channel: Channel | None = None,
    channel_types: tuple[str, ...] | None = None,
    peer_domain: str | None = None,
    exclude_peer_domains: set[str] | None = None,
    user_id: UUID | None = None,
    revoke_sessions: bool = False,
    revoke_identity_keys: bool = False,
    keep_latest_n_for_peer: int | None = None,
) -> GuestEvictionPlan:
    """Centralized helper to revoke ``FederatedGuestGrant`` + guest ``ChannelKeyEnvelope`` rows.

    Sets ``cek_rotation_pending = True`` on every affected channel and returns a
    ``GuestEvictionPlan`` for post-commit LiveKit/WS eviction via
    ``execute_guest_eviction_post_commit``.
    """
    stmt = select(FederatedGuestGrant)
    if channel is not None:
        stmt = stmt.where(FederatedGuestGrant.channel_id == channel.id)
    if peer_domain is not None:
        stmt = stmt.where(FederatedGuestGrant.peer_domain == peer_domain.strip().lower())
    if user_id is not None:
        stmt = stmt.where(FederatedGuestGrant.user_id == user_id)
    stmt = stmt.order_by(FederatedGuestGrant.granted_at.asc())
    grants = list((await db.execute(stmt)).scalars().all())

    if exclude_peer_domains is not None:
        norm_excl = {d.strip().lower() for d in exclude_peer_domains}
        grants = [g for g in grants if g.peer_domain.lower() not in norm_excl]

    ch_map: dict[UUID, Channel] = {}
    if channel is not None:
        ch_map[channel.id] = channel
    else:
        grant_ch_ids = {g.channel_id for g in grants}
        if grant_ch_ids:
            ch_rows = (
                await db.execute(select(Channel).where(Channel.id.in_(grant_ch_ids)))
            ).scalars().all()
            ch_map = {c.id: c for c in ch_rows}

    if channel_types is not None:
        allowed_types = set(channel_types)
        grants = [
            g
            for g in grants
            if g.channel_id in ch_map and ch_map[g.channel_id].type in allowed_types
        ]

    if keep_latest_n_for_peer is not None:
        # Keep the earliest N distinct guest user_ids active; revoke excess users across grants.
        distinct_users: list[UUID] = []
        seen_u: set[UUID] = set()
        now = datetime.now(UTC)
        for g in grants:
            if ensure_utc(g.expires_at) <= now:
                continue
            if g.user_id not in seen_u:
                seen_u.add(g.user_id)
                distinct_users.append(g.user_id)
        keep_set = set(distinct_users[: max(0, keep_latest_n_for_peer)])
        grants = [g for g in grants if g.user_id not in keep_set]

    plan = GuestEvictionPlan()
    per_ch_users: dict[UUID, set[UUID]] = {}
    for g in grants:
        per_ch_users.setdefault(g.channel_id, set()).add(g.user_id)
        await db.delete(g)

    all_revoked_users: set[UUID] = set()
    for ch_id, uids in per_ch_users.items():
        all_revoked_users.update(uids)
        await _delete_guest_envelopes(db, channel_ids={ch_id}, user_ids=uids)
        ch_obj = ch_map.get(ch_id)
        if ch_obj is not None:
            ch_obj.cek_rotation_pending = True
            plan.affected_channels.append((ch_obj.id, int(ch_obj.current_key_epoch)))

    if revoke_sessions or revoke_identity_keys:
        target_users = set(all_revoked_users)
        if user_id is not None:
            target_users.add(user_id)
        elif peer_domain is not None:
            dom_users = (
                await db.execute(
                    select(User.id).where(
                        User.is_remote.is_(True),
                        User.home_domain == peer_domain.strip().lower(),
                    )
                )
            ).scalars().all()
            target_users.update(dom_users)
        elif channel is None and channel_types is None and exclude_peer_domains is None:
            all_remote = (
                await db.execute(select(User.id).where(User.is_remote.is_(True)))
            ).scalars().all()
            target_users.update(all_remote)

        now = datetime.now(UTC)
        if target_users:
            if revoke_sessions:
                from campfire_server.db.models import Session

                await db.execute(
                    update(Session)
                    .where(
                        Session.user_id.in_(target_users),
                        Session.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )
            if revoke_identity_keys:
                await db.execute(
                    update(UserIdentityKey)
                    .where(
                        UserIdentityKey.user_id.in_(target_users),
                        UserIdentityKey.revoked_at.is_(None),
                    )
                    .values(revoked_at=now)
                )
            all_revoked_users.update(target_users)

    plan.per_channel_users = per_ch_users
    plan.revoked_user_ids = sorted(all_revoked_users, key=str)
    return plan


async def execute_guest_eviction_post_commit(
    app_state: Any,
    plan: GuestEvictionPlan,
    *,
    reason: str,
    disconnect_users: bool = False,
    disconnect_domain: str | None = None,
    peer_suspended_event_domain: str | None = None,
    excluded_user_id: UUID | None = None,
) -> None:
    """Execute LiveKit eviction, room_state cleanup, WS revocation & CEK rotation broadcast."""
    from campfire_server.rooms.livekit_service import build_room_name
    from campfire_server.security.deps import invalidate_auth_cache

    room_state = getattr(app_state, "room_state", None)
    lk_service = getattr(app_state, "livekit_service", None)
    ws_hub = getattr(app_state, "ws_hub", None)

    for uid in plan.revoked_user_ids:
        invalidate_auth_cache(app_state, user_id=uid)

    booth_exits_by_channel: dict[UUID, list[dict[str, Any]]] = {}
    table_updates_by_channel: dict[UUID, list[dict[str, Any]]] = {}
    bard_updates_by_channel: dict[UUID, dict[str, Any]] = {}
    cowatch_updates_by_channel: dict[UUID, dict[str, Any]] = {}
    for ch_id, _ in plan.affected_channels:
        ch_users = plan.per_channel_users.get(ch_id, set())
        for uid in ch_users:
            if lk_service is not None:
                try:
                    await lk_service.remove_participant(build_room_name(ch_id), str(uid).lower())
                except Exception as exc:
                    logger.warning(
                        "failed removing revoked guest from LiveKit",
                        extra={"error": type(exc).__name__},
                    )
            if room_state is not None:
                leave_result = await room_state.mark_left(ch_id, uid)
                if leave_result.exited_booth is not None:
                    booth_exits_by_channel.setdefault(ch_id, []).append(leave_result.exited_booth)
                if leave_result.tables_updated:
                    table_updates_by_channel.setdefault(ch_id, []).extend(
                        leave_result.tables_updated
                    )
                if leave_result.bard_updated is not None:
                    bard_updates_by_channel[ch_id] = leave_result.bard_updated
                if leave_result.cowatch_updated is not None:
                    cowatch_updates_by_channel[ch_id] = leave_result.cowatch_updated
            if ws_hub is not None and not disconnect_users and disconnect_domain is None:
                if hasattr(ws_hub, "arevoke_guest_channel"):
                    await ws_hub.arevoke_guest_channel(uid, ch_id)
                else:
                    ws_hub.revoke_guest_channel(uid, ch_id)

    if ws_hub is not None:
        if disconnect_domain is not None:
            await ws_hub.disconnect_domain_guests(
                disconnect_domain,
                code=4403,
                reason=reason,
            )
        if disconnect_users:
            for uid in plan.revoked_user_ids:
                if hasattr(ws_hub, "aclear_guest_channels"):
                    await ws_hub.aclear_guest_channels(uid)
                else:
                    ws_hub.clear_guest_channels(uid)
                await ws_hub.disconnect_user(uid, code=4403, reason=reason)
        for ch_id, current_epoch in plan.affected_channels:
            if peer_suspended_event_domain is not None:
                await ws_hub.broadcast_channel(
                    ch_id,
                    None,
                    "peer_suspended",
                    {"channel_id": str(ch_id), "peer_domain": peer_suspended_event_domain},
                )
            for exited_booth in booth_exits_by_channel.get(ch_id, ()):
                await ws_hub.broadcast_channel(
                    ch_id,
                    None,
                    "booth_state_changed",
                    exited_booth,
                    exclude_user_id=excluded_user_id,
                )
            for table_summary in table_updates_by_channel.get(ch_id, ()):
                await ws_hub.broadcast_channel(
                    ch_id,
                    None,
                    "table_session_updated",
                    {
                        "channel_id": str(ch_id),
                        "table": table_summary,
                        "actor_user_id": str(excluded_user_id) if excluded_user_id else None,
                    },
                    exclude_user_id=excluded_user_id,
                )
            if ch_id in bard_updates_by_channel:
                await ws_hub.broadcast_channel(
                    ch_id,
                    None,
                    "bard_state_updated",
                    {
                        "channel_id": str(ch_id),
                        "bard": bard_updates_by_channel[ch_id],
                        "actor_user_id": str(excluded_user_id) if excluded_user_id else None,
                    },
                    exclude_user_id=excluded_user_id,
                )
            if ch_id in cowatch_updates_by_channel:
                await ws_hub.broadcast_channel(
                    ch_id,
                    None,
                    "cowatch_state_updated",
                    {
                        "channel_id": str(ch_id),
                        "cowatch": cowatch_updates_by_channel[ch_id],
                        "actor_user_id": str(excluded_user_id) if excluded_user_id else None,
                    },
                    exclude_user_id=excluded_user_id,
                )
            await ws_hub.broadcast_channel(
                ch_id,
                None,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": current_epoch,
                    "next_epoch": current_epoch + 1,
                    "reason": reason,
                    "excluded_user_id": str(excluded_user_id) if excluded_user_id else None,
                    "excluded_device_id": None,
                },
                exclude_user_id=excluded_user_id,
            )

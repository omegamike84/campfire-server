"""Phase 19 Constellation Supernode hubs, 1-hop voucher trust, failover & DM pair leases."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from collections import OrderedDict
from collections.abc import Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any, Final
from uuid import UUID, uuid4

from sqlalchemy import func, or_, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from campfire_server.config import Settings
from campfire_server.db.models import (
    FederatedDmLease,
    FederationConstellation,
    UserContactCard,
)
from campfire_server.federation.discovery import (
    build_and_sign_server_card,
    build_anonymous_telemetry_payload,
    has_url_query,
)
from campfire_server.federation.transport import (
    FederationTransportError,
)
from campfire_server.pqc import (
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    sign_locator_attestation,
    verify_constellation_mesh_roster,
    verify_constellation_voucher,
)
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import ensure_utc

logger = logging.getLogger("campfire_server.federation.constellation")

MAX_CONSTELLATION_HUBS: Final[int] = 5
CONSTELLATION_VOUCHER_HEADER: Final[str] = "X-Campfire-Constellation-Voucher"
VOUCHER_CACHED_HEADER: Final[str] = "X-Campfire-Voucher-Cached"
VOUCHER_V2_PREFIX: Final[str] = "cfv2."
MAX_VOUCHER_SESSION_TTL_SECONDS: Final[int] = 3600
INTRO_TOKEN_HEADER: Final[str] = "X-Campfire-Intro-Token"  # noqa: S105
MAX_VOUCHER_HEADER_BYTES: Final[int] = 16384
_HEX96_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")
_STANDARD_V1_VOUCHER_KEYS: Final[frozenset[str]] = frozenset(
    {
        "v",
        "issuer_nexus_id",
        "issuer_nexus_url",
        "domain",
        "community_id",
        "api_base_url",
        "server_sig_fingerprint_sha384",
        "issued_at",
        "expires_at",
    }
)


def is_community_id_target(target: str) -> bool:
    """Return True iff ``target`` is a canonical 96-hex SHA-384 community_id."""
    return bool(_HEX96_RE.fullmatch((target or "").strip().lower()))


def is_contact_card_intro_allowed(server_cfg: Any | None) -> bool:
    """Unified rule: Contact Card redemption is allowed when explicitly enabled
    OR when ``dm_federation_policy`` is ``constellation`` or ``open``."""
    if server_cfg is None or not bool(getattr(server_cfg, "federation_enabled", False)):
        return False
    policy = (getattr(server_cfg, "dm_federation_policy", None) or "peered_only").strip().lower()
    if policy == "local_only":
        return False
    return bool(getattr(server_cfg, "allow_contact_card_dms", False)) or policy in (
        "constellation",
        "open",
    )


def _b64u_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64u_decode(val: str, field_name: str = "value") -> bytes:
    if not isinstance(val, str) or not val or any(ch.isspace() for ch in val):
        raise ValueError(f"Invalid base64url {field_name}")
    # Reject invalid characters strictly before decoding.
    if not re.fullmatch(r"[A-Za-z0-9_-]+=*", val):
        raise ValueError(f"Invalid base64url characters in {field_name}")
    unpadded = val.rstrip("=")
    if len(unpadded) % 4 == 1:
        raise ValueError(f"Invalid base64url length in {field_name}")
    padded = unpadded + ("=" * ((4 - len(unpadded) % 4) % 4))
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except ValueError as exc:
        raise ValueError(f"Malformed base64url {field_name}: {exc}") from exc


def encode_constellation_voucher_v2(envelope: dict[str, Any]) -> str:
    """Pack a v1 ConstellationVoucher envelope into single-pass ``cfv2.`` wire form (< 4.8 KiB)."""
    if not isinstance(envelope, dict):
        raise ValueError("Voucher envelope must be an object")
    voucher = envelope.get("voucher")
    sig_b64 = envelope.get("signature")
    if not isinstance(voucher, dict) or voucher.get("v") != 1:
        raise ValueError("Voucher payload must be a v1 object")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise ValueError("Missing voucher signature")
    try:
        sig_bytes = base64.b64decode(sig_b64.strip(), validate=True)
    except ValueError as exc:
        raise ValueError(f"Invalid voucher signature base64: {exc}") from exc
    if len(sig_bytes) != HYBRID_SIG_LEN:
        raise ValueError(f"Invalid voucher signature length: {len(sig_bytes)}")

    domain = voucher.get("domain")
    issuer_url = voucher.get("issuer_nexus_url")
    api_base_url = voucher.get("api_base_url")
    issuer_id = voucher.get("issuer_nexus_id")
    server_fp = voucher.get("server_sig_fingerprint_sha384")
    community_id = voucher.get("community_id")
    issued_at = voucher.get("issued_at")
    expires_at = voucher.get("expires_at")

    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("Voucher domain must be non-empty")
    if not isinstance(issuer_url, str) or not issuer_url.strip():
        raise ValueError("Voucher issuer_nexus_url must be non-empty")
    if not isinstance(api_base_url, str) or not api_base_url.strip():
        raise ValueError("Voucher api_base_url must be non-empty")
    if not isinstance(issuer_id, str) or not _HEX96_RE.fullmatch(issuer_id.strip().lower()):
        raise ValueError("Invalid issuer_nexus_id")
    if not isinstance(server_fp, str) or not _HEX96_RE.fullmatch(server_fp.strip().lower()):
        raise ValueError("Invalid server_sig_fingerprint_sha384")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ValueError("issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ValueError("expires_at must be an integer")
    ttl = int(expires_at) - int(issued_at)
    if ttl <= 0:
        raise ValueError("expires_at must be greater than issued_at")

    norm_domain = domain.strip().lower()
    compact: dict[str, Any] = {
        "d": norm_domain,
        "i": _b64u_encode(bytes.fromhex(issuer_id.strip().lower())),
        "u": issuer_url.strip().rstrip("/"),
        "f": _b64u_encode(bytes.fromhex(server_fp.strip().lower())),
        "t": int(issued_at),
        "l": ttl,
    }
    norm_api = api_base_url.strip().rstrip("/")
    if norm_api != f"https://{norm_domain}":
        compact["a"] = norm_api
    if community_id is not None:
        if not isinstance(community_id, str) or not _HEX96_RE.fullmatch(
            community_id.strip().lower()
        ):
            raise ValueError("Invalid community_id")
        compact["c"] = _b64u_encode(bytes.fromhex(community_id.strip().lower()))
    extras = {k: v for k, v in voucher.items() if k not in _STANDARD_V1_VOUCHER_KEYS}
    if extras:
        compact["x"] = extras

    claims_bytes = json.dumps(
        compact, sort_keys=True, separators=(",", ":"), ensure_ascii=True
    ).encode("utf-8")
    return f"{VOUCHER_V2_PREFIX}{_b64u_encode(claims_bytes)}.{_b64u_encode(sig_bytes)}"


def decode_constellation_voucher_header(raw_header: str) -> dict[str, Any]:
    """Decode either compact ``cfv2.`` or legacy ``v1`` base64-JSON voucher header."""
    cleaned = (raw_header or "").strip()
    if not cleaned or len(cleaned) > MAX_VOUCHER_HEADER_BYTES:
        raise ValueError("Missing or oversized constellation voucher header")
    if cleaned.startswith(VOUCHER_V2_PREFIX):
        parts = cleaned.split(".")
        if len(parts) != 3 or parts[0] != "cfv2":
            raise ValueError("Malformed cfv2 constellation voucher format")
        claims_bytes = _b64u_decode(parts[1], "claims")
        sig_bytes = _b64u_decode(parts[2], "signature")
        if len(sig_bytes) != HYBRID_SIG_LEN:
            raise ValueError(f"Invalid cfv2 voucher signature length: {len(sig_bytes)}")
        try:
            claims = json.loads(claims_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise ValueError(f"Malformed cfv2 voucher claims JSON: {exc}") from exc
        if not isinstance(claims, dict):
            raise ValueError("cfv2 voucher claims must be an object")
        domain = claims.get("d")
        issuer_url = claims.get("u")
        issuer_id_raw = claims.get("i")
        server_fp_raw = claims.get("f")
        issued_at = claims.get("t")
        ttl = claims.get("l")
        if not isinstance(domain, str) or not domain.strip():
            raise ValueError("cfv2 voucher domain missing")
        if not isinstance(issuer_url, str) or not issuer_url.strip():
            raise ValueError("cfv2 voucher issuer_nexus_url missing")
        if not isinstance(issued_at, int) or isinstance(issued_at, bool):
            raise ValueError("cfv2 voucher issued_at must be an integer")
        if not isinstance(ttl, int) or isinstance(ttl, bool) or ttl <= 0:
            raise ValueError("cfv2 voucher ttl must be a positive integer")
        issuer_id_bytes = _b64u_decode(str(issuer_id_raw or ""), "issuer_nexus_id")
        server_fp_bytes = _b64u_decode(
            str(server_fp_raw or ""), "server_sig_fingerprint_sha384"
        )
        if len(issuer_id_bytes) != 48:
            raise ValueError("cfv2 voucher issuer_nexus_id must be 48 bytes")
        if len(server_fp_bytes) != 48:
            raise ValueError("cfv2 voucher server_sig_fingerprint_sha384 must be 48 bytes")
        community_id: str | None = None
        if claims.get("c") is not None:
            cid_bytes = _b64u_decode(str(claims["c"]), "community_id")
            if len(cid_bytes) != 48:
                raise ValueError("cfv2 voucher community_id must be 48 bytes")
            community_id = cid_bytes.hex()
        api_base_url = claims.get("a", f"https://{domain}")
        if not isinstance(api_base_url, str) or not api_base_url.strip():
            raise ValueError("cfv2 voucher api_base_url must be a non-empty string")
        voucher: dict[str, Any] = {
            "v": 1,
            "issuer_nexus_id": issuer_id_bytes.hex(),
            "issuer_nexus_url": issuer_url,
            "domain": domain,
            "community_id": community_id,
            "api_base_url": api_base_url,
            "server_sig_fingerprint_sha384": server_fp_bytes.hex(),
            "issued_at": issued_at,
            "expires_at": issued_at + ttl,
        }
        extras = claims.get("x")
        if extras is not None:
            if not isinstance(extras, dict):
                raise ValueError("cfv2 voucher extras must be an object")
            for k, v in extras.items():
                if k not in voucher:
                    voucher[k] = v
        return {
            "voucher": voucher,
            "signature": base64.b64encode(sig_bytes).decode("ascii"),
        }

    # Legacy v1 standard base64 JSON envelope.
    try:
        envelope = json.loads(base64.b64decode(cleaned, validate=True).decode("utf-8"))
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise ValueError(f"Malformed constellation voucher encoding: {exc}") from exc
    if not isinstance(envelope, dict) or not isinstance(envelope.get("voucher"), dict):
        raise ValueError("Malformed constellation voucher envelope")
    return envelope


@dataclass(frozen=True, slots=True)
class VerifiedConstellationSession:
    """Cached verified inbound Constellation voucher session keyed by ``(origin, key_id)``."""

    origin_domain: str
    key_id: str
    issuer_nexus_id: str
    api_base_url: str | None
    expires_at: int
    domain_first_seen_at: int | None = None
    admission_tier: str | None = None


class ConstellationVoucherSessionCache:
    """Bounded LRU cache of verified inbound Constellation voucher sessions."""

    def __init__(
        self,
        *,
        max_entries: int = 4096,
        max_ttl_seconds: int = MAX_VOUCHER_SESSION_TTL_SECONDS,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._max_ttl_seconds = max(1, int(max_ttl_seconds))
        self._entries: OrderedDict[tuple[str, str], VerifiedConstellationSession] = OrderedDict()

    def get(
        self,
        origin_domain: str,
        key_id: str,
        *,
        now: int | None = None,
    ) -> VerifiedConstellationSession | None:
        ts = int(time.time()) if now is None else int(now)
        key = (origin_domain.strip().lower(), key_id.strip().lower())
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.expires_at <= ts:
            self._entries.pop(key, None)
            return None
        self._entries.move_to_end(key)
        return entry

    def put(
        self,
        origin_domain: str,
        key_id: str,
        *,
        issuer_nexus_id: str,
        api_base_url: str | None,
        voucher_expires_at: int,
        domain_first_seen_at: int | None = None,
        admission_tier: str | None = None,
        now: int | None = None,
    ) -> VerifiedConstellationSession | None:
        ts = int(time.time()) if now is None else int(now)
        exp = min(int(voucher_expires_at), ts + self._max_ttl_seconds)
        if exp <= ts:
            return None
        norm_origin = origin_domain.strip().lower()
        norm_key = key_id.strip().lower()
        key = (norm_origin, norm_key)
        entry = VerifiedConstellationSession(
            origin_domain=norm_origin,
            key_id=norm_key,
            issuer_nexus_id=issuer_nexus_id.strip().lower(),
            api_base_url=api_base_url,
            expires_at=exp,
            domain_first_seen_at=domain_first_seen_at,
            admission_tier=admission_tier,
        )
        self._entries.pop(key, None)
        while len(self._entries) >= self._max_entries:
            self._entries.popitem(last=False)
        self._entries[key] = entry
        return entry

    def invalidate_domain(self, origin_domain: str) -> int:
        norm = origin_domain.strip().lower()
        to_drop = [k for k in self._entries if k[0] == norm]
        for k in to_drop:
            self._entries.pop(k, None)
        return len(to_drop)

    def invalidate_issuer(self, issuer_nexus_id: str) -> int:
        norm = issuer_nexus_id.strip().lower()
        to_drop = [k for k, v in self._entries.items() if v.issuer_nexus_id == norm]
        for k in to_drop:
            self._entries.pop(k, None)
        return len(to_drop)

    def clear(self) -> None:
        self._entries.clear()


class OutboundVoucherSessionCache:
    """Bounded LRU cache tracking remote peer ``X-Campfire-Voucher-Cached`` expiry windows."""

    def __init__(
        self,
        *,
        max_entries: int = 4096,
        refresh_margin_seconds: int = 30,
        max_ttl_seconds: int = MAX_VOUCHER_SESSION_TTL_SECONDS,
    ) -> None:
        self._max_entries = max(1, int(max_entries))
        self._refresh_margin_seconds = max(0, int(refresh_margin_seconds))
        self._max_ttl_seconds = max(1, int(max_ttl_seconds))
        self._entries: OrderedDict[str, int] = OrderedDict()

    def is_active(self, target_domain: str, *, now: int | None = None) -> bool:
        ts = int(time.time()) if now is None else int(now)
        key = target_domain.strip().lower().rstrip(".")
        exp = self._entries.get(key)
        if exp is None:
            return False
        if exp <= ts + self._refresh_margin_seconds:
            self._entries.pop(key, None)
            return False
        self._entries.move_to_end(key)
        return True

    def record(self, target_domain: str, expires_at: int, *, now: int | None = None) -> None:
        ts = int(time.time()) if now is None else int(now)
        exp = min(int(expires_at), ts + self._max_ttl_seconds)
        if exp <= ts:
            return
        key = target_domain.strip().lower().rstrip(".")
        self._entries.pop(key, None)
        while len(self._entries) >= self._max_entries:
            self._entries.popitem(last=False)
        self._entries[key] = exp

    def invalidate(self, target_domain: str) -> None:
        key = target_domain.strip().lower().rstrip(".")
        self._entries.pop(key, None)

    def clear(self) -> None:
        self._entries.clear()


def get_inbound_voucher_session_cache(app_state: Any) -> ConstellationVoucherSessionCache:
    cache = getattr(app_state, "inbound_voucher_sessions", None)
    if cache is None:
        cache = ConstellationVoucherSessionCache()
        app_state.inbound_voucher_sessions = cache
    return cache


def get_outbound_voucher_session_cache(app_state: Any) -> OutboundVoucherSessionCache:
    cache = getattr(app_state, "outbound_voucher_sessions", None)
    if cache is None:
        cache = OutboundVoucherSessionCache()
        app_state.outbound_voucher_sessions = cache
    return cache


def invalidate_voucher_sessions(
    app_state: Any,
    *,
    domain: str | None = None,
    issuer_nexus_id: str | None = None,
    clear_all: bool = False,
) -> None:
    """Invalidate inbound and/or outbound voucher session caches on revocation events."""
    if app_state is None:
        return
    inbound = getattr(app_state, "inbound_voucher_sessions", None)
    outbound = getattr(app_state, "outbound_voucher_sessions", None)
    if clear_all:
        if inbound is not None:
            inbound.clear()
        if outbound is not None:
            outbound.clear()
        return
    if domain:
        if inbound is not None:
            inbound.invalidate_domain(domain)
        if outbound is not None:
            outbound.invalidate(domain)
    if issuer_nexus_id and inbound is not None:
        inbound.invalidate_issuer(issuer_nexus_id)


async def is_constellation_issuer_trusted(
    db: AsyncSession,
    issuer_nexus_id: str,
    *,
    now: int | None = None,
) -> bool:
    """Check whether ``issuer_nexus_id`` is currently pinned (Hop 0) or 1-hop endorsed."""
    norm_id = (issuer_nexus_id or "").strip().lower()
    if not norm_id or not _HEX96_RE.fullmatch(norm_id):
        return False
    ts = int(time.time()) if now is None else int(now)
    hubs = (
        await db.execute(
            select(FederationConstellation).where(
                FederationConstellation.enable_constellation_dms.is_(True)
            )
        )
    ).scalars().all()
    for hub in hubs:
        if hub.nexus_id and hub.pinned_nexus_sig_pub and hmac.compare_digest(
            hub.nexus_id.lower(), norm_id
        ):
            return True
        if not bool(getattr(hub, "trust_hop1_vouchers", True)):
            continue
        for peer in hub.endorsed_mesh_peers_json or []:
            if not isinstance(peer, dict):
                continue
            r_exp = peer.get("roster_expires_at")
            if isinstance(r_exp, int) and not isinstance(r_exp, bool) and r_exp < ts:
                continue
            pid = str(peer.get("nexus_id") or "").strip().lower()
            if pid and hmac.compare_digest(pid, norm_id):
                return True
    return False


def validate_nexus_hub_url(raw_url: str, cfg: Settings) -> str:
    """SSRF-validate a Nexus hub URL and forbid query strings."""
    cleaned = (raw_url or "").strip()
    if not cleaned:
        raise ValueError("nexus_url must be non-empty")
    normalized, _ = validate_and_resolve_federation_url(
        cleaned,
        allowlist=cfg.federation_allowlist_hosts,
        resolve_dns=False,
    )
    if has_url_query(cleaned, normalized):
        raise ValueError("nexus_url must not contain a query string")
    return normalized.rstrip("/")


def _hash_intro_token(token: str) -> str:
    """Compute canonical lowercase hex SHA-384 digest matching portals_party.hash_intro_token."""
    return hashlib.sha384(token.strip().encode("utf-8")).hexdigest().lower()


def _parse_voucher_exp_dt(voucher: dict[str, Any]) -> datetime | None:
    exp = voucher.get("expires_at")
    if isinstance(exp, int) and not isinstance(exp, bool):
        return datetime.fromtimestamp(exp, tz=UTC)
    return None


async def bootstrap_hub_identity(
    app_state: Any,
    hub: FederationConstellation,
    *,
    now: int | None = None,
) -> bool:
    """Fetch GET /api/v1/nexus/info, TOFU-pin nexus_id/pubkey, and verify mesh roster."""
    from campfire_server.federation.service import get_federation_client

    cfg: Settings = app_state.settings
    client = get_federation_client(app_state)
    ts = int(time.time()) if now is None else int(now)
    url = hub.nexus_url.rstrip("/")
    try:
        resp = await client.request(
            "GET",
            f"{url}/api/v1/nexus/info",
            headers={"Accept": "application/json"},
            allowlist=cfg.federation_allowlist_hosts,
        )
        if resp.status_code != 200:
            hub.last_error = f"info_http_{resp.status_code}"
            return False
        info = json.loads(resp.content.decode("utf-8"))
        pub_b64 = str(info.get("nexus_sig_public_key") or "").strip()
        pub_bytes = base64.b64decode(pub_b64, validate=True)
        if len(pub_bytes) != HYBRID_SIG_PUB_LEN:
            raise ValueError("Invalid nexus_sig_public_key length")
        nid = hashlib.sha384(pub_bytes).hexdigest()
        claimed_id = str(info.get("nexus_id") or "").strip().lower()
        if claimed_id and claimed_id != nid:
            raise ValueError("nexus_id does not match nexus_sig_public_key")
        if hub.nexus_id is not None and not hmac.compare_digest(hub.nexus_id, nid):
            hub.last_error = "nexus_key_mismatch"
            return False
        hub.nexus_id = nid
        hub.pinned_nexus_sig_pub = pub_bytes
        roster_env = info.get("mesh_roster")
        if isinstance(roster_env, dict):
            roster = await asyncio.to_thread(
                verify_constellation_mesh_roster, roster_env, pub_bytes, now=ts
            )
            r_exp = int(roster.get("expires_at") or (ts + 7 * 86400))
            hub.endorsed_mesh_peers_json = [
                {**dict(p), "roster_expires_at": r_exp}
                for p in (roster.get("peers") or [])
                if isinstance(p, dict)
            ]
        hub.last_error = None
        return True
    except (FederationTransportError, ValueError, KeyError, TypeError) as exc:
        logger.warning(
            "constellation hub bootstrap failed",
            extra={"nexus_url": hub.nexus_url, "error": type(exc).__name__},
        )
        hub.last_error = f"bootstrap_failed:{type(exc).__name__}"
        return False


async def _checkin_against_target(
    app_state: Any,
    db_factory: async_sessionmaker[AsyncSession],
    *,
    target_url: str,
    target_nexus_id: str,
    target_sig_pub: bytes,
    list_publicly: bool,
    enable_constellation_dms: bool,
    send_telemetry: bool,
    now: int,
    invite_token: str | None = None,
) -> tuple[str, dict[str, Any] | None, list[dict[str, Any]] | None, str | None]:
    """Perform check-in (+ optional telemetry) against a single Nexus node.

    Returns ``(outcome, verified_voucher_env, endorsed_peers, error)`` where
    ``outcome`` is one of ``"ok" | "pending_review" | "delisted" | "failed"``.
    """
    from campfire_server.federation.service import get_federation_client

    cfg: Settings = app_state.settings
    client = get_federation_client(app_state)
    base_url = target_url.rstrip("/")

    if list_publicly or enable_constellation_dms:
        async with db_factory() as db:
            envelope = await build_and_sign_server_card(app_state, db)
        body: dict[str, Any] = {
            "card": envelope["card"],
            "signature": envelope["signature"],
            "list_publicly": bool(list_publicly),
            "allow_constellation_dms": bool(enable_constellation_dms),
        }
        if invite_token and invite_token.strip():
            body["invite_token"] = invite_token.strip()
        if enable_constellation_dms and getattr(app_state, "server_identity", None) is not None:
            sid = app_state.server_identity
            att_exp = now + 21600
            body["locator_attestation"] = sign_locator_attestation(
                server_priv=sid.private_key,
                server_sig_pub=sid.public_key,
                domain=cfg.home_domain,
                community_id=envelope["card"].get("community_id"),
                api_base_url=str(envelope["card"].get("api_base_url") or ""),
                issued_at=now,
                expires_at=att_exp,
            )
        try:
            resp = await client.request(
                "POST",
                f"{base_url}/api/v1/nexus/checkin",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                content=json.dumps(body, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                allowlist=cfg.federation_allowlist_hosts,
            )
        except FederationTransportError as exc:
            return "failed", None, None, f"checkin_transport:{str(exc)[:160]}"

        if resp.status_code == 403:
            # Never fail over on a ban/delist tombstone (only actual delist, not config 403s).
            detail_low = ""
            try:
                err_obj = json.loads((resp.content or b"{}").decode("utf-8"))
                if isinstance(err_obj, dict):
                    detail_low = str(err_obj.get("detail") or "").lower()
            except (UnicodeDecodeError, json.JSONDecodeError):
                detail_low = ""
            if "delisted" in detail_low:
                return "delisted", None, None, "domain_delisted"
            return "failed", None, None, f"checkin_http_403:{detail_low[:100] or 'forbidden'}"
        if resp.status_code >= 500 or resp.status_code in (408, 429):
            return "failed", None, None, f"checkin_http_{resp.status_code}"
        if resp.status_code != 200:
            return "failed", None, None, f"checkin_http_{resp.status_code}"

        try:
            data = json.loads(resp.content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            return "failed", None, None, f"checkin_bad_json:{exc}"

        if isinstance(data, dict) and data.get("status") == "pending_review":
            return "pending_review", None, None, "pending_review"

        voucher_env = data.get("voucher")
        if enable_constellation_dms:
            if not isinstance(voucher_env, dict):
                return "failed", None, None, "missing_voucher"
            try:
                v_payload = verify_constellation_voucher(voucher_env, target_sig_pub, now=now)
                if v_payload["issuer_nexus_id"] != target_nexus_id:
                    raise ValueError("voucher issuer mismatch")
                if v_payload["domain"].strip().lower() != cfg.home_domain.strip().lower():
                    raise ValueError("voucher domain mismatch")
            except ValueError as exc:
                return "failed", None, None, f"invalid_voucher:{str(exc)[:140]}"
        else:
            voucher_env = None

        endorsed: list[dict[str, Any]] | None = None
        roster_env = data.get("mesh_roster")
        if isinstance(roster_env, dict):
            try:
                roster = verify_constellation_mesh_roster(roster_env, target_sig_pub, now=now)
                r_exp = int(roster.get("expires_at") or (now + 7 * 86400))
                endorsed = [
                    {**dict(p), "roster_expires_at": r_exp}
                    for p in (roster.get("peers") or [])
                    if isinstance(p, dict)
                ]
            except ValueError:
                endorsed = None
    else:
        voucher_env = None
        endorsed = None

    if send_telemetry:
        async with db_factory() as db:
            telem = await build_anonymous_telemetry_payload(db, cfg)
        try:
            t_resp = await client.request(
                "POST",
                f"{base_url}/api/v1/nexus/telemetry",
                headers={"Content-Type": "application/json", "Accept": "application/json"},
                content=json.dumps(telem, sort_keys=True, separators=(",", ":")).encode("utf-8"),
                allowlist=cfg.federation_allowlist_hosts,
            )
            if t_resp.status_code >= 500:
                return "failed", voucher_env, endorsed, f"telemetry_http_{t_resp.status_code}"
        except FederationTransportError as exc:
            if not (list_publicly or enable_constellation_dms):
                return "failed", None, None, f"telemetry_transport:{str(exc)[:160]}"

    return "ok", voucher_env, endorsed, None


async def sync_constellation_hubs(
    app_state: Any,
    db_factory: async_sessionmaker[AsyncSession],
    *,
    now: int | None = None,
    jitter_fn: Callable[[], float] | None = None,
    invite_tokens_by_hub_id: dict[UUID, str] | None = None,
) -> dict[str, Any]:
    """Sync all enabled Constellation hubs with jittered failover & primary failback."""
    ts = int(time.time()) if now is None else int(now)
    now_dt = datetime.fromtimestamp(ts, tz=UTC)
    summary: dict[str, Any] = {
        "synced": 0,
        "failed_over": 0,
        "failed_back": 0,
        "delisted": 0,
        "errors": [],
    }
    async with db_factory() as db:
        hub_ids = list(
            (
                await db.execute(
                    select(FederationConstellation.id)
                    .where(
                        or_(
                            FederationConstellation.send_telemetry.is_(True),
                            FederationConstellation.list_publicly.is_(True),
                            FederationConstellation.enable_constellation_dms.is_(True),
                        )
                    )
                    .order_by(FederationConstellation.created_at.asc())
                )
            )
            .scalars()
            .all()
        )

    for hub_id in hub_ids:
        async with db_factory() as db:
            hub = await db.get(FederationConstellation, hub_id)
            if hub is None:
                continue
            was_on_failover = bool(hub.active_failover_url)

            # Ensure primary identity is pinned if not yet bootstrapped.
            if hub.pinned_nexus_sig_pub is None or hub.nexus_id is None:
                ok_boot = await bootstrap_hub_identity(app_state, hub, now=ts)
                await db.commit()
                from campfire_server.info_cache import invalidate_info_cache

                invalidate_info_cache(app_state)
                if not ok_boot and not hub.endorsed_mesh_peers_json:
                    summary["errors"].append(f"{hub.nexus_url}:{hub.last_error}")
                    continue

            primary_url = hub.nexus_url
            primary_id = hub.nexus_id
            primary_pub = bytes(hub.pinned_nexus_sig_pub) if hub.pinned_nexus_sig_pub else None
            endorsed_snapshot = list(hub.endorsed_mesh_peers_json or [])
            list_pub = bool(hub.list_publicly)
            enable_dms = bool(hub.enable_constellation_dms)
            send_tel = bool(hub.send_telemetry)

        # Always try primary first (provides automatic failback when primary recovers).
        primary_outcome = "failed"
        v_env: dict[str, Any] | None = None
        new_peers: list[dict[str, Any]] | None = None
        p_err: str | None = "no_primary_key"
        one_shot_invite = (
            invite_tokens_by_hub_id.get(hub_id) if invite_tokens_by_hub_id else None
        )
        if primary_id and primary_pub:
            primary_outcome, v_env, new_peers, p_err = await _checkin_against_target(
                app_state,
                db_factory,
                target_url=primary_url,
                target_nexus_id=primary_id,
                target_sig_pub=primary_pub,
                list_publicly=list_pub,
                enable_constellation_dms=enable_dms,
                send_telemetry=send_tel,
                now=ts,
                invite_token=one_shot_invite,
            )

        if primary_outcome == "ok":
            async with db_factory() as db:
                hub = await db.get(FederationConstellation, hub_id)
                if hub is not None:
                    if new_peers is not None:
                        hub.endorsed_mesh_peers_json = new_peers
                    if not enable_dms:
                        hub.cached_voucher_json = None
                        hub.voucher_expires_at = None
                    elif v_env is not None:
                        hub.cached_voucher_json = v_env
                        hub.voucher_expires_at = _parse_voucher_exp_dt(v_env["voucher"])
                    hub.active_failover_url = None
                    hub.active_failover_nexus_id = None
                    hub.last_synced_at = now_dt
                    hub.last_error = None
                    await db.commit()
                from campfire_server.info_cache import invalidate_info_cache

                invalidate_info_cache(app_state)
            summary["synced"] += 1
            if was_on_failover:
                summary["failed_back"] += 1
            continue

        if primary_outcome == "pending_review":
            async with db_factory() as db:
                hub = await db.get(FederationConstellation, hub_id)
                if hub is not None:
                    hub.last_error = "pending_review"
                    hub.cached_voucher_json = None
                    hub.voucher_expires_at = None
                    await db.commit()
                from campfire_server.info_cache import invalidate_info_cache

                invalidate_info_cache(app_state)
            summary["errors"].append(f"{primary_url}:pending_review")
            continue

        if primary_outcome == "delisted":
            # Respect ban tombstones: never fail over across peers to dodge a ban.
            async with db_factory() as db:
                hub = await db.get(FederationConstellation, hub_id)
                if hub is not None:
                    hub.last_error = "domain_delisted"
                    hub.cached_voucher_json = None
                    hub.voucher_expires_at = None
                    await db.commit()
                from campfire_server.info_cache import invalidate_info_cache

                invalidate_info_cache(app_state)
            summary["delisted"] += 1
            summary["errors"].append(f"{primary_url}:domain_delisted")
            invalidate_voucher_sessions(app_state, clear_all=True)
            continue

        # Primary failed (transport/timeout/5xx): jittered failover to accept_failover siblings.
        delay = (
            jitter_fn()
            if jitter_fn is not None
            else (50 + secrets.randbelow(201)) / 1000.0
        )
        if delay > 0:
            await asyncio.sleep(delay)

        failover_ok = False
        failover_delisted = False
        failover_url_used: str | None = None
        failover_id_used: str | None = None
        failover_voucher: dict[str, Any] | None = None
        failover_err: str | None = p_err
        cfg: Settings = app_state.settings

        for peer in endorsed_snapshot:
            if not isinstance(peer, dict) or not peer.get("accept_failover"):
                continue
            r_exp = peer.get("roster_expires_at")
            if isinstance(r_exp, int) and not isinstance(r_exp, bool) and r_exp < ts:
                continue
            try:
                peer_url = validate_nexus_hub_url(str(peer.get("url") or ""), cfg)
                peer_id = str(peer.get("nexus_id") or "").strip().lower()
                peer_pub = base64.b64decode(str(peer.get("nexus_sig_pub") or ""), validate=True)
                if len(peer_pub) != HYBRID_SIG_PUB_LEN:
                    continue
                if hashlib.sha384(peer_pub).hexdigest() != peer_id:
                    continue
            except (ValueError, SsrfValidationError):
                continue

            outcome, fv_env, _, err = await _checkin_against_target(
                app_state,
                db_factory,
                target_url=peer_url,
                target_nexus_id=peer_id,
                target_sig_pub=peer_pub,
                list_publicly=list_pub,
                enable_constellation_dms=enable_dms,
                send_telemetry=send_tel,
                now=ts,
            )
            if outcome == "ok":
                failover_ok = True
                failover_url_used = peer_url
                failover_id_used = peer_id
                failover_voucher = fv_env
                break
            if outcome == "delisted":
                failover_delisted = True
                failover_err = "domain_delisted"
                break
            failover_err = err or failover_err

        async with db_factory() as db:
            hub = await db.get(FederationConstellation, hub_id)
            if hub is not None:
                if failover_ok:
                    hub.active_failover_url = failover_url_used
                    hub.active_failover_nexus_id = failover_id_used
                    if failover_voucher is not None:
                        hub.cached_voucher_json = failover_voucher
                        hub.voucher_expires_at = _parse_voucher_exp_dt(failover_voucher["voucher"])
                    hub.last_synced_at = now_dt
                    hub.last_error = f"failover:{p_err}"[:250]
                    summary["failed_over"] += 1
                    summary["synced"] += 1
                elif failover_delisted:
                    hub.last_error = "domain_delisted"
                    hub.cached_voucher_json = None
                    hub.voucher_expires_at = None
                    summary["delisted"] += 1
                    summary["errors"].append(f"{primary_url}:domain_delisted")
                    invalidate_voucher_sessions(app_state, clear_all=True)
                else:
                    hub.last_error = str(failover_err or p_err or "sync_failed")[:250]
                    summary["errors"].append(f"{primary_url}:{hub.last_error}")
                await db.commit()
                from campfire_server.info_cache import invalidate_info_cache

                invalidate_info_cache(app_state)

    return summary


async def has_enabled_constellation_hub(db: AsyncSession) -> bool:
    """Return True if at least one hub has ``enable_constellation_dms=True``."""
    count = (
        await db.execute(
            select(func.count())
            .select_from(FederationConstellation)
            .where(FederationConstellation.enable_constellation_dms.is_(True))
        )
    ).scalar_one()
    return int(count) > 0


async def get_advertised_constellation_nexus_ids(
    db: AsyncSession,
    *,
    now: int | None = None,
) -> list[str]:
    """Return sorted unique pinned + unexpired 1-hop endorsed nexus_ids (capped at 32)."""
    ts = int(time.time()) if now is None else int(now)
    hubs = (
        await db.execute(
            select(FederationConstellation)
            .where(FederationConstellation.enable_constellation_dms.is_(True))
            .order_by(FederationConstellation.created_at.asc())
        )
    ).scalars().all()
    ids: set[str] = set()
    for hub in hubs:
        if hub.nexus_id:
            ids.add(hub.nexus_id.strip().lower())
        if not bool(getattr(hub, "trust_hop1_vouchers", True)):
            continue
        for peer in hub.endorsed_mesh_peers_json or []:
            if not isinstance(peer, dict):
                continue
            r_exp = peer.get("roster_expires_at")
            if isinstance(r_exp, int) and not isinstance(r_exp, bool) and r_exp < ts:
                continue
            pid = str(peer.get("nexus_id") or "").strip().lower()
            if pid:
                ids.add(pid)
    return sorted(ids)[:32]


async def get_outbound_constellation_voucher_header(
    db: AsyncSession,
    *,
    preferred_nexus_ids: set[str] | None = None,
    now: int | None = None,
) -> str | None:
    """Return compact base64-encoded cached ConstellationVoucher header value if fresh.

    When ``preferred_nexus_ids`` is supplied (e.g. advertised by peer ``/api/v1/info`` or
    ``/.well-known/campfire-server``), selects an intersecting hub voucher in 1 RTT.
    """
    ts = int(time.time()) if now is None else int(now)
    now_dt = datetime.fromtimestamp(ts, tz=UTC)
    hubs = (
        await db.execute(
            select(FederationConstellation)
            .where(
                FederationConstellation.enable_constellation_dms.is_(True),
                FederationConstellation.cached_voucher_json.is_not(None),
            )
            .order_by(FederationConstellation.created_at.asc())
        )
    ).scalars().all()
    pref = {p.strip().lower() for p in preferred_nexus_ids if p} if preferred_nexus_ids else set()
    fresh_candidates: list[tuple[str, str]] = []
    for hub in hubs:
        exp = ensure_utc(hub.voucher_expires_at) if hub.voucher_expires_at else None
        if exp is not None and exp <= now_dt:
            continue
        try:
            encoded = encode_constellation_voucher_v2(hub.cached_voucher_json)
        except ValueError:
            continue
        if len(encoded) > MAX_VOUCHER_HEADER_BYTES:
            continue
        voucher_issuer = ""
        if isinstance(hub.cached_voucher_json, dict) and isinstance(
            hub.cached_voucher_json.get("voucher"), dict
        ):
            voucher_issuer = str(
                hub.cached_voucher_json["voucher"].get("issuer_nexus_id") or ""
            ).strip().lower()
        issuer_id = voucher_issuer or (hub.nexus_id or "").strip().lower()
        fresh_candidates.append((issuer_id, encoded))
    if pref:
        for issuer_id, encoded in fresh_candidates:
            if issuer_id in pref:
                return encoded
    return fresh_candidates[0][1] if fresh_candidates else None


async def verify_inbound_constellation_voucher(
    db: AsyncSession,
    raw_header: str,
    *,
    origin_domain: str,
    expected_key_id: str,
    now: int | None = None,
) -> dict[str, Any]:
    """Verify an inbound X-Campfire-Constellation-Voucher with strict 1-hop trust."""
    envelope = decode_constellation_voucher_header(raw_header)

    issuer_id = str(envelope["voucher"].get("issuer_nexus_id") or "").strip().lower()
    if not issuer_id:
        raise ValueError("Missing voucher issuer_nexus_id")

    hubs = (
        await db.execute(
            select(FederationConstellation).where(
                FederationConstellation.enable_constellation_dms.is_(True)
            )
        )
    ).scalars().all()

    ts = int(time.time()) if now is None else int(now)
    issuer_pub: bytes | None = None
    for hub in hubs:
        # Hop 0: directly pinned hub.
        if hub.nexus_id and hub.pinned_nexus_sig_pub and hmac.compare_digest(
            hub.nexus_id.lower(), issuer_id
        ):
            issuer_pub = bytes(hub.pinned_nexus_sig_pub)
            break
        # Strict Hop 1: peer directly endorsed in this pinned hub's signed roster (unexpired).
        if not bool(getattr(hub, "trust_hop1_vouchers", True)):
            continue
        for peer in hub.endorsed_mesh_peers_json or []:
            if not isinstance(peer, dict):
                continue
            r_exp = peer.get("roster_expires_at")
            if isinstance(r_exp, int) and not isinstance(r_exp, bool) and r_exp < ts:
                continue
            pid = str(peer.get("nexus_id") or "").strip().lower()
            if pid and hmac.compare_digest(pid, issuer_id):
                try:
                    raw_pub = base64.b64decode(str(peer.get("nexus_sig_pub") or ""), validate=True)
                except ValueError:
                    continue
                if len(raw_pub) == HYBRID_SIG_PUB_LEN and hmac.compare_digest(
                    hashlib.sha384(raw_pub).hexdigest(), pid
                ):
                    issuer_pub = raw_pub
                    break
        if issuer_pub is not None:
            break

    if issuer_pub is None:
        raise ValueError("Voucher issuer is neither pinned nor 1-hop endorsed")

    voucher = await asyncio.to_thread(
        verify_constellation_voucher, envelope, issuer_pub, now=ts
    )
    if voucher["domain"].strip().lower() != origin_domain.strip().lower():
        raise ValueError("Voucher domain does not match X-Campfire-Origin-Domain")
    if not hmac.compare_digest(
        voucher["server_sig_fingerprint_sha384"].lower(), expected_key_id.lower()
    ):
        raise ValueError("Voucher fingerprint does not match S2S key ID")
    return voucher


async def resolve_domain_via_constellations(
    app_state: Any,
    db: AsyncSession,
    target_domain: str,
) -> str | None:
    """Resolve an unpeered server's api_base_url via enabled Constellation hubs."""
    from campfire_server.federation.service import get_federation_client

    cfg: Settings = app_state.settings
    client = get_federation_client(app_state)
    norm_domain = target_domain.strip().lower().rstrip(".")
    is_cid = is_community_id_target(norm_domain)
    hubs = (
        await db.execute(
            select(FederationConstellation)
            .where(FederationConstellation.enable_constellation_dms.is_(True))
            .order_by(FederationConstellation.created_at.asc())
        )
    ).scalars().all()
    for hub in hubs:
        from urllib.parse import quote, urlsplit

        base_url = (hub.active_failover_url or hub.nexus_url).rstrip("/")
        try:
            resp = await client.request(
                "GET",
                f"{base_url}/api/v1/nexus/resolve/{quote(norm_domain, safe='')}",
                headers={"Accept": "application/json"},
                allowlist=cfg.federation_allowlist_hosts,
            )
            if resp.status_code != 200:
                continue
            data = json.loads(resp.content.decode("utf-8"))
            api_url = str(data.get("api_base_url") or "").strip()
            if not api_url:
                continue
            safe_url = validate_nexus_hub_url(api_url, cfg)
            if is_cid:
                returned_cid = data.get("community_id")
                if returned_cid is not None and str(returned_cid).strip().lower() != norm_domain:
                    continue
                return safe_url
            api_host = (urlsplit(safe_url).hostname or "").strip().lower().rstrip(".")
            if api_host != norm_domain and not api_host.endswith(f".{norm_domain}"):
                continue
            return safe_url
        except (FederationTransportError, ValueError, SsrfValidationError, json.JSONDecodeError):
            continue
    return None


# ---------------------------------------------------------------------------
# Zero-Supernode PQ Contact Card Pair Leases
# ---------------------------------------------------------------------------


async def has_any_active_lease_for_domain(
    db: AsyncSession,
    peer_domain: str,
) -> bool:
    now_dt = datetime.now(UTC)
    norm = peer_domain.strip().lower()
    row = (
        await db.execute(
            select(FederatedDmLease.id)
            .where(
                FederatedDmLease.peer_domain == norm,
                or_(
                    FederatedDmLease.expires_at.is_(None),
                    FederatedDmLease.expires_at > now_dt,
                ),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    return row is not None


async def has_any_active_lease_for_user_and_domain(
    db: AsyncSession,
    local_user_id: UUID,
    peer_domain: str,
) -> bool:
    now_dt = datetime.now(UTC)
    norm = peer_domain.strip().lower()
    row = (
        await db.execute(
            select(FederatedDmLease.id)
            .where(
                FederatedDmLease.local_user_id == local_user_id,
                FederatedDmLease.peer_domain == norm,
                or_(
                    FederatedDmLease.expires_at.is_(None),
                    FederatedDmLease.expires_at > now_dt,
                ),
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    return row is not None


async def has_active_dm_lease(
    db: AsyncSession,
    local_user_id: UUID,
    peer_handle: str,
    peer_domain: str | None = None,
) -> bool:
    now_dt = datetime.now(UTC)
    norm_handle = peer_handle.strip().lower()
    stmt = select(FederatedDmLease.id).where(
        FederatedDmLease.local_user_id == local_user_id,
        FederatedDmLease.peer_handle == norm_handle,
        or_(
            FederatedDmLease.expires_at.is_(None),
            FederatedDmLease.expires_at > now_dt,
        ),
    )
    if peer_domain:
        stmt = stmt.where(FederatedDmLease.peer_domain == peer_domain.strip().lower())
    return (await db.execute(stmt.limit(1))).scalar_one_or_none() is not None


async def upsert_dm_lease(
    db: AsyncSession,
    local_user_id: UUID,
    peer_handle: str,
    peer_domain: str,
    *,
    source: str = "contact_card",
    expires_at: datetime | None = None,
) -> FederatedDmLease:
    norm_handle = peer_handle.strip().lower()
    norm_domain = peer_domain.strip().lower()
    existing = (
        await db.execute(
            select(FederatedDmLease).where(
                FederatedDmLease.local_user_id == local_user_id,
                FederatedDmLease.peer_handle == norm_handle,
            )
        )
    ).scalar_one_or_none()
    if existing is not None:
        existing.peer_domain = norm_domain
        existing.source = source
        existing.expires_at = expires_at
        return existing
    lease = FederatedDmLease(
        id=uuid4(),
        local_user_id=local_user_id,
        peer_handle=norm_handle,
        peer_domain=norm_domain,
        source=source,
        created_at=datetime.now(UTC),
        expires_at=expires_at,
    )
    db.add(lease)
    return lease


async def has_any_valid_contact_card_token(
    db: AsyncSession,
    intro_token: str | None,
) -> bool:
    """Return ``True`` iff ``intro_token`` matches an unrevoked, unexpired local contact card."""
    if not isinstance(intro_token, str):
        return False
    cleaned = intro_token.strip()
    if not cleaned or len(cleaned) > 256:
        return False
    if any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        return False
    token_hash = _hash_intro_token(cleaned)
    card = (
        await db.execute(
            select(UserContactCard).where(UserContactCard.intro_token_hash == token_hash)
        )
    ).scalar_one_or_none()
    if card is None or card.revoked_at is not None:
        return False
    if card.expires_at is not None and ensure_utc(card.expires_at) <= datetime.now(UTC):
        return False
    return int(card.uses_count) < int(card.max_uses)


async def peek_valid_contact_card(
    db: AsyncSession,
    target_user_id: UUID,
    intro_token: str | None,
) -> bool:
    """Check whether ``intro_token`` matches a valid unrevoked card without consuming it."""
    if not intro_token or not intro_token.strip():
        return False
    token_hash = _hash_intro_token(intro_token)
    card = (
        await db.execute(
            select(UserContactCard).where(
                UserContactCard.user_id == target_user_id,
                UserContactCard.intro_token_hash == token_hash,
            )
        )
    ).scalar_one_or_none()
    if card is None or card.revoked_at is not None:
        return False
    if card.expires_at is not None and ensure_utc(card.expires_at) <= datetime.now(UTC):
        return False
    return int(card.uses_count) < int(card.max_uses)

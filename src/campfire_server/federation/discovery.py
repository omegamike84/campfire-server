"""Phase 9: "The Campsite" PQ-signed Server Cards, 1-2 hop gossip & Nexus check-in."""

from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import logging
import platform
import re
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from urllib.parse import urlsplit

from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    FederatedDomainRule,
    FederatedPeer,
    FederationDirectoryCard,
    ServerSettings,
)
from campfire_server.federation.crypto import (
    sign_s2s_request,
)
from campfire_server.federation.service import get_federation_client
from campfire_server.federation.transport import (
    FederationClientProtocol,
    FederationTransportError,
)
from campfire_server.pqc import (
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    SERVER_CARD_SIG_DOMAIN,
    canonical_json_compact,
    decrypt_server_secret,
    sig_fingerprint_sha384,
    sig_sign_async,
    sig_verify_async,
)
from campfire_server.rooms.state import RoomStateManager
from campfire_server.security.server_secrets import NEXUS_ADMIN_CONTACT_PURPOSE
from campfire_server.security.smtp import is_smtp_configured
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import b64_encode, decode_b64_bytes, ensure_utc

logger = logging.getLogger("campfire_server.federation.discovery")

SERVER_CARD_SCHEMA_VERSION: Final[int] = 1
SERVER_CARD_DEFAULT_TTL_SECONDS: Final[int] = 3600
SERVER_CARD_MAX_TTL_SECONDS: Final[int] = 86400
SERVER_CARD_MAX_CLOCK_SKEW_SECONDS: Final[int] = 300
SERVER_CARD_MAX_COMMUNITY_NAME_LEN: Final[int] = 120
SERVER_CARD_MAX_DESCRIPTION_LEN: Final[int] = 500
SERVER_CARD_MAX_TAGS: Final[int] = 12
SERVER_CARD_MAX_ROOMS: Final[int] = 32
SERVER_CARD_MAX_PORTALS: Final[int] = 64
SERVER_CARD_MAX_PUBLIC_LINK_LEN: Final[int] = 512

DISCOVERY_MAX_HOP_DISTANCE: Final[int] = 2
DISCOVERY_MAX_CACHED_CARDS: Final[int] = 128
DISCOVERY_MAX_PAYLOAD_BYTES: Final[int] = 512 * 1024  # 512 KiB
DISCOVERY_MAX_CARDS_PER_PEER: Final[int] = 24
LOCAL_SERVER_CARD_CACHE_TTL_SECONDS: Final[float] = 15.0
GOSSIP_CONCURRENCY_LIMIT: Final[int] = 16
TELEMETRY_SCHEMA_VERSION: Final[int] = 1
TELEMETRY_MAX_RESPONSE_BYTES: Final[int] = 64 * 1024

_DOMAIN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
DISCOVERY_TAG_RE: Final[re.Pattern[str]] = re.compile(r"^[a-z0-9-]{1,24}$")
_HEX_SHA384_LOWER_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")
_ALLOWED_ROOM_TYPES: Final[frozenset[str]] = frozenset({"text", "video", "campfire"})
_ALLOWED_FED_ACCESS: Final[frozenset[str]] = frozenset(
    {"federated_public", "federated_allowlist", "peered_only", "open_guests"}
)
_REQUIRED_ROOM_KEYS: Final[frozenset[str]] = frozenset(
    {
        "channel_id",
        "name",
        "type",
        "scene_id",
        "theme_tag",
        "federation_access",
        "occupant_count",
        "max_occupants",
    }
)


class ServerCardValidationError(ValueError):
    """Raised when a Server Card envelope fails schema, origin, TTL, or PQ verification."""


@dataclass(frozen=True, slots=True)
class VerifiedServerCard:
    domain: str
    card: dict[str, Any]
    signature_b64: str
    fingerprint_sha384: str
    issued_at: datetime
    expires_at: datetime


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _normalize_host(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def has_url_query(raw_url: str, normalized_url: str | None = None) -> bool:
    """Return ``True`` if a base URL contains a query string or trailing ``?``."""
    if "?" in raw_url.strip():
        return True
    return normalized_url is not None and bool(urlsplit(normalized_url).query)


def _format_utc_iso(dt: datetime) -> str:
    return dt.astimezone(UTC).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _parse_utc_iso(raw: Any, *, field_name: str) -> datetime:
    if not isinstance(raw, str) or not raw.strip():
        raise ServerCardValidationError(f"{field_name} must be a non-empty ISO-8601 UTC string")
    text = raw.strip()
    if text.endswith("Z"):
        iso_text = text[:-1] + "+00:00"
    elif text.endswith("+00:00"):
        iso_text = text
    else:
        raise ServerCardValidationError(
            f"{field_name} must be UTC ISO-8601 (ending in Z or +00:00)"
        )
    try:
        parsed = datetime.fromisoformat(iso_text)
    except ValueError as exc:
        raise ServerCardValidationError(f"{field_name} is not a valid ISO-8601 timestamp") from exc
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        raise ServerCardValidationError(f"{field_name} must be UTC")
    return parsed.astimezone(UTC)


def validate_discovery_tags(tags: list[str]) -> list[str]:
    """Validate and deduplicate up to 12 discovery tags matching ``^[a-z0-9-]{1,24}$``."""
    if not isinstance(tags, list):
        raise ServerCardValidationError("tags must be a list of strings")
    result: list[str] = []
    seen: set[str] = set()
    for raw_tag in tags:
        if not isinstance(raw_tag, str):
            raise ServerCardValidationError("each tag must be a string")
        tag = raw_tag.strip()
        if not DISCOVERY_TAG_RE.fullmatch(tag):
            raise ServerCardValidationError(
                f"invalid tag {raw_tag!r}; must match ^[a-z0-9-]{{1,24}}$"
            )
        if tag not in seen:
            seen.add(tag)
            result.append(tag)
    if len(result) > SERVER_CARD_MAX_TAGS:
        raise ServerCardValidationError(f"tags may contain at most {SERVER_CARD_MAX_TAGS} entries")
    return result


def validate_public_link(raw_link: str | None) -> str | None:
    """Validate an optional ``https://`` community public link (<= 512 chars)."""
    if raw_link is None:
        return None
    if not isinstance(raw_link, str):
        raise ServerCardValidationError("public_link must be a string or null")
    cleaned = raw_link.strip()
    if not cleaned:
        return None
    if len(cleaned) > SERVER_CARD_MAX_PUBLIC_LINK_LEN:
        raise ServerCardValidationError(
            f"public_link exceeds {SERVER_CARD_MAX_PUBLIC_LINK_LEN} characters"
        )
    if _has_control_or_whitespace(cleaned):
        raise ServerCardValidationError("public_link must not contain whitespace or control chars")
    if "#" in cleaned:
        raise ServerCardValidationError("public_link must not contain fragments (#)")
    try:
        parsed = urlsplit(cleaned)
    except ValueError as exc:
        raise ServerCardValidationError("public_link is malformed") from exc
    if parsed.scheme.lower() != "https":
        raise ServerCardValidationError("public_link must use https://")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise ServerCardValidationError("public_link must not contain userinfo credentials")
    if not parsed.hostname:
        raise ServerCardValidationError("public_link must include a hostname")
    try:
        port = parsed.port
    except ValueError as exc:
        raise ServerCardValidationError("public_link contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise ServerCardValidationError("public_link contains an invalid port")
    return cleaned


def _public_api_base(cfg: Settings) -> str:
    if cfg.public_base_url and cfg.public_base_url.strip():
        return cfg.public_base_url.strip().rstrip("/")
    domain = cfg.home_domain.strip().lower()
    scheme = "http" if domain in cfg.federation_allowlist_hosts else "https"
    return f"{scheme}://{domain}"


def _occupancy_bucket(total_occupants: int) -> str:
    if total_occupants <= 0:
        return "0"
    if total_occupants <= 5:
        return "1-5"
    if total_occupants <= 15:
        return "6-15"
    if total_occupants <= 50:
        return "16-50"
    return "51+"


def compute_telemetry_install_hash(server_sig_public_key: bytes) -> str:
    """Compute non-reversible anonymous install hash (first 32 hex chars of SHA-384)."""
    return hashlib.sha384(server_sig_public_key + b"campfire-telemetry-v1").hexdigest()[:32]


def invalidate_local_server_card_cache(app_state: Any) -> None:
    """Clear the 15-second in-RAM signed local Server Card cache."""
    if hasattr(app_state, "_local_server_card_cache"):
        app_state._local_server_card_cache = {}


async def build_and_sign_server_card(
    app_state: Any,
    db: AsyncSession,
    *,
    ttl_seconds: int = SERVER_CARD_DEFAULT_TTL_SECONDS,
    now: datetime | None = None,
    use_cache: bool = True,
) -> dict[str, Any]:
    """Build and PQ-sign this server's canonical Server Card envelope (15s RAM cache)."""
    bounded_ttl = max(1, min(int(ttl_seconds), SERVER_CARD_MAX_TTL_SECONDS))
    cache_enabled = use_cache and now is None
    if cache_enabled:
        cache: dict[int, tuple[float, dict[str, Any]]] = getattr(
            app_state, "_local_server_card_cache", {}
        )
        cached = cache.get(bounded_ttl)
        if cached is not None and cached[0] > time.monotonic():
            return cached[1]

    cfg: Settings = app_state.settings
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise RuntimeError("server_settings singleton row missing")

    ref_now = (now or datetime.now(UTC)).astimezone(UTC)
    domain = cfg.home_domain.strip().lower()
    api_base_url = _public_api_base(cfg)
    room_state: RoomStateManager | None = getattr(app_state, "room_state", None)

    # Strictly double-check all three public-listed invariants in SQL AND Python.
    channel_rows = (
        await db.execute(
            select(Channel)
            .where(
                Channel.is_listed.is_(True),
                Channel.is_private.is_(False),
                Channel.type != "dm",
                Channel.federation_access != "local_only",
            )
            .order_by(Channel.position.asc(), Channel.created_at.asc())
            .limit(SERVER_CARD_MAX_ROOMS)
        )
    ).scalars().all()

    listed_rooms: list[dict[str, Any]] = []
    for ch in channel_rows:
        if (
            not ch.is_listed
            or ch.is_private
            or ch.type == "dm"
            or ch.federation_access == "local_only"
            or ch.type not in _ALLOWED_ROOM_TYPES
        ):
            continue
        listed_rooms.append(
            {
                "channel_id": str(ch.id),
                "name": ch.name,
                "type": ch.type,
                "scene_id": ch.scene_id,
                "theme_tag": ch.theme_tag,
                "federation_access": ch.federation_access,
                "occupant_count": int(await room_state.aoccupancy_count(ch.id))
                if room_state is not None
                else 0,
                "max_occupants": int(ch.max_occupants),
            }
        )

    blocked_domains = {
        str(d).strip().lower()
        for d in (
            await db.execute(
                select(FederatedDomainRule.domain).where(FederatedDomainRule.rule == "block")
            )
        ).scalars().all()
    }
    peer_rows = (
        await db.execute(
            select(FederatedPeer.domain)
            .where(FederatedPeer.status == "peered")
            .order_by(FederatedPeer.domain.asc())
            .limit(SERVER_CARD_MAX_PORTALS)
        )
    ).scalars().all()
    linked_portals: list[str] = []
    for raw_peer_dom in peer_rows:
        pdom = str(raw_peer_dom).strip().lower()
        if pdom and pdom != domain and pdom not in blocked_domains and _DOMAIN_RE.fullmatch(pdom):
            linked_portals.append(pdom)

    raw_tags = (
        server_cfg.discovery_tags_json if isinstance(server_cfg.discovery_tags_json, list) else []
    )
    try:
        tags = validate_discovery_tags(list(raw_tags))
    except ServerCardValidationError:
        tags = []

    try:
        public_link = validate_public_link(server_cfg.discovery_public_link)
    except ServerCardValidationError:
        public_link = None

    card: dict[str, Any] = {
        "schema_version": SERVER_CARD_SCHEMA_VERSION,
        "domain": domain,
        "api_base_url": api_base_url,
        "community_name": (server_cfg.community_name or cfg.community_name)[
            :SERVER_CARD_MAX_COMMUNITY_NAME_LEN
        ],
        "description": (server_cfg.discovery_description or "")[:SERVER_CARD_MAX_DESCRIPTION_LEN],
        "tags": tags,
        "public_link": public_link,
        "require_invite": bool(server_cfg.require_invite),
        "server_sig_public_key": app_state.server_sig_public_key_b64,
        "server_sig_fingerprint_sha384": app_state.server_sig_fingerprint_sha384.lower(),
        "listed_rooms": listed_rooms,
        "linked_portals": linked_portals,
        "issued_at": _format_utc_iso(ref_now),
        "expires_at": _format_utc_iso(ref_now + timedelta(seconds=bounded_ttl)),
    }
    if server_cfg.community_id:
        card["community_id"] = server_cfg.community_id.strip().lower()

    canonical_bytes = canonical_json_compact(card).encode("utf-8")
    sig_bytes = await sig_sign_async(
        app_state.server_identity.private_key,
        canonical_bytes,
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    envelope = {
        "card": card,
        "signature": b64_encode(sig_bytes),
    }
    if cache_enabled:
        cache = getattr(app_state, "_local_server_card_cache", None)
        if cache is None:
            cache = {}
            app_state._local_server_card_cache = cache
        cache[bounded_ttl] = (time.monotonic() + LOCAL_SERVER_CARD_CACHE_TTL_SECONDS, envelope)
    return envelope


def _validate_listed_rooms(raw_rooms: Any) -> None:
    if not isinstance(raw_rooms, list):
        raise ServerCardValidationError("listed_rooms must be a list")
    if len(raw_rooms) > SERVER_CARD_MAX_ROOMS:
        raise ServerCardValidationError(f"listed_rooms exceeds max {SERVER_CARD_MAX_ROOMS}")
    for room in raw_rooms:
        if not isinstance(room, dict):
            raise ServerCardValidationError("each listed_rooms entry must be an object")
        if not _REQUIRED_ROOM_KEYS.issubset(room.keys()):
            raise ServerCardValidationError("listed_rooms entry is missing required fields")
        if not isinstance(room["channel_id"], str) or not room["channel_id"]:
            raise ServerCardValidationError("listed_rooms.channel_id must be a non-empty string")
        if not isinstance(room["name"], str) or not (1 <= len(room["name"]) <= 100):
            raise ServerCardValidationError("listed_rooms.name must be 1..100 chars")
        if room["type"] not in _ALLOWED_ROOM_TYPES:
            raise ServerCardValidationError("listed_rooms.type must be text, video, or campfire")
        if room["scene_id"] is not None and not isinstance(room["scene_id"], str):
            raise ServerCardValidationError("listed_rooms.scene_id must be a string or null")
        if room["theme_tag"] is not None and not isinstance(room["theme_tag"], str):
            raise ServerCardValidationError("listed_rooms.theme_tag must be a string or null")
        if room["federation_access"] not in _ALLOWED_FED_ACCESS:
            raise ServerCardValidationError(
                "listed_rooms.federation_access must be federated_public or federated_allowlist"
            )
        occ = room["occupant_count"]
        max_occ = room["max_occupants"]
        if isinstance(occ, bool) or not isinstance(occ, int) or occ < 0:
            raise ServerCardValidationError(
                "listed_rooms.occupant_count must be a non-negative int"
            )
        if isinstance(max_occ, bool) or not isinstance(max_occ, int) or not (2 <= max_occ <= 16):
            raise ServerCardValidationError("listed_rooms.max_occupants must be in 2..16")


def _validate_linked_portals(raw_portals: Any) -> None:
    if not isinstance(raw_portals, list):
        raise ServerCardValidationError("linked_portals must be a list")
    if len(raw_portals) > SERVER_CARD_MAX_PORTALS:
        raise ServerCardValidationError(f"linked_portals exceeds max {SERVER_CARD_MAX_PORTALS}")
    for entry in raw_portals:
        if not isinstance(entry, str) or entry != entry.lower() or not _DOMAIN_RE.fullmatch(entry):
            raise ServerCardValidationError(f"invalid linked_portals domain: {entry!r}")


async def verify_server_card_envelope(
    envelope: Any,
    *,
    expected_domain: str | None = None,
    expected_fingerprint: str | None = None,
    allowlist: tuple[str, ...] = (),
    now: datetime | None = None,
) -> VerifiedServerCard:
    """Strictly validate schema, origin, TTL, PQ key fingerprint, and hybrid signature."""
    if not isinstance(envelope, dict):
        raise ServerCardValidationError("Server card envelope must be a JSON object")
    card = envelope.get("card")
    sig_b64 = envelope.get("signature")
    if not isinstance(card, dict):
        raise ServerCardValidationError("Server card envelope missing 'card' object")
    if not isinstance(sig_b64, str) or not sig_b64.strip():
        raise ServerCardValidationError("Server card envelope missing 'signature' string")

    schema_ver = card.get("schema_version")
    if isinstance(schema_ver, bool) or schema_ver != SERVER_CARD_SCHEMA_VERSION:
        raise ServerCardValidationError("Unsupported server card schema_version")

    domain = card.get("domain")
    if not isinstance(domain, str) or domain != domain.lower() or not _DOMAIN_RE.fullmatch(domain):
        raise ServerCardValidationError("Invalid server card domain")
    if expected_domain is not None and domain != expected_domain.strip().lower():
        raise ServerCardValidationError(
            f"Server card domain mismatch: got {domain!r}, expected {expected_domain!r}"
        )

    api_base_url = card.get("api_base_url")
    if not isinstance(api_base_url, str) or not api_base_url.strip():
        raise ServerCardValidationError("Server card missing api_base_url")
    try:
        normalized_base, _ = validate_and_resolve_federation_url(
            api_base_url,
            allowlist=allowlist,
            resolve_dns=False,
        )
    except SsrfValidationError as exc:
        raise ServerCardValidationError(f"Invalid api_base_url: {exc}") from exc
    if has_url_query(api_base_url, normalized_base):
        raise ServerCardValidationError("api_base_url must not contain a query string")
    base_host = _normalize_host(urlsplit(normalized_base).hostname or "")
    if base_host != domain and not base_host.endswith(f".{domain}"):
        raise ServerCardValidationError(
            f"api_base_url host {base_host!r} does not match domain {domain!r}"
        )

    community_name = card.get("community_name")
    if (
        not isinstance(community_name, str)
        or not (1 <= len(community_name) <= SERVER_CARD_MAX_COMMUNITY_NAME_LEN)
    ):
        raise ServerCardValidationError("community_name must be 1..120 chars")

    description = card.get("description")
    if not isinstance(description, str) or len(description) > SERVER_CARD_MAX_DESCRIPTION_LEN:
        raise ServerCardValidationError("description must be 0..500 chars")

    validate_discovery_tags(card.get("tags"))
    validate_public_link(card.get("public_link"))

    if not isinstance(card.get("require_invite"), bool):
        raise ServerCardValidationError("require_invite must be a boolean")

    _validate_listed_rooms(card.get("listed_rooms"))
    _validate_linked_portals(card.get("linked_portals"))

    community_id = card.get("community_id")
    if community_id is not None and (
        not isinstance(community_id, str) or not _HEX_SHA384_LOWER_RE.fullmatch(community_id)
    ):
        raise ServerCardValidationError("community_id must be 96 lowercase hex chars")

    pub_b64 = card.get("server_sig_public_key")
    if not isinstance(pub_b64, str) or not pub_b64.strip():
        raise ServerCardValidationError("server_sig_public_key must be a base64 string")
    try:
        pub_bytes = decode_b64_bytes(
            pub_b64,
            field_name="server_sig_public_key",
            exact_len=HYBRID_SIG_PUB_LEN,
        )
    except Exception as exc:
        raise ServerCardValidationError(
            f"server_sig_public_key must decode to exactly {HYBRID_SIG_PUB_LEN} bytes"
        ) from exc

    fp_hex = card.get("server_sig_fingerprint_sha384")
    if not isinstance(fp_hex, str) or not _HEX_SHA384_LOWER_RE.fullmatch(fp_hex):
        raise ServerCardValidationError(
            "server_sig_fingerprint_sha384 must be 96 lowercase hex chars"
        )
    actual_fp = sig_fingerprint_sha384(pub_bytes).hex().lower()
    if not hmac.compare_digest(actual_fp, fp_hex):
        raise ServerCardValidationError("server_sig_fingerprint_sha384 does not match public key")
    if expected_fingerprint is not None and not hmac.compare_digest(
        actual_fp, expected_fingerprint.strip().lower()
    ):
        raise ServerCardValidationError("Server card signing key does not match pinned peer key")

    issued_at = _parse_utc_iso(card.get("issued_at"), field_name="issued_at")
    expires_at = _parse_utc_iso(card.get("expires_at"), field_name="expires_at")
    ref_now = (now or datetime.now(UTC)).astimezone(UTC)

    ttl = (expires_at - issued_at).total_seconds()
    if ttl <= 0 or ttl > SERVER_CARD_MAX_TTL_SECONDS:
        raise ServerCardValidationError(
            f"Server card TTL must be in (0, {SERVER_CARD_MAX_TTL_SECONDS}] seconds"
        )
    if issued_at > ref_now + timedelta(seconds=SERVER_CARD_MAX_CLOCK_SKEW_SECONDS):
        raise ServerCardValidationError("Server card issued_at is too far in the future")
    if expires_at <= ref_now:
        raise ServerCardValidationError("Server card has expired")

    try:
        sig_bytes = decode_b64_bytes(
            sig_b64.strip(),
            field_name="signature",
            exact_len=HYBRID_SIG_LEN,
        )
    except Exception as exc:
        raise ServerCardValidationError(
            f"signature must decode to exactly {HYBRID_SIG_LEN} bytes"
        ) from exc

    canonical_bytes = canonical_json_compact(card).encode("utf-8")
    verified = await sig_verify_async(
        pub_bytes,
        canonical_bytes,
        sig_bytes,
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    if not verified:
        raise ServerCardValidationError("Invalid hybrid Ed25519+ML-DSA-65 server card signature")

    return VerifiedServerCard(
        domain=domain,
        card=card,
        signature_b64=sig_b64.strip(),
        fingerprint_sha384=actual_fp,
        issued_at=issued_at,
        expires_at=expires_at,
    )


async def build_anonymous_telemetry_payload(
    app_state: Any,
    db: AsyncSession,
) -> dict[str, Any]:
    """Build zero-PII anonymous telemetry payload (no IPs, domains, users, or room names)."""
    cfg: Settings = app_state.settings
    server_cfg = await db.get(ServerSettings, 1)
    room_state: RoomStateManager | None = getattr(app_state, "room_state", None)

    campfire_ids = (
        await db.execute(select(Channel.id).where(Channel.type == "campfire"))
    ).scalars().all()
    active_campfire_rooms = 0
    total_occupants = 0
    if room_state is not None:
        for cid in campfire_ids:
            occ = int(await room_state.aoccupancy_count(cid))
            if occ > 0:
                active_campfire_rooms += 1
                total_occupants += occ

    feature_flags: list[str] = []
    if server_cfg is not None:
        if server_cfg.federation_enabled:
            feature_flags.append("federation_enabled")
        if server_cfg.ai_agents_enabled:
            feature_flags.append("ai_agents_enabled")
        if server_cfg.discovery_gossip_enabled:
            feature_flags.append("discovery_gossip_enabled")
        if server_cfg.nexus_list_publicly:
            feature_flags.append("nexus_list_publicly")
        if server_cfg.require_invite:
            feature_flags.append("require_invite")
    if is_smtp_configured(cfg, server_cfg):
        feature_flags.append("smtp_configured")
    feature_flags.sort()

    return {
        "schema_version": TELEMETRY_SCHEMA_VERSION,
        "install_hash": compute_telemetry_install_hash(app_state.server_identity.public_key),
        "server_version": cfg.server_version,
        "os_name": platform.system().lower() or "unknown",
        "arch": platform.machine().lower() or "unknown",
        "active_campfire_rooms": active_campfire_rooms,
        "occupancy_bucket": _occupancy_bucket(total_occupants),
        "feature_flags": feature_flags,
    }


async def _enforce_directory_cache_limits(db: AsyncSession) -> int:
    """Enforce per-peer hop-2 cap and fair global eviction across ``source_peer_domain``."""
    hop2_rows = (
        await db.execute(
            select(
                FederationDirectoryCard.domain,
                FederationDirectoryCard.source_peer_domain,
                FederationDirectoryCard.fetched_at,
            )
            .where(FederationDirectoryCard.hop_distance == 2)
            .order_by(
                FederationDirectoryCard.fetched_at.asc(),
                FederationDirectoryCard.domain.asc(),
            )
        )
    ).all()

    hop2_by_source: dict[str, list[tuple[str, datetime]]] = {}
    for dom, src, fetched_at in hop2_rows:
        hop2_by_source.setdefault(str(src), []).append((str(dom), ensure_utc(fetched_at)))

    evict_domains: set[str] = set()
    for src, entries in list(hop2_by_source.items()):
        if len(entries) > DISCOVERY_MAX_CARDS_PER_PEER:
            excess = len(entries) - DISCOVERY_MAX_CARDS_PER_PEER
            for dom, _ in entries[:excess]:
                evict_domains.add(dom)
            hop2_by_source[src] = entries[excess:]

    total_cached = int(
        (await db.execute(select(func.count(FederationDirectoryCard.domain)))).scalar_one() or 0
    )
    overflow = (total_cached - len(evict_domains)) - DISCOVERY_MAX_CACHED_CARDS
    while overflow > 0 and any(hop2_by_source.values()):
        # Evict oldest hop-2 card from the most over-represented source_peer_domain first.
        worst_src = min(
            (src for src, entries in hop2_by_source.items() if entries),
            key=lambda src: (
                -len(hop2_by_source[src]),
                hop2_by_source[src][0][1],
                hop2_by_source[src][0][0],
            ),
        )
        dom, _ = hop2_by_source[worst_src].pop(0)
        evict_domains.add(dom)
        overflow -= 1

    if overflow > 0:
        hop1_q = select(FederationDirectoryCard.domain).where(
            FederationDirectoryCard.hop_distance != 2
        )
        if evict_domains:
            hop1_q = hop1_q.where(FederationDirectoryCard.domain.notin_(evict_domains))
        hop1_q = hop1_q.order_by(
            FederationDirectoryCard.hop_distance.desc(),
            FederationDirectoryCard.fetched_at.asc(),
            FederationDirectoryCard.domain.asc(),
        ).limit(overflow)
        hop1_evict = (await db.execute(hop1_q)).scalars().all()
        evict_domains.update(str(dom) for dom in hop1_evict)

    if not evict_domains:
        return 0
    evict_res = await db.execute(
        delete(FederationDirectoryCard).where(FederationDirectoryCard.domain.in_(evict_domains))
    )
    return int(evict_res.rowcount or len(evict_domains))


async def sync_peer_directory_gossip(
    app_state: Any,
    session_factory: Any,
    *,
    federation_client: FederationClientProtocol | None = None,
    now: datetime | None = None,
) -> dict[str, Any]:
    """Fetch, locally PQ-verify, and cache 1-2 hop Server Cards from active peers."""
    cfg: Settings = app_state.settings
    allowlist = cfg.federation_allowlist_hosts
    local_domain = cfg.home_domain.strip().lower()
    ref_now = (now or datetime.now(UTC)).astimezone(UTC)
    client = federation_client or get_federation_client(app_state)

    peers: list[tuple[str, str, str]] = []
    blocked_domains: set[str] = set()
    suspended_domains: set[str] = set()
    pinned_fps: dict[str, str] = {}

    async with session_factory() as db:
        server_cfg = await db.get(ServerSettings, 1)
        if (
            server_cfg is None
            or not server_cfg.federation_enabled
            or not server_cfg.discovery_gossip_enabled
        ):
            return {
                "enabled": False,
                "peers_queried": 0,
                "cards_verified": 0,
                "cards_upserted": 0,
                "cards_rejected": 0,
                "cards_pruned": 0,
                "errors": [],
            }

        blocked_domains = {
            str(d).strip().lower()
            for d in (
                await db.execute(
                    select(FederatedDomainRule.domain).where(FederatedDomainRule.rule == "block")
                )
            ).scalars().all()
        }
        all_peers = (await db.execute(select(FederatedPeer))).scalars().all()
        for peer in all_peers:
            pdom = peer.domain.strip().lower()
            pinned_fps[pdom] = peer.fingerprint_sha384.lower()
            if peer.status == "suspended":
                suspended_domains.add(pdom)
            elif peer.status == "peered" and pdom not in blocked_domains:
                peers.append((pdom, peer.base_url.rstrip("/"), peer.fingerprint_sha384.lower()))

    candidates: dict[str, tuple[int, str, VerifiedServerCard]] = {}
    cards_verified = 0
    cards_rejected = 0
    errors: list[str] = []

    def _record_candidate(hop: int, source_domain: str, verified: VerifiedServerCard) -> None:
        existing = candidates.get(verified.domain)
        if existing is None:
            candidates[verified.domain] = (hop, source_domain, verified)
            return
        prev_hop, _prev_src, prev_card = existing
        if hop < prev_hop or (hop == prev_hop and verified.issued_at >= prev_card.issued_at):
            candidates[verified.domain] = (hop, source_domain, verified)

    sem = asyncio.Semaphore(GOSSIP_CONCURRENCY_LIMIT)

    async def _fetch_peer_gossip(
        peer_domain: str,
        peer_base_url: str,
        peer_fp: str,
    ) -> tuple[list[tuple[int, str, VerifiedServerCard]], int, int, list[str]]:
        local_found: list[tuple[int, str, VerifiedServerCard]] = []
        local_verified = 0
        local_rejected = 0
        local_errors: list[str] = []
        async with sem:
            # 1. Direct hop-1 card fetch.
            try:
                card_resp = await client.request(
                    "GET",
                    f"{peer_base_url}/api/v1/federation/card",
                    allowlist=allowlist,
                    max_bytes=DISCOVERY_MAX_PAYLOAD_BYTES,
                )
                if card_resp.status_code == 200:
                    if len(card_resp.content) > DISCOVERY_MAX_PAYLOAD_BYTES:
                        local_rejected += 1
                        local_errors.append(f"{peer_domain}: card payload exceeded size cap")
                    else:
                        try:
                            parsed_card = json.loads(card_resp.content.decode("utf-8"))
                            verified = await verify_server_card_envelope(
                                parsed_card,
                                expected_domain=peer_domain,
                                expected_fingerprint=peer_fp,
                                allowlist=allowlist,
                                now=ref_now,
                            )
                            local_verified += 1
                            local_found.append((1, peer_domain, verified))
                        except (ValueError, UnicodeDecodeError, ServerCardValidationError):
                            local_rejected += 1
                            local_errors.append(f"{peer_domain}: invalid direct server card")
            except FederationTransportError as exc:
                local_errors.append(f"{peer_domain}: card fetch failed ({type(exc).__name__})")

            # 2. Signed hop-2 directory gossip fetch.
            try:
                dir_path = "/api/v1/federation/directory"
                s2s_headers = await sign_s2s_request(
                    server_sig_priv=app_state.server_identity.private_key,
                    server_sig_fp_hex=app_state.server_sig_fingerprint_sha384,
                    method="GET",
                    path_with_query=dir_path,
                    origin_domain=local_domain,
                    target_domain=peer_domain,
                    raw_body=b"",
                )
                dir_resp = await client.request(
                    "GET",
                    f"{peer_base_url}{dir_path}",
                    headers=s2s_headers,
                    allowlist=allowlist,
                    max_bytes=DISCOVERY_MAX_PAYLOAD_BYTES,
                )
                if dir_resp.status_code != 200:
                    return local_found, local_verified, local_rejected, local_errors
                if len(dir_resp.content) > DISCOVERY_MAX_PAYLOAD_BYTES:
                    local_rejected += 1
                    local_errors.append(f"{peer_domain}: directory payload exceeded size cap")
                    return local_found, local_verified, local_rejected, local_errors
                try:
                    dir_payload = json.loads(dir_resp.content.decode("utf-8"))
                except (ValueError, UnicodeDecodeError):
                    local_rejected += 1
                    local_errors.append(f"{peer_domain}: directory payload invalid JSON")
                    return local_found, local_verified, local_rejected, local_errors
                if not isinstance(dir_payload, dict):
                    local_rejected += 1
                    return local_found, local_verified, local_rejected, local_errors

                local_card_env = dir_payload.get("local_card")
                if isinstance(local_card_env, dict):
                    try:
                        verified = await verify_server_card_envelope(
                            local_card_env,
                            expected_domain=peer_domain,
                            expected_fingerprint=peer_fp,
                            allowlist=allowlist,
                            now=ref_now,
                        )
                        local_verified += 1
                        local_found.append((1, peer_domain, verified))
                    except ServerCardValidationError:
                        local_rejected += 1

                remote_cards = dir_payload.get("cards")
                if not isinstance(remote_cards, list):
                    return local_found, local_verified, local_rejected, local_errors
                for item in remote_cards[:DISCOVERY_MAX_CARDS_PER_PEER]:
                    if not isinstance(item, dict):
                        local_rejected += 1
                        continue
                    item_hop = item.get("hop_distance")
                    if isinstance(item_hop, bool) or item_hop != 1:
                        local_rejected += 1
                        continue
                    env_dict = {"card": item.get("card"), "signature": item.get("signature")}
                    raw_card = item.get("card")
                    raw_domain = (
                        raw_card.get("domain")
                        if isinstance(raw_card, dict) and isinstance(raw_card.get("domain"), str)
                        else ""
                    )
                    norm_dom = raw_domain.strip().lower()
                    if (
                        not norm_dom
                        or norm_dom == local_domain
                        or norm_dom in blocked_domains
                        or norm_dom in suspended_domains
                    ):
                        local_rejected += 1
                        continue
                    expected_fp = pinned_fps.get(norm_dom)
                    try:
                        verified = await verify_server_card_envelope(
                            env_dict,
                            expected_fingerprint=expected_fp,
                            allowlist=allowlist,
                            now=ref_now,
                        )
                        local_verified += 1
                        new_hop = 1 if verified.domain == peer_domain else 2
                        local_found.append((new_hop, peer_domain, verified))
                    except ServerCardValidationError:
                        local_rejected += 1
            except FederationTransportError as exc:
                local_errors.append(
                    f"{peer_domain}: directory fetch failed ({type(exc).__name__})"
                )
        return local_found, local_verified, local_rejected, local_errors

    if peers:
        peer_results = await asyncio.gather(
            *(_fetch_peer_gossip(dom, url, fp) for dom, url, fp in peers)
        )
        for found, p_ver, p_rej, p_errs in peer_results:
            cards_verified += p_ver
            cards_rejected += p_rej
            errors.extend(p_errs)
            for hop, src, vcard in found:
                _record_candidate(hop, src, vcard)

    cards_upserted = 0
    cards_pruned = 0
    async with session_factory() as db:
        # Prune expired, blocked, suspended, or self cards first.
        excluded = blocked_domains | suspended_domains | {local_domain}
        prune_expired = await db.execute(
            delete(FederationDirectoryCard).where(FederationDirectoryCard.expires_at <= ref_now)
        )
        cards_pruned += int(prune_expired.rowcount or 0)
        if excluded:
            prune_excluded = await db.execute(
                delete(FederationDirectoryCard).where(
                    FederationDirectoryCard.domain.in_(excluded)
                )
            )
            cards_pruned += int(prune_excluded.rowcount or 0)

        for dom, (hop, source_domain, verified) in candidates.items():
            if dom == local_domain or dom in blocked_domains or dom in suspended_domains:
                continue
            existing_row = await db.get(FederationDirectoryCard, dom)
            if existing_row is None:
                db.add(
                    FederationDirectoryCard(
                        domain=dom,
                        hop_distance=hop,
                        source_peer_domain=source_domain,
                        server_sig_fingerprint_sha384=verified.fingerprint_sha384,
                        card_json=verified.card,
                        signature_b64=verified.signature_b64,
                        issued_at=verified.issued_at,
                        expires_at=verified.expires_at,
                        fetched_at=ref_now,
                    )
                )
                cards_upserted += 1
            else:
                existing_issued = ensure_utc(existing_row.issued_at)
                if hop < existing_row.hop_distance or (
                    hop == existing_row.hop_distance and verified.issued_at >= existing_issued
                ):
                    existing_row.hop_distance = hop
                    existing_row.source_peer_domain = source_domain
                    existing_row.server_sig_fingerprint_sha384 = verified.fingerprint_sha384
                    existing_row.card_json = verified.card
                    existing_row.signature_b64 = verified.signature_b64
                    existing_row.issued_at = verified.issued_at
                    existing_row.expires_at = verified.expires_at
                    existing_row.fetched_at = ref_now
                    cards_upserted += 1

        await db.flush()
        cards_pruned += await _enforce_directory_cache_limits(db)

        await db.commit()

    return {
        "enabled": True,
        "peers_queried": len(peers),
        "cards_verified": cards_verified,
        "cards_upserted": cards_upserted,
        "cards_rejected": cards_rejected,
        "cards_pruned": cards_pruned,
        "errors": errors,
    }


async def checkin_to_nexus(
    app_state: Any,
    session_factory: Any,
    *,
    nexus_client: FederationClientProtocol | None = None,
) -> dict[str, Any]:
    """Send opt-in Server Card listing and/or independent zero-PII telemetry to Nexus."""
    cfg: Settings = app_state.settings
    allowlist = cfg.federation_allowlist_hosts
    client = nexus_client or get_federation_client(app_state)

    async with session_factory() as db:
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is None or not server_cfg.nexus_url or not server_cfg.nexus_url.strip():
            return {
                "listed": False,
                "telemetry_sent": False,
                "listing_status_code": None,
                "telemetry_status_code": None,
                "errors": ["nexus_url_not_configured"],
            }

        try:
            normalized_nexus_url, _ = validate_and_resolve_federation_url(
                server_cfg.nexus_url,
                allowlist=allowlist,
                resolve_dns=False,
            )
        except SsrfValidationError as exc:
            return {
                "listed": False,
                "telemetry_sent": False,
                "listing_status_code": None,
                "telemetry_status_code": None,
                "errors": [f"invalid_nexus_url: {exc}"],
            }
        if has_url_query(server_cfg.nexus_url, normalized_nexus_url):
            return {
                "listed": False,
                "telemetry_sent": False,
                "listing_status_code": None,
                "telemetry_status_code": None,
                "errors": ["invalid_nexus_url: nexus_url must not contain a query string"],
            }
        base_nexus_url = normalized_nexus_url.rstrip("/")

        want_listing = bool(server_cfg.nexus_list_publicly and server_cfg.federation_enabled)
        want_telemetry = bool(server_cfg.telemetry_opt_in)

        checkin_body: dict[str, Any] | None = None
        if want_listing:
            envelope = await build_and_sign_server_card(app_state, db, use_cache=False)
            checkin_body = {
                "card": envelope["card"],
                "signature": envelope["signature"],
            }
            if server_cfg.nexus_admin_contact_enc:
                raw_contact = decrypt_server_secret(
                    cfg.secret_key_bytes,
                    NEXUS_ADMIN_CONTACT_PURPOSE,
                    server_cfg.nexus_admin_contact_enc,
                )
                contact_str = raw_contact.decode("utf-8").strip()
                if contact_str:
                    checkin_body["admin_contact"] = contact_str

        telemetry_body: dict[str, Any] | None = None
        if want_telemetry:
            telemetry_body = await build_anonymous_telemetry_payload(app_state, db)

    listed = False
    telemetry_sent = False
    listing_status_code: int | None = None
    telemetry_status_code: int | None = None
    errors: list[str] = []

    if checkin_body is not None:
        try:
            resp = await client.request(
                "POST",
                f"{base_nexus_url}/api/v1/nexus/checkin",
                headers={"Content-Type": "application/json"},
                content=canonical_json_compact(checkin_body).encode("utf-8"),
                allowlist=allowlist,
                max_bytes=DISCOVERY_MAX_PAYLOAD_BYTES,
            )
            listing_status_code = resp.status_code
            listed = 200 <= resp.status_code < 300
            if not listed:
                errors.append(f"nexus_checkin_status_{resp.status_code}")
        except FederationTransportError as exc:
            errors.append(f"nexus_checkin_failed ({type(exc).__name__})")

    if telemetry_body is not None:
        try:
            resp = await client.request(
                "POST",
                f"{base_nexus_url}/api/v1/nexus/telemetry",
                headers={"Content-Type": "application/json"},
                content=canonical_json_compact(telemetry_body).encode("utf-8"),
                allowlist=allowlist,
                max_bytes=TELEMETRY_MAX_RESPONSE_BYTES,
            )
            telemetry_status_code = resp.status_code
            telemetry_sent = 200 <= resp.status_code < 300
            if not telemetry_sent:
                errors.append(f"nexus_telemetry_status_{resp.status_code}")
        except FederationTransportError as exc:
            errors.append(f"nexus_telemetry_failed ({type(exc).__name__})")

    return {
        "listed": listed,
        "telemetry_sent": telemetry_sent,
        "listing_status_code": listing_status_code,
        "telemetry_status_code": telemetry_status_code,
        "errors": errors,
    }

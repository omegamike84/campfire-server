"""Cryptographic primitives for Phase 8 S2S federation & PQ Guest Passports."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import logging
import re
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal
from uuid import UUID, uuid4, uuid5

from fastapi import HTTPException, Request, status
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import (
    FederatedDomainRule,
    FederatedPeer,
    FederationReplayNonce,
    ServerSettings,
)
from campfire_server.pqc import (
    FED_S2S_SIG_DOMAIN,
    FEDERATED_DM_NAMESPACE_UUID,
    GUEST_PASSPORT_SIG_DOMAIN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    sig_fingerprint_sha384,
    sig_sign_async,
    sig_verify_async,
)
from campfire_server.security.rate_limit import (
    acheck_not_limited,
    acheck_rate_limit,
    arecord_rate_limit_hit,
)
from campfire_server.security.tokens import b64_encode, decode_b64_bytes, ensure_utc

logger = logging.getLogger("campfire_server.federation.crypto")

S2S_MAX_CLOCK_SKEW_SECONDS: Final[int] = 300
S2S_NONCE_TTL_SECONDS: Final[int] = 660
S2S_MAX_BODY_BYTES: Final[int] = 256 * 1024  # 256 KiB
S2S_RATE_LIMIT_PER_IP: Final[int] = 120
S2S_RATE_LIMIT_PER_ORIGIN: Final[int] = 120
S2S_DISCOVERY_RATE_LIMIT_PER_IP: Final[int] = 30
S2S_FAILED_SIG_LIMIT_PER_PAIR: Final[int] = 30
S2S_RATE_LIMIT_WINDOW_SECONDS: Final[int] = 60
PASSPORT_PREFIX: Final[str] = "cfp1"
PASSPORT_MAX_TTL_SECONDS: Final[int] = 300
PASSPORT_MAX_JTI_LEN: Final[int] = 128
PASSPORT_ALG: Final[str] = "Ed25519+ML-DSA-65"
PASSPORT_TYP: Final[str] = "cf-passport+jwt"

_S2S_NONCE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_-]{8,128}$")
_S2S_DOMAIN_RE: Final[re.Pattern[str]] = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_KEY_ID_HEX_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")


def _validate_s2s_domain(domain: str) -> bool:
    return bool(_S2S_DOMAIN_RE.fullmatch(domain))


def _has_pipe_or_control(value: str) -> bool:
    return "|" in value or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)

S2S_HEADER_ORIGIN: Final[str] = "X-Campfire-Origin-Domain"
S2S_HEADER_TARGET: Final[str] = "X-Campfire-Target-Domain"
S2S_HEADER_TIMESTAMP: Final[str] = "X-Campfire-Timestamp"
S2S_HEADER_NONCE: Final[str] = "X-Campfire-Nonce"
S2S_HEADER_KEY_ID: Final[str] = "X-Campfire-Key-Id"
S2S_HEADER_SIGNATURE: Final[str] = "X-Campfire-Signature"


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64URL_CHARS: Final[frozenset[str]] = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_"
)


def _b64url_decode(data: str) -> bytes:
    if not data or any(ch not in _B64URL_CHARS for ch in data):
        raise ValueError("Invalid base64url encoding")
    pad = "=" * ((4 - len(data) % 4) % 4)
    return base64.urlsafe_b64decode(data + pad)


def sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


def make_shadow_username(canonical_handle: str) -> str:
    """Return collision-immune local shadow username (<=28 chars lowercase)."""
    digest = hashlib.sha384(canonical_handle.strip().lower().encode("utf-8")).hexdigest()[:24]
    return f"fed_{digest}"


def make_federated_dm_id(handle_a: str, handle_b: str) -> UUID:
    """Compute deterministic cross-server 1:1 DM UUID matching on both servers."""
    h_low, h_high = sorted((handle_a.strip().lower(), handle_b.strip().lower()))
    return uuid5(FEDERATED_DM_NAMESPACE_UUID, f"campfire-fed-dm-v1|{h_low}|{h_high}")


def make_federated_dm_pair_key(handle_a: str, handle_b: str) -> str:
    """Compute deterministic canonical pair key for a federated 1:1 DM."""
    h_low, h_high = sorted((handle_a.strip().lower(), handle_b.strip().lower()))
    digest = hashlib.sha384(f"{h_low}:{h_high}".encode()).hexdigest()[:64]
    return f"fed:{digest}"


def build_s2s_canonical_bytes(
    *,
    method: str,
    path_with_query: str,
    origin_domain: str,
    target_domain: str,
    timestamp: int | str,
    nonce: str,
    raw_body: bytes,
) -> bytes:
    """Build canonical signing bytes for S2S requests per PROTOCOL.md."""
    origin_norm = origin_domain.strip().lower()
    target_norm = target_domain.strip().lower()
    if not _validate_s2s_domain(origin_norm) or not _validate_s2s_domain(target_norm):
        raise ValueError("Invalid S2S domain syntax")
    if not _S2S_NONCE_RE.fullmatch(nonce):
        raise ValueError("Invalid S2S nonce format")
    if _has_pipe_or_control(path_with_query):
        raise ValueError("S2S path_with_query contains forbidden delimiter or control characters")
    body_hash = sha384_hex(raw_body)
    canonical = (
        f"{method.upper()}|{path_with_query}|{origin_norm}|"
        f"{target_norm}|{timestamp}|{nonce}|{body_hash}"
    )
    return canonical.encode("utf-8")


async def sign_s2s_request(
    *,
    server_sig_priv: bytes,
    server_sig_fp_hex: str,
    method: str,
    path_with_query: str,
    origin_domain: str,
    target_domain: str,
    raw_body: bytes,
    timestamp: int | None = None,
    nonce: str | None = None,
) -> dict[str, str]:
    """Sign an outbound S2S request and return the 6 ``X-Campfire-*`` headers."""
    ts = int(time.time()) if timestamp is None else int(timestamp)
    req_nonce = nonce or secrets.token_urlsafe(24)
    origin_norm = origin_domain.strip().lower()
    target_norm = target_domain.strip().lower()
    canonical = build_s2s_canonical_bytes(
        method=method,
        path_with_query=path_with_query,
        origin_domain=origin_norm,
        target_domain=target_norm,
        timestamp=ts,
        nonce=req_nonce,
        raw_body=raw_body,
    )
    sig_bytes = await sig_sign_async(
        server_sig_priv,
        canonical,
        domain_prefix=FED_S2S_SIG_DOMAIN,
    )
    return {
        S2S_HEADER_ORIGIN: origin_norm,
        S2S_HEADER_TARGET: target_norm,
        S2S_HEADER_TIMESTAMP: str(ts),
        S2S_HEADER_NONCE: req_nonce,
        S2S_HEADER_KEY_ID: server_sig_fp_hex.lower(),
        S2S_HEADER_SIGNATURE: b64_encode(sig_bytes),
    }


@dataclass(frozen=True, slots=True)
class VerifiedS2SRequest:
    """Result returned by ``verify_s2s_request`` after fail-closed checks."""

    origin_domain: str
    target_domain: str
    key_id: str
    peer: FederatedPeer | None
    raw_body: bytes
    trust_tier: Literal["peered", "constellation", "lease", "contact_card_intro", "open"] = (
        "peered"
    )
    voucher_api_base_url: str | None = None
    timestamp: int = 0
    nonce: str = ""
    voucher_issuer_nexus_id: str | None = None
    voucher_domain_first_seen_at: int | None = None
    voucher_admission_tier: str | None = None


async def _read_bounded_s2s_body(request: Request, max_bytes: int = S2S_MAX_BODY_BYTES) -> bytes:
    """Read inbound S2S request body with a strict pre-auth size cap."""
    cl_raw = request.headers.get("content-length")
    if cl_raw is not None:
        try:
            cl_val = int(cl_raw.strip())
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header",
            ) from exc
        if cl_val < 0:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid Content-Length header",
            )
        if cl_val > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"S2S request body exceeds maximum allowed size ({max_bytes} bytes)",
            )

    buf = bytearray()
    async for chunk in request.stream():
        if not chunk:
            continue
        if len(buf) + len(chunk) > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"S2S request body exceeds maximum allowed size ({max_bytes} bytes)",
            )
        buf.extend(chunk)
    return bytes(buf)


async def verify_s2s_request(
    request: Request,
    db: AsyncSession,
    *,
    require_peered: bool = False,
    allow_contact_card_intro: bool = False,
) -> VerifiedS2SRequest:
    """Verify an inbound S2S request fail-closed (rate limit, size, skew, replay, PQ sig)."""
    # 1. Per-IP rate limit before reading body, DB lookup, or discovery.
    await acheck_rate_limit(
        request,
        "federation_s2s",
        limit=S2S_RATE_LIMIT_PER_IP,
        window_seconds=S2S_RATE_LIMIT_WINDOW_SECONDS,
    )

    # 2. Enforce header syntax, domain, nonce, key_id, timestamp skew, and sig format
    #    BEFORE any body read, DB lookup, or outbound discovery.
    local_domain = request.app.state.settings.home_domain.strip().lower()
    origin_domain = (request.headers.get(S2S_HEADER_ORIGIN) or "").strip().lower()
    target_domain = (request.headers.get(S2S_HEADER_TARGET) or "").strip().lower()
    ts_raw = (request.headers.get(S2S_HEADER_TIMESTAMP) or "").strip()
    nonce = (request.headers.get(S2S_HEADER_NONCE) or "").strip()
    key_id = (request.headers.get(S2S_HEADER_KEY_ID) or "").strip().lower()
    sig_b64 = (request.headers.get(S2S_HEADER_SIGNATURE) or "").strip()

    if not all((origin_domain, target_domain, ts_raw, nonce, key_id, sig_b64)):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Missing required federation signature headers",
        )
    if not _validate_s2s_domain(origin_domain) or not _validate_s2s_domain(target_domain):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid federation domain header syntax",
        )
    if not _S2S_NONCE_RE.fullmatch(nonce):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid federation nonce format",
        )
    if not _KEY_ID_HEX_RE.fullmatch(key_id):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid federation key ID",
        )
    if target_domain != local_domain:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Target domain mismatch",
        )
    if origin_domain == local_domain:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Origin domain cannot equal local domain",
        )

    path_with_query = request.url.path
    if request.url.query:
        path_with_query = f"{path_with_query}?{request.url.query}"
    if _has_pipe_or_control(path_with_query):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Request path contains forbidden characters",
        )

    try:
        ts_val = int(ts_raw)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid federation timestamp",
        ) from exc

    now_ts = int(time.time())
    if abs(now_ts - ts_val) > S2S_MAX_CLOCK_SKEW_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Federation request timestamp outside allowed clock skew",
        )

    sig_bytes = decode_b64_bytes(
        sig_b64,
        field_name=S2S_HEADER_SIGNATURE,
        exact_len=HYBRID_SIG_LEN,
    )

    # 3. Pre-auth per-(IP, origin) and failed-signature budgets.
    # NOTE: Global per-origin quota (federation_s2s_origin) is charged strictly AFTER
    # hybrid PQ signature verification so spoofed headers cannot DoS legitimate peers.
    await acheck_rate_limit(
        request,
        "federation_s2s_pair",
        limit=S2S_RATE_LIMIT_PER_ORIGIN,
        window_seconds=S2S_RATE_LIMIT_WINDOW_SECONDS,
        extra_key=origin_domain,
    )
    await acheck_not_limited(
        request,
        "federation_s2s_bad_sig",
        limit=S2S_FAILED_SIG_LIMIT_PER_PAIR,
        window_seconds=S2S_RATE_LIMIT_WINDOW_SECONDS,
        extra_key=origin_domain,
    )

    # 4. Enforce strict 256 KiB body cap before DB queries, replay check, sig verify, or discovery.
    raw_body = await _read_bounded_s2s_body(request, S2S_MAX_BODY_BYTES)

    # 5. Kill-switch check.
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="federation_disabled",
        )

    # Check domain blocklist first (fail-closed regardless of peer or policy).
    domain_rule = await db.get(FederatedDomainRule, origin_domain)
    if domain_rule is not None and domain_rule.rule == "block":
        rule_exp = getattr(domain_rule, "expires_at", None)
        if rule_exp is None or ensure_utc(rule_exp) > datetime.now(UTC):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin domain is blocked",
            )

    trust_tier: Literal["peered", "constellation", "lease", "contact_card_intro", "open"] = "peered"
    voucher_api_base_url: str | None = None
    voucher_issuer_nexus_id: str | None = None
    voucher_domain_first_seen_at: int | None = None
    voucher_admission_tier: str | None = None
    pending_voucher_session: tuple[str, str | None, int, int | None, str | None] | None = None
    cached_session_exp: int | None = None
    peer = await db.get(FederatedPeer, origin_domain)
    if peer is not None:
        if peer.status != "peered":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin peer is suspended",
            )
        if not hmac.compare_digest(peer.fingerprint_sha384.lower(), key_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Federation key ID does not match pinned peer key",
            )
        origin_pub_key = peer.server_sig_public_key
    else:
        if require_peered:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin domain is not a trusted peer",
            )
        policy = (server_cfg.dm_federation_policy or "peered_only").strip().lower()
        if policy == "local_only":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="federated_dms_disabled",
            )

        from campfire_server.federation.constellation import (
            CONSTELLATION_VOUCHER_HEADER,
            INTRO_TOKEN_HEADER,
            get_inbound_voucher_session_cache,
            has_any_active_lease_for_domain,
            has_any_valid_contact_card_token,
            is_constellation_issuer_trusted,
            is_contact_card_intro_allowed,
            verify_inbound_constellation_voucher,
        )
        from campfire_server.federation.service import (
            discover_and_verify_peer,
            is_discovery_cached,
        )

        async def _discover_origin_guarded() -> Any:
            if not is_discovery_cached(request, domain=origin_domain):
                await acheck_rate_limit(
                    request,
                    "federation_s2s_discovery",
                    limit=S2S_DISCOVERY_RATE_LIMIT_PER_IP,
                    window_seconds=S2S_RATE_LIMIT_WINDOW_SECONDS,
                )
            return await discover_and_verify_peer(
                request,
                domain=origin_domain,
                base_url=None,
                use_cache=True,
            )

        voucher_hdr = (request.headers.get(CONSTELLATION_VOUCHER_HEADER) or "").strip()
        resolved_base_url: str | None = None
        origin_pub_key: bytes | None = None
        if voucher_hdr and policy in ("constellation", "open"):
            try:
                voucher = await verify_inbound_constellation_voucher(
                    db,
                    voucher_hdr,
                    origin_domain=origin_domain,
                    expected_key_id=key_id,
                )
            except ValueError as exc:
                logger.warning(
                    "invalid constellation voucher",
                    extra={"origin_domain": origin_domain, "error": str(exc)},
                )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="invalid_constellation_voucher",
                ) from exc
            resolved_base_url = str(voucher.get("api_base_url") or "").strip() or None
            # Dual-key MITM guard: ALWAYS anchor origin verification at origin_domain
            # (never trust the voucher-supplied api_base_url to locate the origin key).
            discovered = await _discover_origin_guarded()
            if not hmac.compare_digest(discovered.fingerprint_sha384.lower(), key_id):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Dual-key check failed: voucher key disagrees with origin",
                )
            origin_pub_key = discovered.server_sig_public_key
            trust_tier = "constellation"
            voucher_api_base_url = resolved_base_url
            voucher_issuer_nexus_id = str(voucher["issuer_nexus_id"]).strip().lower()
            raw_fs = voucher.get("domain_first_seen_at")
            voucher_domain_first_seen_at = (
                int(raw_fs) if isinstance(raw_fs, int) and not isinstance(raw_fs, bool) else None
            )
            raw_at = voucher.get("admission_tier")
            voucher_admission_tier = (
                str(raw_at).strip().lower() if isinstance(raw_at, str) else None
            )
            pending_voucher_session = (
                voucher_issuer_nexus_id,
                resolved_base_url,
                int(voucher["expires_at"]),
                voucher_domain_first_seen_at,
                voucher_admission_tier,
            )
        elif not voucher_hdr and policy == "constellation":
            inbound_cache = get_inbound_voucher_session_cache(request.app.state)
            cached_sess = inbound_cache.get(origin_domain, key_id)
            if cached_sess is not None:
                if await is_constellation_issuer_trusted(db, cached_sess.issuer_nexus_id):
                    discovered = await _discover_origin_guarded()
                    if not hmac.compare_digest(discovered.fingerprint_sha384.lower(), key_id):
                        raise HTTPException(
                            status_code=status.HTTP_401_UNAUTHORIZED,
                            detail="Dual-key check failed: voucher session disagrees with origin",
                        )
                    origin_pub_key = discovered.server_sig_public_key
                    trust_tier = "constellation"
                    voucher_api_base_url = cached_sess.api_base_url
                    voucher_issuer_nexus_id = cached_sess.issuer_nexus_id
                    voucher_domain_first_seen_at = cached_sess.domain_first_seen_at
                    voucher_admission_tier = cached_sess.admission_tier
                    cached_session_exp = cached_sess.expires_at
                else:
                    inbound_cache.invalidate_issuer(cached_sess.issuer_nexus_id)
        elif policy == "open":
            discovered = await _discover_origin_guarded()
            if not hmac.compare_digest(discovered.fingerprint_sha384.lower(), key_id):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Federation key ID does not match discovered origin key",
                )
            origin_pub_key = discovered.server_sig_public_key
            trust_tier = "open"

        if origin_pub_key is None:
            # Phase 28 (CF-1): Active pair-scoped leases are honored across ALL non-local_only
            # policies regardless of allow_contact_card_dms or Constellation hub uptime.
            has_lease = await has_any_active_lease_for_domain(db, origin_domain)
            has_intro = False
            if (
                not has_lease
                and allow_contact_card_intro
                and is_contact_card_intro_allowed(server_cfg)
            ):
                candidate_intro = (request.headers.get(INTRO_TOKEN_HEADER) or "").strip()
                if not candidate_intro and raw_body:
                    try:
                        parsed_body = json.loads(raw_body.decode("utf-8"))
                        if isinstance(parsed_body, dict):
                            tok = parsed_body.get("intro_token")
                            if isinstance(tok, str):
                                candidate_intro = tok.strip()
                    except (UnicodeDecodeError, json.JSONDecodeError):
                        candidate_intro = ""
                if candidate_intro:
                    has_intro = await has_any_valid_contact_card_token(db, candidate_intro)
            if not has_lease and not has_intro:
                if policy == "constellation" and not voucher_hdr:
                    raise HTTPException(
                        status_code=status.HTTP_403_FORBIDDEN,
                        detail="voucher_required",
                    )
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Origin domain is not a trusted peer",
                )
            discovered = await _discover_origin_guarded()
            if not hmac.compare_digest(discovered.fingerprint_sha384.lower(), key_id):
                raise HTTPException(
                    status_code=status.HTTP_401_UNAUTHORIZED,
                    detail="Federation key ID does not match discovered origin key",
                )
            origin_pub_key = discovered.server_sig_public_key
            trust_tier = "lease" if has_lease else "contact_card_intro"

    canonical = build_s2s_canonical_bytes(
        method=request.method,
        path_with_query=path_with_query,
        origin_domain=origin_domain,
        target_domain=target_domain,
        timestamp=ts_val,
        nonce=nonce,
        raw_body=raw_body,
    )
    if not await sig_verify_async(
        origin_pub_key,
        canonical,
        sig_bytes,
        domain_prefix=FED_S2S_SIG_DOMAIN,
    ):
        await arecord_rate_limit_hit(
            request,
            "federation_s2s_bad_sig",
            window_seconds=S2S_RATE_LIMIT_WINDOW_SECONDS,
            extra_key=origin_domain,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid hybrid S2S request signature",
        )

    # Charge global per-origin quota strictly after signature verification succeeds.
    await acheck_rate_limit(
        request,
        "federation_s2s_origin",
        limit=S2S_RATE_LIMIT_PER_ORIGIN,
        window_seconds=S2S_RATE_LIMIT_WINDOW_SECONDS,
        extra_key=origin_domain,
        include_ip=False,
    )

    # Atomic replay protection INSERT (commit nonce so replay fails even if later logic errors).
    expires_at = datetime.now(UTC) + timedelta(seconds=S2S_NONCE_TTL_SECONDS)
    db.add(
        FederationReplayNonce(
            origin_domain=origin_domain,
            nonce=nonce,
            expires_at=expires_at,
        )
    )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Federation request nonce replay detected",
        ) from exc

    # Persist verified Constellation voucher session strictly AFTER signature & replay commit.
    if pending_voucher_session is not None:
        from campfire_server.federation.constellation import get_inbound_voucher_session_cache

        issuer_nid, sess_base_url, v_exp, v_first_seen, v_adm_tier = pending_voucher_session
        stored_sess = get_inbound_voucher_session_cache(request.app.state).put(
            origin_domain,
            key_id,
            issuer_nexus_id=issuer_nid,
            api_base_url=sess_base_url,
            voucher_expires_at=v_exp,
            domain_first_seen_at=v_first_seen,
            admission_tier=v_adm_tier,
        )
        if stored_sess is not None:
            cached_session_exp = stored_sess.expires_at
    if cached_session_exp is not None:
        request.state.voucher_cached_until = int(cached_session_exp)

    return VerifiedS2SRequest(
        origin_domain=origin_domain,
        target_domain=target_domain,
        key_id=key_id,
        peer=peer,
        raw_body=raw_body,
        trust_tier=trust_tier,
        voucher_api_base_url=voucher_api_base_url,
        timestamp=ts_val,
        nonce=nonce,
        voucher_issuer_nexus_id=voucher_issuer_nexus_id,
        voucher_domain_first_seen_at=voucher_domain_first_seen_at,
        voucher_admission_tier=voucher_admission_tier,
    )


async def mint_guest_passport(
    *,
    server_sig_priv: bytes,
    server_sig_fp_hex: str,
    iss: str,
    aud: str,
    sub: UUID,
    username: str,
    display_name: str,
    device_id: UUID,
    ik_sig_pub: bytes,
    dk_kem_pub: bytes,
    device_self_sig: bytes,
    fingerprint_sha384: str,
    ttl_seconds: int = PASSPORT_MAX_TTL_SECONDS,
    channel_id: UUID | None = None,
    jti: str | None = None,
    party_id: str | None = None,
    party_size: int | None = None,
) -> tuple[str, int, int, str]:
    """Mint a short-lived compact PQ Guest Passport ``cfp1.<hdr>.<payload>.<sig>``."""
    bounded_ttl = max(1, min(int(ttl_seconds), PASSPORT_MAX_TTL_SECONDS))
    now_ts = int(time.time())
    exp_ts = now_ts + bounded_ttl
    passport_jti = jti or str(uuid4())
    iss_norm = iss.strip().lower()
    aud_norm = aud.strip().lower()
    user_norm = username.strip().lower()

    header = {
        "alg": PASSPORT_ALG,
        "typ": PASSPORT_TYP,
        "kid": server_sig_fp_hex.lower(),
    }
    payload: dict[str, Any] = {
        "iss": iss_norm,
        "aud": aud_norm,
        "sub": str(sub),
        "username": user_norm,
        "handle": f"{user_norm}@{iss_norm}",
        "display_name": display_name,
        "device_id": str(device_id),
        "ik_sig_pub": b64_encode(ik_sig_pub),
        "dk_kem_pub": b64_encode(dk_kem_pub),
        "device_self_sig": b64_encode(device_self_sig),
        "fingerprint_sha384": fingerprint_sha384.lower(),
        "iat": now_ts,
        "exp": exp_ts,
        "jti": passport_jti,
    }
    if channel_id is not None:
        payload["channel_id"] = str(channel_id)
    if party_id is not None:
        payload["party_id"] = str(party_id).strip().lower()
    if party_size is not None:
        payload["party_size"] = int(party_size)

    hdr_b64 = _b64url_encode(
        json.dumps(header, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    pld_b64 = _b64url_encode(
        json.dumps(payload, separators=(",", ":"), sort_keys=True).encode("utf-8")
    )
    signing_input = f"{hdr_b64}.{pld_b64}".encode("ascii")
    sig_bytes = await sig_sign_async(
        server_sig_priv,
        signing_input,
        domain_prefix=GUEST_PASSPORT_SIG_DOMAIN,
    )
    sig_b64 = _b64url_encode(sig_bytes)
    return f"{PASSPORT_PREFIX}.{hdr_b64}.{pld_b64}.{sig_b64}", now_ts, exp_ts, passport_jti


async def verify_guest_passport_token(
    token: str,
    *,
    expected_aud: str,
    peer_sig_public_key: bytes,
    expected_kid: str | None = None,
    now_ts: int | None = None,
) -> dict[str, Any]:
    """Parse and strictly verify a compact PQ Guest Passport token."""
    parts = token.strip().split(".")
    if len(parts) != 4 or parts[0] != PASSPORT_PREFIX:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed guest passport format",
        )
    _, hdr_b64, pld_b64, sig_b64 = parts
    try:
        header = json.loads(_b64url_decode(hdr_b64).decode("utf-8"))
        payload = json.loads(_b64url_decode(pld_b64).decode("utf-8"))
        sig_bytes = _b64url_decode(sig_b64)
    except (ValueError, UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Malformed guest passport encoding",
        ) from exc

    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid guest passport JSON structure",
        )
    if header.get("alg") != PASSPORT_ALG or header.get("typ") != PASSPORT_TYP:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Unsupported guest passport algorithm or type",
        )
    if len(peer_sig_public_key) != HYBRID_SIG_PUB_LEN:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid peer server signing public key",
        )
    actual_fp = sig_fingerprint_sha384(peer_sig_public_key).hex().lower()
    kid = str(header.get("kid") or "").lower()
    if expected_kid is not None and not hmac.compare_digest(expected_kid.lower(), actual_fp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Peer key fingerprint mismatch",
        )
    if not kid or not hmac.compare_digest(kid, actual_fp):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport kid mismatch",
        )
    if len(sig_bytes) != HYBRID_SIG_LEN:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid guest passport signature length",
        )

    signing_input = f"{hdr_b64}.{pld_b64}".encode("ascii")
    if not await sig_verify_async(
        peer_sig_public_key,
        signing_input,
        sig_bytes,
        domain_prefix=GUEST_PASSPORT_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid guest passport hybrid signature",
        )

    aud = str(payload.get("aud") or "").strip().lower()
    if aud != expected_aud.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport audience mismatch",
        )
    try:
        iat = int(payload["iat"])
        exp = int(payload["exp"])
    except (KeyError, TypeError, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport missing valid iat/exp",
        ) from exc

    if exp <= iat or (exp - iat) > PASSPORT_MAX_TTL_SECONDS:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport TTL exceeds maximum 300 seconds",
        )
    ref_now = int(time.time()) if now_ts is None else int(now_ts)
    if iat > ref_now + S2S_MAX_CLOCK_SKEW_SECONDS or exp <= ref_now:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport is expired or not yet valid",
        )
    jti_val = payload.get("jti")
    if (
        not isinstance(jti_val, str)
        or not jti_val.strip()
        or len(jti_val.strip()) > PASSPORT_MAX_JTI_LEN
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport missing valid jti",
        )
    return payload

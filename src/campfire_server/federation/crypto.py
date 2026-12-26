"""Cryptographic primitives for Phase 8 S2S federation & PQ Guest Passports."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import secrets
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final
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
from campfire_server.security.tokens import b64_encode, decode_b64_bytes

S2S_MAX_CLOCK_SKEW_SECONDS: Final[int] = 300
S2S_NONCE_TTL_SECONDS: Final[int] = 600
PASSPORT_PREFIX: Final[str] = "cfp1"
PASSPORT_MAX_TTL_SECONDS: Final[int] = 300
PASSPORT_ALG: Final[str] = "Ed25519+ML-DSA-65"
PASSPORT_TYP: Final[str] = "cf-passport+jwt"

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
    body_hash = sha384_hex(raw_body)
    canonical = (
        f"{method.upper()}|{path_with_query}|{origin_domain.strip().lower()}|"
        f"{target_domain.strip().lower()}|{timestamp}|{nonce}|{body_hash}"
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


async def verify_s2s_request(
    request: Request,
    db: AsyncSession,
    *,
    require_peered: bool = False,
) -> VerifiedS2SRequest:
    """Verify an inbound S2S request fail-closed (kill-switch, skew, replay, PQ sig)."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="federation_disabled",
        )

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
    if len(nonce) < 8 or len(nonce) > 128:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid federation nonce length",
        )
    if len(key_id) != 96:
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

    # Check domain blocklist first (fail-closed regardless of peer or policy).
    domain_rule = await db.get(FederatedDomainRule, origin_domain)
    if domain_rule is not None and domain_rule.rule == "block":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Origin domain is blocked",
        )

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
        if require_peered or server_cfg.dm_federation_policy != "open":
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Origin domain is not a trusted peer",
            )
        # In 'open' policy only, perform SSRF-hardened discovery of the origin server key.
        from campfire_server.federation.service import discover_and_verify_peer

        discovered = await discover_and_verify_peer(
            request,
            domain=origin_domain,
            base_url=None,
        )
        if not hmac.compare_digest(discovered.fingerprint_sha384.lower(), key_id):
            raise HTTPException(
                status_code=status.HTTP_401_UNAUTHORIZED,
                detail="Federation key ID does not match discovered origin key",
            )
        origin_pub_key = discovered.server_sig_public_key

    raw_body = await request.body()
    path_with_query = request.url.path
    if request.url.query:
        path_with_query = f"{path_with_query}?{request.url.query}"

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
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid hybrid S2S request signature",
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

    return VerifiedS2SRequest(
        origin_domain=origin_domain,
        target_domain=target_domain,
        key_id=key_id,
        peer=peer,
        raw_body=raw_body,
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
    if not isinstance(payload.get("jti"), str) or not payload["jti"].strip():
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Guest passport missing jti",
        )
    return payload

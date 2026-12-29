"""JWT access tokens, opaque refresh/reset tokens, dummy salt, and wire helpers."""

from __future__ import annotations

import base64
import binascii
import functools
import hashlib
import hmac
import secrets
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from uuid import UUID, uuid4

import jwt
from fastapi import HTTPException, status

from campfire_server.pqc import (
    ARGON2_MAX_MEMORY_KIB,
    ARGON2_MAX_PARALLELISM,
    ARGON2_MAX_TIME_COST,
    ARGON2_MEMORY_KIB,
    ARGON2_MIN_MEMORY_KIB,
    ARGON2_MIN_PARALLELISM,
    ARGON2_MIN_TIME_COST,
    ARGON2_PARALLELISM,
    ARGON2_SALT_LEN,
    ARGON2_TIME_COST,
    SERVER_SECRET_INFO_PREFIX,
    derive_server_subkey,
    hkdf_sha384,
)

JWT_ALGORITHM: Final[str] = "HS384"
JWT_ACCESS_PURPOSE: Final[str] = "jwt_access"
JWT_HMAC_KEY_LEN: Final[int] = 48  # RFC 7518 Section 3.2 minimum for HS384
DUMMY_AUTH_SALT_PURPOSE: Final[str] = "dummy_auth_salt"
DUMMY_RECOVERY_SALT_PURPOSE: Final[str] = "dummy_recovery_salt"
DEVICE_SELF_SIG_DOMAIN: Final[bytes] = b"campfire-device-sig-v1|"

DEFAULT_KDF_PARAMS: Final[dict[str, Any]] = {
    "alg": "argon2id",
    "memory_kib": ARGON2_MEMORY_KIB,
    "time_cost": ARGON2_TIME_COST,
    "parallelism": ARGON2_PARALLELISM,
}


def ensure_utc(dt: datetime) -> datetime:
    """Normalize a datetime loaded from PostgreSQL or SQLite to timezone-aware UTC."""
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


@functools.lru_cache(maxsize=64)
def derive_jwt_signing_key(secret_key_bytes: bytes) -> bytes:
    """Derive a 48-byte HS384 signing key (RFC 7518 Section 3.2) from ``jwt_access`` subkey."""
    base_subkey = derive_server_subkey(secret_key_bytes, JWT_ACCESS_PURPOSE)
    return hkdf_sha384(
        ikm=base_subkey,
        salt=b"",
        info=SERVER_SECRET_INFO_PREFIX + b"jwt_access:hs384",
        length=JWT_HMAC_KEY_LEN,
    )


def create_access_token(
    *,
    secret_key_bytes: bytes,
    user_id: UUID,
    device_id: UUID,
    session_id: UUID,
    role: str,
    ttl_seconds: int,
    scoped_channel_id: UUID | None = None,
) -> tuple[str, str]:
    """Mint an HS384 JWT access token bound to ``sub``, ``did``, ``sid``, ``role``, and ``jti``.

    Optional ``scoped_channel_id`` is encoded under ``gch`` so guest passport channel
    restrictions survive server restarts. Returns ``(encoded_jwt, jti)``.
    """
    now = datetime.now(UTC)
    jti = str(uuid4())
    signing_key = derive_jwt_signing_key(secret_key_bytes)
    payload: dict[str, Any] = {
        "sub": str(user_id),
        "did": str(device_id),
        "sid": str(session_id),
        "role": role,
        "jti": jti,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(seconds=ttl_seconds)).timestamp()),
    }
    if scoped_channel_id is not None:
        payload["gch"] = str(scoped_channel_id)
    encoded = jwt.encode(payload, signing_key, algorithm=JWT_ALGORITHM)
    return encoded, jti


def verify_access_token(*, secret_key_bytes: bytes, token: str) -> dict[str, Any]:
    """Verify and decode an HS384 JWT access token; raises ``jwt.PyJWTError`` on failure."""
    signing_key = derive_jwt_signing_key(secret_key_bytes)
    decoded = jwt.decode(
        token,
        signing_key,
        algorithms=[JWT_ALGORITHM],
        options={"require": ["sub", "did", "sid", "role", "jti", "iat", "exp"]},
    )
    return dict(decoded)


BOT_TOKEN_PREFIX: Final[str] = "cfb_"  # noqa: S105


def generate_opaque_token(nbytes: int = 48) -> str:
    """Generate a URL-safe high-entropy opaque token (default 48 random bytes)."""
    return secrets.token_urlsafe(nbytes)


def generate_bot_token() -> tuple[str, str, str]:
    """Generate a ``cfb_`` scoped bot token returning ``(token, prefix, sha384_hex)``."""
    token = f"{BOT_TOKEN_PREFIX}{secrets.token_urlsafe(32)}"
    return token, token[:12], hash_opaque_token(token)


def hash_opaque_token(token: str) -> str:
    """Return the lowercase 96-character hex SHA-384 digest of an opaque token."""
    return hashlib.sha384(token.encode("utf-8")).hexdigest()


def hash_invite_code(code: str) -> str:
    """Return the lowercase 96-character hex SHA-384 digest of an invite code."""
    return hash_opaque_token(code)


def invite_code_prefix(code: str) -> str:
    """Return a non-secret display prefix (first 8 chars + '...') for an invite code."""
    return f"{code[:8]}..."


def compute_dummy_auth_salt(secret_key_bytes: bytes, username_lower: str) -> bytes:
    """Derive a deterministic 16-byte dummy salt for unknown usernames.

    ``HMAC-SHA384(derive_server_subkey(secret_key, "dummy_auth_salt"), username_lower)[:16]``
    """
    subkey = derive_server_subkey(secret_key_bytes, DUMMY_AUTH_SALT_PURPOSE)
    digest = hmac.new(subkey, username_lower.encode("utf-8"), hashlib.sha384).digest()
    return digest[:ARGON2_SALT_LEN]


def compute_dummy_recovery_salt(secret_key_bytes: bytes, username_lower: str) -> bytes:
    """Derive a deterministic 16-byte dummy recovery salt for unknown/inactive usernames.

    Uses a dedicated server subkey purpose (``dummy_recovery_salt``) distinct from
    ``dummy_auth_salt`` so login and recovery salts cannot be correlated.
    """
    subkey = derive_server_subkey(secret_key_bytes, DUMMY_RECOVERY_SALT_PURPOSE)
    digest = hmac.new(subkey, username_lower.encode("utf-8"), hashlib.sha384).digest()
    return digest[:ARGON2_SALT_LEN]


def build_device_self_sig_message(
    device_id: str | UUID,
    ik_sig_pub: bytes,
    dk_kem_pub: bytes,
) -> bytes:
    """Build canonical payload signed by a device's own ``IK_sig`` on registration.

    ``device_id_lower_utf8 || b"|" || ik_sig_pub (1984 B) || b"|" || dk_kem_pub (1216 B)``
    """
    return f"{str(device_id).lower()}|".encode() + ik_sig_pub + b"|" + dk_kem_pub


def b64_encode(data: bytes) -> str:
    """Encode raw bytes to standard RFC 4648 ASCII base64."""
    return base64.b64encode(data).decode("ascii")


def decode_b64_bytes(
    value: str,
    *,
    field_name: str,
    exact_len: int | None = None,
    min_len: int = 0,
    max_len: int | None = None,
) -> bytes:
    """Strictly decode RFC 4648 base64 and enforce exact or bounded byte length."""
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must be valid base64",
        ) from exc
    if exact_len is not None and len(raw) != exact_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must decode to exactly {exact_len} bytes, got {len(raw)}",
        )
    if len(raw) < min_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must decode to at least {min_len} bytes, got {len(raw)}",
        )
    if max_len is not None and len(raw) > max_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must decode to at most {max_len} bytes, got {len(raw)}",
        )
    return raw


def validate_kdf_params(params: dict[str, Any]) -> dict[str, Any]:
    """Validate client-supplied Argon2id KDF parameters against CampfireCrypto v1 bounds."""
    alg = params.get("alg")
    if alg != "argon2id":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="kdf_params_json.alg must be 'argon2id'",
        )
    memory_kib = params.get("memory_kib")
    time_cost = params.get("time_cost")
    parallelism = params.get("parallelism")
    if (
        isinstance(memory_kib, bool)
        or not isinstance(memory_kib, int)
        or not (ARGON2_MIN_MEMORY_KIB <= memory_kib <= ARGON2_MAX_MEMORY_KIB)
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"kdf_params_json.memory_kib must be an integer in "
                f"[{ARGON2_MIN_MEMORY_KIB}, {ARGON2_MAX_MEMORY_KIB}]"
            ),
        )
    if (
        isinstance(time_cost, bool)
        or not isinstance(time_cost, int)
        or not (ARGON2_MIN_TIME_COST <= time_cost <= ARGON2_MAX_TIME_COST)
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"kdf_params_json.time_cost must be an integer in "
                f"[{ARGON2_MIN_TIME_COST}, {ARGON2_MAX_TIME_COST}]"
            ),
        )
    if (
        isinstance(parallelism, bool)
        or not isinstance(parallelism, int)
        or not (ARGON2_MIN_PARALLELISM <= parallelism <= ARGON2_MAX_PARALLELISM)
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                f"kdf_params_json.parallelism must be an integer in "
                f"[{ARGON2_MIN_PARALLELISM}, {ARGON2_MAX_PARALLELISM}]"
            ),
        )
    return {
        "alg": "argon2id",
        "memory_kib": memory_kib,
        "time_cost": time_cost,
        "parallelism": parallelism,
    }

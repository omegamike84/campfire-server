"""Pure-Python RFC 6238 TOTP MFA, backup codes, and encrypted email helpers.

Zero plaintext invariant:
- TOTP secrets are encrypted at rest with ``AES-256-GCM`` under
  ``HKDF-SHA384(CAMPFIRE_SECRET_KEY, "campfire-server-secret-v1|totp|" || user_id)``.
- Pending enrollment secrets are carried in short-lived AES-256-GCM encrypted
  tokens bound to ``user_id`` so concurrent browser tabs never collide.
- Backup codes are stored strictly as domain-separated ``HMAC-SHA384`` hex digests.
- Optional recovery email addresses are stored strictly as ``AES-256-GCM``
  ciphertext paired with a lowercase blind-index ``HMAC-SHA384``.
"""

from __future__ import annotations

import base64
import binascii
import hashlib
import hmac
import json
import secrets
import struct
import time
from typing import Final
from urllib.parse import quote
from uuid import UUID

from campfire_server.pqc import (
    AES256GCM_KEY_LEN,
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    SERVER_SECRET_INFO_PREFIX,
    PqcDecryptionError,
    aead_decrypt,
    aead_encrypt,
    derive_server_subkey,
    hkdf_sha384,
)

TOTP_SECRET_BYTES: Final[int] = 20  # 160-bit CSPRNG secret (RFC 4226 / 6238 recommended)
TOTP_PERIOD_SECONDS: Final[int] = 30
TOTP_DIGITS: Final[int] = 6
TOTP_DEFAULT_WINDOW: Final[int] = 1
PENDING_ENROLLMENT_TTL_SECONDS: Final[int] = 600

BACKUP_CODE_COUNT: Final[int] = 10
BACKUP_CODE_CHARSET: Final[str] = "ABCDEFGHJKLMNPQRSTUVWXYZ23456789"  # Unambiguous 32-char set
BACKUP_CODE_GROUP_LEN: Final[int] = 4

EMAIL_LOOKUP_PURPOSE: Final[str] = "email_lookup"
_HMAC_SHA384_KEY_LEN: Final[int] = 48


def _norm_user_id(user_id: UUID | str) -> str:
    return str(user_id).lower()


def _derive_user_scoped_key(
    secret_key_bytes: bytes,
    namespace: str,
    user_id: UUID | str,
    *,
    length: int = AES256GCM_KEY_LEN,
) -> tuple[bytes, bytes]:
    if len(secret_key_bytes) < 32:
        raise ValueError("secret_key_bytes must be at least 32 bytes")
    info = SERVER_SECRET_INFO_PREFIX + f"{namespace}|{_norm_user_id(user_id)}".encode()
    key = hkdf_sha384(
        ikm=secret_key_bytes,
        salt=b"",
        info=info,
        length=length,
    )
    return key, info


def _encrypt_user_blob(
    secret_key_bytes: bytes,
    namespace: str,
    user_id: UUID | str,
    plaintext: bytes,
) -> bytes:
    key, aad = _derive_user_scoped_key(secret_key_bytes, namespace, user_id)
    nonce = secrets.token_bytes(AES256GCM_NONCE_LEN)
    return nonce + aead_encrypt(key, nonce, plaintext, aad)


def _decrypt_user_blob(
    secret_key_bytes: bytes,
    namespace: str,
    user_id: UUID | str,
    blob: bytes,
) -> bytes:
    if len(blob) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
        raise PqcDecryptionError("Encrypted user secret blob too short")
    key, aad = _derive_user_scoped_key(secret_key_bytes, namespace, user_id)
    nonce = blob[:AES256GCM_NONCE_LEN]
    ciphertext = blob[AES256GCM_NONCE_LEN:]
    return aead_decrypt(key, nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# RFC 6238 TOTP (HMAC-SHA1)
# ---------------------------------------------------------------------------


def generate_totp_secret(nbytes: int = TOTP_SECRET_BYTES) -> str:
    """Generate a CSPRNG base32 secret (unpadded RFC 4648 uppercase)."""
    if nbytes < 16:
        raise ValueError("TOTP secret must be at least 16 bytes (128 bits)")
    raw = secrets.token_bytes(nbytes)
    return base64.b32encode(raw).decode("ascii").rstrip("=")


def decode_base32_secret(secret_b32: str) -> bytes:
    """Decode an unpadded or padded RFC 4648 base32 secret."""
    cleaned = secret_b32.strip().replace(" ", "").upper()
    if not cleaned:
        raise ValueError("TOTP secret cannot be empty")
    padding = "=" * ((8 - (len(cleaned) % 8)) % 8)
    try:
        return base64.b32decode(cleaned + padding, casefold=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("Invalid base32 TOTP secret") from exc


def compute_totp(
    secret_b32: str,
    counter: int,
    *,
    digits: int = TOTP_DIGITS,
) -> str:
    """Compute an RFC 4226 / RFC 6238 HMAC-SHA1 OTP code for integer ``counter``."""
    if counter < 0:
        raise ValueError("TOTP counter must be non-negative")
    if digits not in (6, 7, 8):
        raise ValueError("TOTP digits must be 6, 7, or 8")
    key = decode_base32_secret(secret_b32)
    counter_bytes = struct.pack(">Q", counter)
    digest = hmac.new(key, counter_bytes, hashlib.sha1).digest()
    offset = digest[-1] & 0x0F
    code_int = struct.unpack(">I", digest[offset : offset + 4])[0] & 0x7FFFFFFF
    return str(code_int % (10**digits)).zfill(digits)


def verify_totp(
    secret_b32: str,
    code: str,
    *,
    now: float | None = None,
    window: int = TOTP_DEFAULT_WINDOW,
    last_used_step: int | None = None,
    period: int = TOTP_PERIOD_SECONDS,
    digits: int = TOTP_DIGITS,
) -> tuple[bool, int | None]:
    """Verify a TOTP code in constant time with strict monotonic replay rejection.

    Any time step ``<= last_used_step`` is strictly rejected.
    Returns ``(True, matched_step)`` on success or ``(False, None)`` on failure.
    """
    if window < 0:
        raise ValueError("window must be non-negative")
    if period <= 0:
        raise ValueError("period must be positive")
    cleaned = code.strip()
    if len(cleaned) != digits or not cleaned.isascii() or not cleaned.isdigit():
        return False, None

    ts = time.time() if now is None else now
    current_step = int(ts // period)

    matched_step: int | None = None
    for delta in range(-window, window + 1):
        step = current_step + delta
        if step < 0:
            continue
        expected = compute_totp(secret_b32, step, digits=digits)
        if hmac.compare_digest(expected, cleaned):
            # Reject replayed or older steps even when code matches.
            if last_used_step is not None and step <= last_used_step:
                continue
            if matched_step is None or step > matched_step:
                matched_step = step

    if matched_step is None:
        return False, None
    return True, matched_step


def build_otpauth_uri(
    secret_b32: str,
    username: str,
    issuer: str,
    *,
    period: int = TOTP_PERIOD_SECONDS,
    digits: int = TOTP_DIGITS,
) -> str:
    """Build a properly URL-encoded ``otpauth://totp/...`` provisioning URI."""
    clean_issuer = issuer.strip() or "Campfire"
    clean_user = username.strip()
    label = f"{quote(clean_issuer, safe='')}:{quote(clean_user, safe='')}"
    secret_param = quote(secret_b32.strip().rstrip("=").upper(), safe="")
    issuer_param = quote(clean_issuer, safe="")
    return (
        f"otpauth://totp/{label}"
        f"?secret={secret_param}"
        f"&issuer={issuer_param}"
        f"&algorithm=SHA1"
        f"&digits={digits}"
        f"&period={period}"
    )


# ---------------------------------------------------------------------------
# At-rest encryption for TOTP secrets & short-lived pending enrollment tokens
# ---------------------------------------------------------------------------


def encrypt_totp_secret(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    secret_b32: str,
) -> bytes:
    """Encrypt a user's base32 TOTP secret using AES-256-GCM bound to ``user_id``."""
    canonical = secret_b32.strip().upper().rstrip("=")
    if not canonical:
        raise ValueError("TOTP secret cannot be empty")
    return _encrypt_user_blob(secret_key_bytes, "totp", user_id, canonical.encode("ascii"))


def decrypt_totp_secret(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    blob: bytes,
) -> str:
    """Decrypt a user's base32 TOTP secret produced by ``encrypt_totp_secret``."""
    raw = _decrypt_user_blob(secret_key_bytes, "totp", user_id, blob)
    return raw.decode("ascii")


def create_pending_enrollment_token(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    secret_b32: str,
    *,
    ttl_seconds: int = PENDING_ENROLLMENT_TTL_SECONDS,
    now: float | None = None,
) -> str:
    """Encrypt a short-lived pending TOTP enrollment token bound to ``user_id``."""
    ts = int(time.time() if now is None else now)
    payload = json.dumps(
        {
            "uid": _norm_user_id(user_id),
            "secret": secret_b32.strip().upper().rstrip("="),
            "exp": ts + ttl_seconds,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    blob = _encrypt_user_blob(secret_key_bytes, "totp_pending", user_id, payload)
    return base64.urlsafe_b64encode(blob).decode("ascii").rstrip("=")


def parse_pending_enrollment_token(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    token: str,
    *,
    now: float | None = None,
) -> str:
    """Decrypt and validate a pending enrollment token, returning its base32 secret."""
    cleaned = token.strip()
    padding = "=" * ((4 - (len(cleaned) % 4)) % 4)
    try:
        blob = base64.urlsafe_b64decode(cleaned + padding)
        raw = _decrypt_user_blob(secret_key_bytes, "totp_pending", user_id, blob)
        data = json.loads(raw.decode("utf-8"))
    except (binascii.Error, PqcDecryptionError, UnicodeDecodeError, ValueError) as exc:
        raise ValueError("Invalid pending MFA enrollment token") from exc

    if not isinstance(data, dict):
        raise ValueError("Invalid pending MFA enrollment token payload")
    if data.get("uid") != _norm_user_id(user_id):
        raise ValueError("Pending MFA enrollment token does not match user")
    exp = data.get("exp")
    ts = int(time.time() if now is None else now)
    if not isinstance(exp, int) or exp <= ts:
        raise ValueError("Pending MFA enrollment token has expired")
    secret = data.get("secret")
    if not isinstance(secret, str) or not secret:
        raise ValueError("Pending MFA enrollment token is missing secret")
    return secret


# ---------------------------------------------------------------------------
# Backup codes (10x XXXX-XXXX, hashed with domain-separated HMAC-SHA384)
# ---------------------------------------------------------------------------


def generate_backup_codes(count: int = BACKUP_CODE_COUNT) -> list[str]:
    """Generate ``count`` unambiguous ``XXXX-XXXX`` recovery backup codes."""
    codes: list[str] = []
    for _ in range(count):
        left = "".join(secrets.choice(BACKUP_CODE_CHARSET) for _ in range(BACKUP_CODE_GROUP_LEN))
        right = "".join(secrets.choice(BACKUP_CODE_CHARSET) for _ in range(BACKUP_CODE_GROUP_LEN))
        codes.append(f"{left}-{right}")
    return codes


def normalize_backup_code(code: str) -> str:
    """Canonicalize user-entered backup code (strip, uppercase, remove '-' and spaces)."""
    return code.strip().upper().replace("-", "").replace(" ", "")


def hash_backup_code(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    code: str,
) -> str:
    """Compute a user- and server-secret-bound HMAC-SHA384 hex digest of a backup code."""
    normalized = normalize_backup_code(code)
    if not normalized:
        raise ValueError("Backup code cannot be empty")
    key, _ = _derive_user_scoped_key(
        secret_key_bytes,
        "mfa_backup",
        user_id,
        length=_HMAC_SHA384_KEY_LEN,
    )
    return hmac.new(key, normalized.encode("utf-8"), hashlib.sha384).hexdigest()


def verify_backup_code_hash(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    candidate_code: str,
    stored_hash: str,
) -> bool:
    """Constant-time verification of a candidate backup code against its stored HMAC."""
    normalized = normalize_backup_code(candidate_code)
    if len(normalized) != BACKUP_CODE_GROUP_LEN * 2:
        return False
    expected = hash_backup_code(secret_key_bytes, user_id, normalized)
    return hmac.compare_digest(expected, stored_hash.strip().lower())


# ---------------------------------------------------------------------------
# Encrypted optional recovery email + blind-index HMAC
# ---------------------------------------------------------------------------


def normalize_email(email: str) -> str:
    """Lowercase and strip an email address."""
    return email.strip().lower()


def encrypt_email(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    email: str,
) -> bytes:
    """Encrypt a normalized email address under ``user_id``-scoped AES-256-GCM."""
    normalized = normalize_email(email)
    if not normalized:
        raise ValueError("Email cannot be empty")
    return _encrypt_user_blob(secret_key_bytes, "email", user_id, normalized.encode("utf-8"))


def decrypt_email(
    secret_key_bytes: bytes,
    user_id: UUID | str,
    blob: bytes,
) -> str:
    """Decrypt an email address encrypted by ``encrypt_email``."""
    raw = _decrypt_user_blob(secret_key_bytes, "email", user_id, blob)
    return raw.decode("utf-8")


def compute_email_lookup_hmac(secret_key_bytes: bytes, email: str) -> bytes:
    """Compute a blind-index ``HMAC-SHA384`` over the lowercase stripped email."""
    normalized = normalize_email(email)
    if not normalized:
        raise ValueError("Email cannot be empty")
    subkey = derive_server_subkey(secret_key_bytes, EMAIL_LOOKUP_PURPOSE)
    return hmac.new(subkey, normalized.encode("utf-8"), hashlib.sha384).digest()

"""CampfireCrypto v1 — Post-Quantum Hybrid Cryptographic Primitives.

Implements the cross-language CampfireCrypto v1 wire specification
(``pqc_suite_version = "mlkem768-mldsa65-aes256gcm-v1"``) using:

- OpenSSL 3.5+ / 4.x ``libcrypto`` (via ``ctypes``) for NIST FIPS 203
  ``ML-KEM-768`` and NIST FIPS 204 ``ML-DSA-65``
- ``cryptography`` (OpenSSL-backed) for ``X25519``, ``Ed25519``,
  ``AES-256-GCM``, ``HKDF-SHA384``, and ``SHA-384``
- ``argon2-cffi`` for ``Argon2id`` password/recovery KDF and server-side
  ``auth_secret`` hashing

No custom cryptographic primitives are implemented here.
"""

from __future__ import annotations

import asyncio
import base64
import ctypes
import ctypes.util
import functools
import hashlib
import hmac
import json
import os
import re
import struct
import threading
import weakref
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from urllib.parse import urlsplit
from uuid import UUID

import argon2
from argon2.low_level import Type as Argon2Type
from argon2.low_level import hash_secret_raw
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives.asymmetric.x25519 import (
    X25519PrivateKey,
    X25519PublicKey,
)
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

# ---------------------------------------------------------------------------
# Protocol & Wire-Format Constants (MUST match campfire-client byte-for-byte)
# ---------------------------------------------------------------------------

PQC_SUITE_VERSION: Final[str] = "mlkem768-mldsa65-aes256gcm-v1"

# Hybrid KEM: X25519 (RFC 7748) + ML-KEM-768 (NIST FIPS 203)
X25519_PUB_LEN: Final[int] = 32
X25519_PRIV_LEN: Final[int] = 32
X25519_SS_LEN: Final[int] = 32

MLKEM768_PUB_LEN: Final[int] = 1184
MLKEM768_PRIV_LEN: Final[int] = 2400
MLKEM768_CT_LEN: Final[int] = 1088
MLKEM768_SS_LEN: Final[int] = 32

HYBRID_KEM_PUB_LEN: Final[int] = X25519_PUB_LEN + MLKEM768_PUB_LEN  # 1216 B
HYBRID_KEM_PRIV_LEN: Final[int] = X25519_PRIV_LEN + MLKEM768_PRIV_LEN  # 2432 B
HYBRID_KEM_CT_LEN: Final[int] = X25519_PUB_LEN + MLKEM768_CT_LEN  # 1120 B
HYBRID_KEM_SS_LEN: Final[int] = 32

# Hybrid Signatures: Ed25519 (RFC 8032) + ML-DSA-65 (NIST FIPS 204)
ED25519_PUB_LEN: Final[int] = 32
ED25519_PRIV_LEN: Final[int] = 32
ED25519_SIG_LEN: Final[int] = 64

MLDSA65_PUB_LEN: Final[int] = 1952
MLDSA65_PRIV_LEN: Final[int] = 4032
MLDSA65_SIG_LEN: Final[int] = 3309

HYBRID_SIG_PUB_LEN: Final[int] = ED25519_PUB_LEN + MLDSA65_PUB_LEN  # 1984 B
HYBRID_SIG_PRIV_LEN: Final[int] = ED25519_PRIV_LEN + MLDSA65_PRIV_LEN  # 4064 B
HYBRID_SIG_LEN: Final[int] = ED25519_SIG_LEN + MLDSA65_SIG_LEN  # 3373 B

# Symmetric AEAD & Digests
AES256GCM_KEY_LEN: Final[int] = 32
AES256GCM_NONCE_LEN: Final[int] = 12
AES256GCM_TAG_LEN: Final[int] = 16
FINGERPRINT_SHA384_LEN: Final[int] = 48

# Argon2id Client Password/Recovery KDF Parameters & Bounds
ARGON2_MEMORY_KIB: Final[int] = 65536
ARGON2_TIME_COST: Final[int] = 3
ARGON2_PARALLELISM: Final[int] = 4
ARGON2_MIN_MEMORY_KIB: Final[int] = 65536
ARGON2_MAX_MEMORY_KIB: Final[int] = 1_048_576
ARGON2_MIN_TIME_COST: Final[int] = 3
ARGON2_MAX_TIME_COST: Final[int] = 20
ARGON2_MIN_PARALLELISM: Final[int] = 1
ARGON2_MAX_PARALLELISM: Final[int] = 16
ARGON2_HASH_LEN: Final[int] = 32
ARGON2_SALT_LEN: Final[int] = 16

_ZERO_X25519_BYTES: Final[bytes] = b"\x00" * X25519_SS_LEN

# Domain Separation Labels
KEM_HKDF_SALT: Final[bytes] = b"campfire-hybrid-kem-v1"
OBJ_KEY_INFO_PREFIX: Final[bytes] = b"campfire-obj-key-v1:"
MSG_AAD_PREFIX: Final[bytes] = b"campfire-msg-aad-v1|"
MSG_SIG_DOMAIN: Final[bytes] = b"campfire-msg-sig-v1|"
MSG_EDIT_AAD_PREFIX: Final[bytes] = b"campfire-msg-edit-aad-v1|"
MSG_EDIT_SIG_DOMAIN: Final[bytes] = b"campfire-msg-edit-sig-v1|"
POLL_QUESTION_AAD_PREFIX: Final[bytes] = b"campfire-poll-q-aad-v1|"
POLL_OPTION_AAD_PREFIX: Final[bytes] = b"campfire-poll-opt-aad-v1|"
POLL_SIG_DOMAIN: Final[bytes] = b"campfire-poll-sig-v1|"
EMOJI_BLOB_AAD_PREFIX: Final[bytes] = b"campfire-emoji-blob-aad-v1|"
EMOJI_FEK_AAD_PREFIX: Final[bytes] = b"campfire-emoji-fek-aad-v1|"
EMOJI_SIG_DOMAIN: Final[bytes] = b"campfire-emoji-sig-v1|"
ROOM_PACK_SIG_DOMAIN: Final[bytes] = b"campfire-room-pack-sig-v1|"
JUKEBOX_SIG_DOMAIN: Final[bytes] = b"campfire-jukebox-sig-v1|"
AVATAR_ASSET_SIG_DOMAIN: Final[bytes] = b"campfire-avatar-asset-sig-v1|"
MEK_INFO_PREFIX: Final[bytes] = b"campfire-livekit-e2ee-v1|"
BOOTH_KEY_AAD_PREFIX: Final[bytes] = b"campfire-booth-key-v1|"
BOOTH_KEY_SIG_DOMAIN: Final[bytes] = b"campfire-booth-key-sig-v1|"
BOOTH_MEK_INFO_PREFIX: Final[bytes] = b"campfire-booth-mek-v1|"
CARTRIDGE_PACK_SIG_DOMAIN: Final[bytes] = b"campfire-cartridge-pack-sig-v1|"
TABLE_STATE_AAD_PREFIX: Final[bytes] = b"campfire-table-state-v1|"
TABLE_STATE_SIG_DOMAIN: Final[bytes] = b"campfire-table-sig-v1|"
TABLE_SLICE_AAD_PREFIX: Final[bytes] = b"campfire-table-slice-v1|"
TABLE_SLICE_SIG_DOMAIN: Final[bytes] = b"campfire-table-slice-sig-v1|"
RNG_COMMIT_PREFIX: Final[bytes] = b"campfire-table-rng-commit-v1|"
RNG_SEED_PREFIX: Final[bytes] = b"campfire-table-rng-seed-v1|"
AUTH_SECRET_INFO: Final[bytes] = b"campfire-auth-v1"
VAULT_KEY_INFO: Final[bytes] = b"campfire-vault-v1"
RECOVERY_AUTH_INFO: Final[bytes] = b"campfire-recovery-auth-v1"
RECOVERY_VAULT_INFO: Final[bytes] = b"campfire-recovery-vault-v1"
RECOVERY_RESET_SIG_DOMAIN: Final[bytes] = b"campfire-recovery-reset-v1|"
RECOVERY_RESET_SIG_DOMAIN_V2: Final[bytes] = b"campfire-recovery-reset-v2|"
CEK_ENVELOPE_AAD_PREFIX: Final[bytes] = b"campfire-cek-env-aad-v1|"
CEK_ENVELOPE_SIG_DOMAIN: Final[bytes] = b"campfire-cek-env-sig-v1|"
SERVER_SECRET_INFO_PREFIX: Final[bytes] = b"campfire-server-secret-v1|"
FED_S2S_SIG_DOMAIN: Final[bytes] = b"campfire-fed-s2s-v1|"
GUEST_PASSPORT_SIG_DOMAIN: Final[bytes] = b"campfire-guest-passport-v1|"
SERVER_CARD_SIG_DOMAIN: Final[bytes] = b"campfire-server-card-v1|"
WELL_KNOWN_SIG_DOMAIN: Final[bytes] = b"campfire-well-known-sig-v1|"
P2P_SIG_DOMAIN: Final[bytes] = b"campfire-p2p-sig-v1|"
SPARK_NOTE_AAD_PREFIX: Final[bytes] = b"campfire-spark-note-v1|"
SPARK_SIG_DOMAIN: Final[bytes] = b"campfire-spark-sig-v1|"
TRACE_META_AAD_PREFIX: Final[bytes] = b"campfire-trace-meta-v1|"
TRACE_BLOB_AAD_PREFIX: Final[bytes] = b"campfire-trace-blob-v1|"
TRACE_SIG_DOMAIN: Final[bytes] = b"campfire-trace-sig-v1|"
PARTY_WHISPER_AAD_PREFIX: Final[bytes] = b"campfire-party-whisper-v1|"
PARTY_WHISPER_SIG_DOMAIN: Final[bytes] = b"campfire-party-whisper-sig-v1|"
VISIT_KEY_AAD_PREFIX: Final[bytes] = b"campfire-visit-key-v1|"
VISIT_KEY_SIG_DOMAIN: Final[bytes] = b"campfire-visit-key-sig-v1|"
SENDER_CHAIN_INIT_PREFIX: Final[bytes] = b"campfire-sender-chain-v1|"
MSG_RATCHET_STEP_INFO: Final[bytes] = b"campfire-msg-ratchet-v1"
MSG_RATCHET_AAD_PREFIX: Final[bytes] = b"campfire-msg-ratchet-aad-v1|"
PREKEY_SIG_DOMAIN: Final[bytes] = b"campfire-prekey-sig-v1|"
PQXDH_SALT: Final[bytes] = b"campfire-pqxdh-v1"
SPQR_DH_RATCHET_INFO: Final[bytes] = b"campfire-dm-dh-ratchet-v1"
SPQR_PQ_RATCHET_INFO: Final[bytes] = b"campfire-dm-pq-ratchet-v1"
SPQR_CHAIN_STEP_INFO: Final[bytes] = b"campfire-dm-chain-v1"
FEDERATED_DM_NAMESPACE_UUID: Final[UUID] = UUID("6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f")

# Phase 15: Immortal Communities & Hearth Keeper domain separation prefixes
COMMUNITY_ROOT_DOMAIN: Final[bytes] = b"campfire-community-root-v1|"
COMMUNITY_MIGRATION_SIG_DOMAIN: Final[bytes] = b"campfire-community-migration-v1|"
COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN: Final[bytes] = b"campfire-community-quorum-update-v1|"
REPLICATION_LOG_SIG_DOMAIN: Final[bytes] = b"campfire-replication-log-v1|"
REPLICATION_GENESIS_PREV_HASH: Final[str] = "0" * 96
REPLICATION_ENTRY_TYPES: Final[frozenset[str]] = frozenset(
    {
        "channel_state",
        "identity_key",
        "cek_envelope",
        "message_ciphertext",
        "message_tombstone",
        "blob_manifest",
        "poll_ciphertext",
        "trace_ciphertext",
    }
)
MIN_COMMUNITY_STEWARDS: Final[int] = 1
MAX_COMMUNITY_STEWARDS: Final[int] = 16
MAX_MIGRATION_REASON_LEN: Final[int] = 256
MAX_ISSUED_AT_FUTURE_SKEW_SECONDS: Final[int] = 300
_HEX_SHA384_LOWER_PATTERN: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")
_STRICT_UTC_ISO_PATTERN: Final[re.Pattern[str]] = re.compile(
    r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d{1,6})?(?:Z|\+00:00)$"
)

# Phase 16: Merkle-Batch CEK Envelopes & Hybrid PQ-TreeKEM (O(log D))
PQC_TREEKEM_SUITE_VERSION: Final[str] = "mlkem768-mldsa65-aes256gcm-treekem-v2"
CEK_MERKLE_LEAF_DOMAIN: Final[bytes] = b"campfire-cek-merkle-leaf-v1|"
CEK_MERKLE_NODE_DOMAIN: Final[bytes] = b"campfire-cek-merkle-node-v1|"
CEK_MERKLE_BATCH_SIG_DOMAIN: Final[bytes] = b"campfire-cek-merkle-batch-sig-v1|"
TREEKEM_COMMIT_SIG_DOMAIN: Final[bytes] = b"campfire-treekem-commit-sig-v2|"
MERKLE_HASH_LEN: Final[int] = FINGERPRINT_SHA384_LEN  # 48 B (SHA-384)
MAX_MERKLE_PROOF_DEPTH: Final[int] = 32


def canonical_json_bytes(obj: Any) -> bytes:
    """Serialize ``obj`` to canonical compact UTF-8 JSON (``ensure_ascii=False``)."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )


def canonical_json_compact(obj: Any) -> str:
    """Serialize ``obj`` to canonical compact ASCII JSON with sorted keys."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


class PqcError(Exception):
    """Base error for CampfireCrypto operations."""


class PqcBackendError(PqcError):
    """Raised when the native OpenSSL 3.5+ PQC backend is unavailable or fails."""


class PqcDecryptionError(PqcError):
    """Raised when authenticated decryption fails (tampered ciphertext, tag, or AAD)."""


class CryptoOverloadedError(PqcError):
    """Raised when bounded Argon2id workers/queue are saturated (maps to HTTP 503)."""


@dataclass(frozen=True, slots=True)
class HybridKemKeypair:
    """Raw Hybrid X25519 + ML-KEM-768 keypair."""

    public_key: bytes  # 1216 B: x25519_pub (32 B) || mlkem768_pub (1184 B)
    private_key: bytes  # 2432 B: x25519_priv (32 B) || mlkem768_priv (2400 B)


@dataclass(frozen=True, slots=True)
class HybridSigKeypair:
    """Raw Hybrid Ed25519 + ML-DSA-65 keypair."""

    public_key: bytes  # 1984 B: ed25519_pub (32 B) || mldsa65_pub (1952 B)
    private_key: bytes  # 4064 B: ed25519_priv (32 B) || mldsa65_priv (4032 B)


@dataclass(frozen=True, slots=True)
class PasswordDerivedKeys:
    """Client-side Argon2id + HKDF-SHA384 separated auth and vault keys."""

    master: bytes  # 32 B
    auth_secret: bytes  # 32 B (sent over PQ TLS to server, re-hashed with Argon2id)
    vault_key: bytes  # 32 B (never leaves client)


@dataclass(frozen=True, slots=True)
class RecoveryDerivedKeys:
    """Client-side Argon2id + HKDF-SHA384 separated recovery auth and vault keys."""

    master: bytes  # 32 B
    recovery_auth_secret: bytes  # 32 B (sent over PQ TLS to server, re-hashed with Argon2id)
    recovery_vault_key: bytes  # 32 B (never leaves client)


@dataclass(frozen=True, slots=True)
class EncryptedMessage:
    """AES-256-GCM encrypted message payload bound to canonical AAD."""

    nonce: bytes  # 12 B
    ciphertext: bytes  # plaintext_len + 16 B GCM tag
    aad: bytes


# ---------------------------------------------------------------------------
# Native OpenSSL 3.5+ / 4.x libcrypto Backend (FIPS 203 ML-KEM-768 & FIPS 204 ML-DSA-65)
# ---------------------------------------------------------------------------


class _OpenSslPqcBackend:
    """Thin ctypes binding to OpenSSL 3.5+ / 4.x EVP ML-KEM-768 and ML-DSA-65."""

    def __init__(self) -> None:
        self._lib = self._load_libcrypto()
        self._bind_symbols()
        self.version: str = self._lib.OpenSSL_version(0).decode("utf-8", errors="replace")
        self._verify_pqc_support()

    @staticmethod
    def _load_libcrypto() -> ctypes.CDLL:
        candidates: list[str] = []
        env_path = os.environ.get("CAMPFIRE_LIBCRYPTO_PATH")
        if env_path:
            candidates.append(env_path)
        found = ctypes.util.find_library("crypto")
        if found:
            candidates.append(found)
        candidates.extend(
            [
                "libcrypto.so.4",
                "libcrypto.so.3",
                "libcrypto.so",
                "libcrypto.3.dylib",
                "libcrypto.dylib",
                "libcrypto-3-x64.dll",
            ]
        )
        errors: list[str] = []
        for name in candidates:
            try:
                return ctypes.CDLL(name)
            except OSError as exc:
                errors.append(f"{name}: {exc}")
        raise PqcBackendError(
            "Unable to load OpenSSL 3.5+ libcrypto for ML-KEM-768/ML-DSA-65: "
            + "; ".join(errors)
        )

    def _bind_symbols(self) -> None:
        lib = self._lib
        c_void_p = ctypes.c_void_p
        c_char_p = ctypes.c_char_p
        c_size_t = ctypes.c_size_t
        c_int = ctypes.c_int
        c_ulong = ctypes.c_ulong
        size_p = ctypes.POINTER(c_size_t)

        lib.OpenSSL_version.argtypes = [c_int]
        lib.OpenSSL_version.restype = c_char_p

        lib.ERR_get_error.argtypes = []
        lib.ERR_get_error.restype = c_ulong
        lib.ERR_error_string_n.argtypes = [c_ulong, c_char_p, c_size_t]
        lib.ERR_error_string_n.restype = None

        lib.EVP_PKEY_Q_keygen.argtypes = [c_void_p, c_char_p, c_char_p]
        lib.EVP_PKEY_Q_keygen.restype = c_void_p
        lib.EVP_PKEY_free.argtypes = [c_void_p]
        lib.EVP_PKEY_free.restype = None

        lib.EVP_PKEY_get_octet_string_param.argtypes = [
            c_void_p,
            c_char_p,
            c_void_p,
            c_size_t,
            size_p,
        ]
        lib.EVP_PKEY_get_octet_string_param.restype = c_int

        lib.EVP_PKEY_new_raw_public_key_ex.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_void_p,
            c_size_t,
        ]
        lib.EVP_PKEY_new_raw_public_key_ex.restype = c_void_p

        lib.EVP_PKEY_new_raw_private_key_ex.argtypes = [
            c_void_p,
            c_char_p,
            c_char_p,
            c_void_p,
            c_size_t,
        ]
        lib.EVP_PKEY_new_raw_private_key_ex.restype = c_void_p

        lib.EVP_PKEY_CTX_new_from_pkey.argtypes = [c_void_p, c_void_p, c_char_p]
        lib.EVP_PKEY_CTX_new_from_pkey.restype = c_void_p
        lib.EVP_PKEY_CTX_free.argtypes = [c_void_p]
        lib.EVP_PKEY_CTX_free.restype = None

        lib.EVP_PKEY_encapsulate_init.argtypes = [c_void_p, c_void_p]
        lib.EVP_PKEY_encapsulate_init.restype = c_int
        lib.EVP_PKEY_encapsulate.argtypes = [c_void_p, c_void_p, size_p, c_void_p, size_p]
        lib.EVP_PKEY_encapsulate.restype = c_int

        lib.EVP_PKEY_decapsulate_init.argtypes = [c_void_p, c_void_p]
        lib.EVP_PKEY_decapsulate_init.restype = c_int
        lib.EVP_PKEY_decapsulate.argtypes = [c_void_p, c_void_p, size_p, c_void_p, c_size_t]
        lib.EVP_PKEY_decapsulate.restype = c_int

        lib.EVP_MD_CTX_new.argtypes = []
        lib.EVP_MD_CTX_new.restype = c_void_p
        lib.EVP_MD_CTX_free.argtypes = [c_void_p]
        lib.EVP_MD_CTX_free.restype = None

        lib.EVP_DigestSignInit_ex.argtypes = [
            c_void_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_void_p,
        ]
        lib.EVP_DigestSignInit_ex.restype = c_int
        lib.EVP_DigestSign.argtypes = [c_void_p, c_void_p, size_p, c_void_p, c_size_t]
        lib.EVP_DigestSign.restype = c_int

        lib.EVP_DigestVerifyInit_ex.argtypes = [
            c_void_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_char_p,
            c_void_p,
            c_void_p,
        ]
        lib.EVP_DigestVerifyInit_ex.restype = c_int
        lib.EVP_DigestVerify.argtypes = [c_void_p, c_void_p, c_size_t, c_void_p, c_size_t]
        lib.EVP_DigestVerify.restype = c_int

    def _drain_errors(self) -> str:
        messages: list[str] = []
        buf = ctypes.create_string_buffer(256)
        while True:
            code = self._lib.ERR_get_error()
            if code == 0:
                break
            self._lib.ERR_error_string_n(code, buf, len(buf))
            messages.append(buf.value.decode("utf-8", errors="replace"))
        return "; ".join(messages) if messages else "unknown OpenSSL error"

    def _verify_pqc_support(self) -> None:
        for alg in (b"ML-KEM-768", b"ML-DSA-65"):
            pkey = self._lib.EVP_PKEY_Q_keygen(None, None, alg)
            if not pkey:
                raise PqcBackendError(
                    f"Loaded OpenSSL ({self.version}) does not support {alg.decode()}: "
                    f"{self._drain_errors()}. OpenSSL 3.5+ is required."
                )
            self._lib.EVP_PKEY_free(pkey)

    def _get_param_bytes(self, pkey: int, param: bytes, expected_len: int) -> bytes:
        out_len = ctypes.c_size_t(0)
        rc = self._lib.EVP_PKEY_get_octet_string_param(
            pkey, param, None, 0, ctypes.byref(out_len)
        )
        if rc != 1 or out_len.value != expected_len:
            raise PqcBackendError(
                f"Failed to query {param.decode()} length (rc={rc}, got={out_len.value}, "
                f"expected={expected_len}): {self._drain_errors()}"
            )
        buf = ctypes.create_string_buffer(out_len.value)
        rc = self._lib.EVP_PKEY_get_octet_string_param(
            pkey, param, buf, out_len.value, ctypes.byref(out_len)
        )
        if rc != 1 or out_len.value != expected_len:
            raise PqcBackendError(
                f"Failed to extract {param.decode()} bytes: {self._drain_errors()}"
            )
        return buf.raw

    # --- ML-KEM-768 (FIPS 203) ---

    def mlkem768_keygen(self) -> tuple[bytes, bytes]:
        pkey = self._lib.EVP_PKEY_Q_keygen(None, None, b"ML-KEM-768")
        if not pkey:
            raise PqcBackendError(f"ML-KEM-768 keygen failed: {self._drain_errors()}")
        try:
            pub = self._get_param_bytes(pkey, b"pub", MLKEM768_PUB_LEN)
            priv = self._get_param_bytes(pkey, b"priv", MLKEM768_PRIV_LEN)
            return pub, priv
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mlkem768_public_from_private(self, priv_bytes: bytes) -> bytes:
        if len(priv_bytes) != MLKEM768_PRIV_LEN:
            raise ValueError(
                f"ML-KEM-768 private key must be {MLKEM768_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-KEM-768", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(
                f"Failed to load ML-KEM-768 private key: {self._drain_errors()}"
            )
        try:
            return self._get_param_bytes(pkey, b"pub", MLKEM768_PUB_LEN)
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mlkem768_encapsulate(self, pub_bytes: bytes) -> tuple[bytes, bytes]:
        if len(pub_bytes) != MLKEM768_PUB_LEN:
            raise ValueError(
                f"ML-KEM-768 public key must be {MLKEM768_PUB_LEN} bytes, got {len(pub_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_public_key_ex(
            None, b"ML-KEM-768", None, pub_bytes, len(pub_bytes)
        )
        if not pkey:
            raise PqcBackendError(
                f"Invalid ML-KEM-768 public key: {self._drain_errors()}"
            )
        ctx = None
        try:
            ctx = self._lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
            if not ctx:
                raise PqcBackendError(
                    f"EVP_PKEY_CTX_new_from_pkey failed: {self._drain_errors()}"
                )
            if self._lib.EVP_PKEY_encapsulate_init(ctx, None) != 1:
                raise PqcBackendError(
                    f"ML-KEM-768 encapsulate_init failed: {self._drain_errors()}"
                )
            ct_len = ctypes.c_size_t(0)
            ss_len = ctypes.c_size_t(0)
            if (
                self._lib.EVP_PKEY_encapsulate(
                    ctx, None, ctypes.byref(ct_len), None, ctypes.byref(ss_len)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-KEM-768 encapsulate size query failed: {self._drain_errors()}"
                )
            if ct_len.value != MLKEM768_CT_LEN or ss_len.value != MLKEM768_SS_LEN:
                raise PqcBackendError(
                    f"Unexpected ML-KEM-768 sizes: ct={ct_len.value}, ss={ss_len.value}"
                )
            ct_buf = ctypes.create_string_buffer(ct_len.value)
            ss_buf = ctypes.create_string_buffer(ss_len.value)
            if (
                self._lib.EVP_PKEY_encapsulate(
                    ctx, ct_buf, ctypes.byref(ct_len), ss_buf, ctypes.byref(ss_len)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-KEM-768 encapsulate failed: {self._drain_errors()}"
                )
            return ct_buf.raw[: ct_len.value], ss_buf.raw[: ss_len.value]
        finally:
            if ctx:
                self._lib.EVP_PKEY_CTX_free(ctx)
            self._lib.EVP_PKEY_free(pkey)

    def mlkem768_decapsulate(self, priv_bytes: bytes, ct_bytes: bytes) -> bytes:
        if len(priv_bytes) != MLKEM768_PRIV_LEN:
            raise ValueError(
                f"ML-KEM-768 private key must be {MLKEM768_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        if len(ct_bytes) != MLKEM768_CT_LEN:
            raise ValueError(
                f"ML-KEM-768 ciphertext must be {MLKEM768_CT_LEN} bytes, got {len(ct_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-KEM-768", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(
                f"Invalid ML-KEM-768 private key: {self._drain_errors()}"
            )
        ctx = None
        try:
            ctx = self._lib.EVP_PKEY_CTX_new_from_pkey(None, pkey, None)
            if not ctx:
                raise PqcBackendError(
                    f"EVP_PKEY_CTX_new_from_pkey failed: {self._drain_errors()}"
                )
            if self._lib.EVP_PKEY_decapsulate_init(ctx, None) != 1:
                raise PqcBackendError(
                    f"ML-KEM-768 decapsulate_init failed: {self._drain_errors()}"
                )
            ss_len = ctypes.c_size_t(0)
            if (
                self._lib.EVP_PKEY_decapsulate(
                    ctx, None, ctypes.byref(ss_len), ct_bytes, len(ct_bytes)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-KEM-768 decapsulate size query failed: {self._drain_errors()}"
                )
            if ss_len.value != MLKEM768_SS_LEN:
                raise PqcBackendError(f"Unexpected ML-KEM-768 ss size: {ss_len.value}")
            ss_buf = ctypes.create_string_buffer(ss_len.value)
            if (
                self._lib.EVP_PKEY_decapsulate(
                    ctx, ss_buf, ctypes.byref(ss_len), ct_bytes, len(ct_bytes)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-KEM-768 decapsulate failed: {self._drain_errors()}"
                )
            return ss_buf.raw[: ss_len.value]
        finally:
            if ctx:
                self._lib.EVP_PKEY_CTX_free(ctx)
            self._lib.EVP_PKEY_free(pkey)

    # --- ML-DSA-65 (FIPS 204, pure mode with empty context string) ---

    def mldsa65_keygen(self) -> tuple[bytes, bytes]:
        pkey = self._lib.EVP_PKEY_Q_keygen(None, None, b"ML-DSA-65")
        if not pkey:
            raise PqcBackendError(f"ML-DSA-65 keygen failed: {self._drain_errors()}")
        try:
            pub = self._get_param_bytes(pkey, b"pub", MLDSA65_PUB_LEN)
            priv = self._get_param_bytes(pkey, b"priv", MLDSA65_PRIV_LEN)
            return pub, priv
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_public_from_private(self, priv_bytes: bytes) -> bytes:
        if len(priv_bytes) != MLDSA65_PRIV_LEN:
            raise ValueError(
                f"ML-DSA-65 private key must be {MLDSA65_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-DSA-65", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(
                f"Failed to load ML-DSA-65 private key: {self._drain_errors()}"
            )
        try:
            return self._get_param_bytes(pkey, b"pub", MLDSA65_PUB_LEN)
        finally:
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_sign(self, priv_bytes: bytes, message: bytes) -> bytes:
        if len(priv_bytes) != MLDSA65_PRIV_LEN:
            raise ValueError(
                f"ML-DSA-65 private key must be {MLDSA65_PRIV_LEN} bytes, got {len(priv_bytes)}"
            )
        pkey = self._lib.EVP_PKEY_new_raw_private_key_ex(
            None, b"ML-DSA-65", None, priv_bytes, len(priv_bytes)
        )
        if not pkey:
            raise PqcBackendError(
                f"Invalid ML-DSA-65 private key: {self._drain_errors()}"
            )
        mctx = None
        try:
            mctx = self._lib.EVP_MD_CTX_new()
            if not mctx:
                raise PqcBackendError(f"EVP_MD_CTX_new failed: {self._drain_errors()}")
            if (
                self._lib.EVP_DigestSignInit_ex(mctx, None, None, None, None, pkey, None)
                != 1
            ):
                raise PqcBackendError(
                    f"ML-DSA-65 DigestSignInit_ex failed: {self._drain_errors()}"
                )
            sig_len = ctypes.c_size_t(0)
            if (
                self._lib.EVP_DigestSign(
                    mctx, None, ctypes.byref(sig_len), message, len(message)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-DSA-65 DigestSign size query failed: {self._drain_errors()}"
                )
            if sig_len.value != MLDSA65_SIG_LEN:
                raise PqcBackendError(
                    f"Unexpected ML-DSA-65 signature size: {sig_len.value}"
                )
            sig_buf = ctypes.create_string_buffer(sig_len.value)
            if (
                self._lib.EVP_DigestSign(
                    mctx, sig_buf, ctypes.byref(sig_len), message, len(message)
                )
                != 1
            ):
                raise PqcBackendError(
                    f"ML-DSA-65 DigestSign failed: {self._drain_errors()}"
                )
            return sig_buf.raw[: sig_len.value]
        finally:
            if mctx:
                self._lib.EVP_MD_CTX_free(mctx)
            self._lib.EVP_PKEY_free(pkey)

    def mldsa65_verify(self, pub_bytes: bytes, message: bytes, sig_bytes: bytes) -> bool:
        if len(pub_bytes) != MLDSA65_PUB_LEN or len(sig_bytes) != MLDSA65_SIG_LEN:
            return False
        pkey = self._lib.EVP_PKEY_new_raw_public_key_ex(
            None, b"ML-DSA-65", None, pub_bytes, len(pub_bytes)
        )
        if not pkey:
            self._drain_errors()
            return False
        mctx = None
        try:
            mctx = self._lib.EVP_MD_CTX_new()
            if not mctx:
                self._drain_errors()
                return False
            if (
                self._lib.EVP_DigestVerifyInit_ex(mctx, None, None, None, None, pkey, None)
                != 1
            ):
                self._drain_errors()
                return False
            rc = self._lib.EVP_DigestVerify(
                mctx, sig_bytes, len(sig_bytes), message, len(message)
            )
            if rc != 1:
                self._drain_errors()
                return False
            return True
        finally:
            if mctx:
                self._lib.EVP_MD_CTX_free(mctx)
            self._lib.EVP_PKEY_free(pkey)


_BACKEND: _OpenSslPqcBackend | None = None
_BACKEND_LOCK = threading.Lock()


def get_pqc_backend() -> _OpenSslPqcBackend:
    """Return the process-wide initialized OpenSSL 3.5+ PQC backend."""
    global _BACKEND
    if _BACKEND is None:
        with _BACKEND_LOCK:
            if _BACKEND is None:
                _BACKEND = _OpenSslPqcBackend()
    return _BACKEND


# ---------------------------------------------------------------------------
# HKDF-SHA384 Helper
# ---------------------------------------------------------------------------


def hkdf_sha384(ikm: bytes, *, salt: bytes, info: bytes, length: int = 32) -> bytes:
    """Derive ``length`` bytes using RFC 5869 HKDF-SHA384."""
    if not ikm:
        raise ValueError("HKDF IKM must be non-empty")
    if length <= 0 or length > 255 * 48:
        raise ValueError(f"Invalid HKDF-SHA384 output length: {length}")
    hkdf = HKDF(
        algorithm=hashes.SHA384(),
        length=length,
        salt=salt if salt else None,
        info=info,
    )
    return hkdf.derive(ikm)


# ---------------------------------------------------------------------------
# 1. Hybrid KEM: X25519 + ML-KEM-768
# ---------------------------------------------------------------------------


def kem_keygen() -> HybridKemKeypair:
    """Generate a Hybrid X25519 + ML-KEM-768 keypair."""
    backend = get_pqc_backend()
    x_priv_obj = X25519PrivateKey.generate()
    x_priv = x_priv_obj.private_bytes_raw()
    x_pub = x_priv_obj.public_key().public_bytes_raw()
    ml_pub, ml_priv = backend.mlkem768_keygen()
    return HybridKemKeypair(
        public_key=x_pub + ml_pub,
        private_key=x_priv + ml_priv,
    )


def kem_public_from_private(dk_kem_priv: bytes) -> bytes:
    """Derive the 1216-byte Hybrid KEM public key from a 2432-byte private key."""
    if len(dk_kem_priv) != HYBRID_KEM_PRIV_LEN:
        raise ValueError(
            f"dk_kem_priv must be {HYBRID_KEM_PRIV_LEN} bytes, got {len(dk_kem_priv)}"
        )
    backend = get_pqc_backend()
    x_pub = X25519PrivateKey.from_private_bytes(
        dk_kem_priv[:X25519_PRIV_LEN]
    ).public_key().public_bytes_raw()
    ml_pub = backend.mlkem768_public_from_private(dk_kem_priv[X25519_PRIV_LEN:])
    return x_pub + ml_pub


def kem_encapsulate(dk_kem_pub: bytes) -> tuple[bytes, bytes]:
    """Encapsulate a 32-byte shared secret to a recipient's 1216-byte Hybrid KEM public key.

    Returns ``(kem_ciphertext [1120 B], shared_secret [32 B])``.
    """
    if len(dk_kem_pub) != HYBRID_KEM_PUB_LEN:
        raise ValueError(
            f"dk_kem_pub must be {HYBRID_KEM_PUB_LEN} bytes, got {len(dk_kem_pub)}"
        )
    backend = get_pqc_backend()
    x_peer_pub = X25519PublicKey.from_public_bytes(dk_kem_pub[:X25519_PUB_LEN])
    ml_peer_pub = dk_kem_pub[X25519_PUB_LEN:]

    x_ephem_priv = X25519PrivateKey.generate()
    x_ephem_pub = x_ephem_priv.public_key().public_bytes_raw()
    x_ss = x_ephem_priv.exchange(x_peer_pub)
    if x_ss == _ZERO_X25519_BYTES:
        raise ValueError("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)")

    ml_ct, ml_ss = backend.mlkem768_encapsulate(ml_peer_pub)

    kem_ciphertext = x_ephem_pub + ml_ct
    shared_secret = hkdf_sha384(
        ikm=x_ss + ml_ss,
        salt=KEM_HKDF_SALT,
        info=kem_ciphertext + dk_kem_pub,
        length=HYBRID_KEM_SS_LEN,
    )
    return kem_ciphertext, shared_secret


def kem_decapsulate(
    dk_kem_priv: bytes,
    kem_ciphertext: bytes,
    dk_kem_pub: bytes | None = None,
) -> bytes:
    """Decapsulate a 1120-byte Hybrid KEM ciphertext using the 2432-byte private key.

    Returns the 32-byte combined shared secret. If ``dk_kem_pub`` is omitted, it is
    deterministically derived from ``dk_kem_priv``.
    """
    if len(dk_kem_priv) != HYBRID_KEM_PRIV_LEN:
        raise ValueError(
            f"dk_kem_priv must be {HYBRID_KEM_PRIV_LEN} bytes, got {len(dk_kem_priv)}"
        )
    if len(kem_ciphertext) != HYBRID_KEM_CT_LEN:
        raise ValueError(
            f"kem_ciphertext must be {HYBRID_KEM_CT_LEN} bytes, got {len(kem_ciphertext)}"
        )
    if dk_kem_pub is None:
        dk_kem_pub = kem_public_from_private(dk_kem_priv)
    elif len(dk_kem_pub) != HYBRID_KEM_PUB_LEN:
        raise ValueError(
            f"dk_kem_pub must be {HYBRID_KEM_PUB_LEN} bytes, got {len(dk_kem_pub)}"
        )

    backend = get_pqc_backend()
    x_priv_obj = X25519PrivateKey.from_private_bytes(dk_kem_priv[:X25519_PRIV_LEN])
    ml_priv = dk_kem_priv[X25519_PRIV_LEN:]

    x_ephem_pub = X25519PublicKey.from_public_bytes(kem_ciphertext[:X25519_PUB_LEN])
    ml_ct = kem_ciphertext[X25519_PUB_LEN:]

    x_ss = x_priv_obj.exchange(x_ephem_pub)
    if x_ss == _ZERO_X25519_BYTES:
        raise ValueError("Rejected all-zero X25519 shared secret (RFC 7748 Section 6.1)")
    ml_ss = backend.mlkem768_decapsulate(ml_priv, ml_ct)

    return hkdf_sha384(
        ikm=x_ss + ml_ss,
        salt=KEM_HKDF_SALT,
        info=kem_ciphertext + dk_kem_pub,
        length=HYBRID_KEM_SS_LEN,
    )


# ---------------------------------------------------------------------------
# 2. Hybrid Signatures: Ed25519 + ML-DSA-65
# ---------------------------------------------------------------------------


def sig_keygen() -> HybridSigKeypair:
    """Generate a Hybrid Ed25519 + ML-DSA-65 signing keypair."""
    backend = get_pqc_backend()
    ed_priv_obj = Ed25519PrivateKey.generate()
    ed_priv = ed_priv_obj.private_bytes_raw()
    ed_pub = ed_priv_obj.public_key().public_bytes_raw()
    ml_pub, ml_priv = backend.mldsa65_keygen()
    return HybridSigKeypair(
        public_key=ed_pub + ml_pub,
        private_key=ed_priv + ml_priv,
    )


def sig_public_from_private(ik_sig_priv: bytes) -> bytes:
    """Derive the 1984-byte Hybrid Signature public key from a 4064-byte private key."""
    if len(ik_sig_priv) != HYBRID_SIG_PRIV_LEN:
        raise ValueError(
            f"ik_sig_priv must be {HYBRID_SIG_PRIV_LEN} bytes, got {len(ik_sig_priv)}"
        )
    backend = get_pqc_backend()
    ed_pub = Ed25519PrivateKey.from_private_bytes(
        ik_sig_priv[:ED25519_PRIV_LEN]
    ).public_key().public_bytes_raw()
    ml_pub = backend.mldsa65_public_from_private(ik_sig_priv[ED25519_PRIV_LEN:])
    return ed_pub + ml_pub


def sig_sign(
    ik_sig_priv: bytes,
    message: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bytes:
    """Sign ``domain_prefix || message`` with BOTH Ed25519 and ML-DSA-65 (3373 B)."""
    if len(ik_sig_priv) != HYBRID_SIG_PRIV_LEN:
        raise ValueError(
            f"ik_sig_priv must be {HYBRID_SIG_PRIV_LEN} bytes, got {len(ik_sig_priv)}"
        )
    backend = get_pqc_backend()
    signing_input = domain_prefix + message

    ed_priv_obj = Ed25519PrivateKey.from_private_bytes(ik_sig_priv[:ED25519_PRIV_LEN])
    ed_sig = ed_priv_obj.sign(signing_input)
    ml_sig = backend.mldsa65_sign(ik_sig_priv[ED25519_PRIV_LEN:], signing_input)
    return ed_sig + ml_sig


def sig_verify(
    ik_sig_pub: bytes,
    message: bytes,
    signature: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bool:
    """Verify BOTH Ed25519 and ML-DSA-65 signatures over ``domain_prefix || message``.

    Rejects (returns ``False``) if either algorithm fails or lengths are invalid.
    """
    if len(ik_sig_pub) != HYBRID_SIG_PUB_LEN or len(signature) != HYBRID_SIG_LEN:
        return False

    backend = get_pqc_backend()
    signing_input = domain_prefix + message

    ed_pub_bytes = ik_sig_pub[:ED25519_PUB_LEN]
    ml_pub_bytes = ik_sig_pub[ED25519_PUB_LEN:]
    ed_sig = signature[:ED25519_SIG_LEN]
    ml_sig = signature[ED25519_SIG_LEN:]

    ed_ok = False
    try:
        Ed25519PublicKey.from_public_bytes(ed_pub_bytes).verify(ed_sig, signing_input)
        ed_ok = True
    except (InvalidSignature, ValueError):
        ed_ok = False

    ml_ok = backend.mldsa65_verify(ml_pub_bytes, signing_input, ml_sig)
    return ed_ok and ml_ok


def sig_fingerprint_sha384(ik_sig_pub: bytes) -> bytes:
    """Compute the 48-byte SHA-384 fingerprint of a 1984-byte Hybrid identity public key."""
    if len(ik_sig_pub) != HYBRID_SIG_PUB_LEN:
        raise ValueError(
            f"ik_sig_pub must be {HYBRID_SIG_PUB_LEN} bytes, got {len(ik_sig_pub)}"
        )
    return hashlib.sha384(ik_sig_pub).digest()


# ---------------------------------------------------------------------------
# 3. Symmetric AEAD (AES-256-GCM), Per-Object Key & Canonical Message AAD
# ---------------------------------------------------------------------------


def _to_utf8_no_pipe(value: str | bytes, field_name: str) -> bytes:
    raw = value.encode("utf-8") if isinstance(value, str) else value
    if b"|" in raw:
        raise ValueError(f"AAD field {field_name!r} must not contain '|'")
    return raw


def derive_object_key(cek: bytes, nonce: bytes, obj_uuid: str | bytes) -> bytes:
    """Derive per-object 256-bit key:
    ``K_obj = HKDF-SHA384(ikm=cek, salt=nonce, info=b"campfire-obj-key-v1:" + obj_uuid_utf8, 32)``.
    """
    if len(cek) != AES256GCM_KEY_LEN:
        raise ValueError(f"CEK must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise ValueError(f"Nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(nonce)}")
    obj_uuid_bytes = obj_uuid.encode("utf-8") if isinstance(obj_uuid, str) else obj_uuid
    if not obj_uuid_bytes:
        raise ValueError("obj_uuid must be non-empty")
    return hkdf_sha384(
        ikm=cek,
        salt=nonce,
        info=OBJ_KEY_INFO_PREFIX + obj_uuid_bytes,
        length=AES256GCM_KEY_LEN,
    )


def build_message_aad(
    channel_id: str | bytes,
    obj_uuid: str | bytes,
    author_id: str | bytes,
    epoch: int,
    reply_to_id: str | bytes | None = None,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a channel message."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    obj = _to_utf8_no_pipe(obj_uuid, "obj_uuid")
    auth = _to_utf8_no_pipe(author_id, "author_id")
    if not ch or not obj or not auth:
        raise ValueError("channel_id, obj_uuid, and author_id must be non-empty")
    rep = b"" if reply_to_id is None else _to_utf8_no_pipe(reply_to_id, "reply_to_id")
    return (
        MSG_AAD_PREFIX
        + ch
        + b"|"
        + obj
        + b"|"
        + auth
        + b"|"
        + str(epoch).encode("ascii")
        + b"|"
        + rep
    )


def build_message_edit_aad(
    channel_id: str | bytes,
    message_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an edited channel message (PROTOCOL.md §3.7)."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    mid = _to_utf8_no_pipe(message_id, "message_id")
    auth = _to_utf8_no_pipe(author_id, "author_id")
    if not ch or not mid or not auth:
        raise ValueError("channel_id, message_id, and author_id must be non-empty")
    return (
        MSG_EDIT_AAD_PREFIX
        + ch
        + b"|"
        + mid
        + b"|"
        + auth
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_p2p_signal_aad(
    dm_id: str | bytes,
    transfer_id: str | bytes,
    sender_user_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an ephemeral P2P signaling envelope."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    dm = _to_utf8_no_pipe(dm_id, "dm_id").lower()
    tx = _to_utf8_no_pipe(transfer_id, "transfer_id").lower()
    sender = _to_utf8_no_pipe(sender_user_id, "sender_user_id").lower()
    if not dm or not tx or not sender:
        raise ValueError("dm_id, transfer_id, and sender_user_id must be non-empty")
    return (
        b"campfire-p2p-signal-v1|"
        + dm
        + b"|"
        + tx
        + b"|"
        + sender
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_spark_note_aad(
    channel_id: str | bytes,
    spark_id: str | bytes,
    user_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an E2EE Hearth Spark note bundle."""
    if isinstance(epoch, bool) or epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id").lower()
    sid = _to_utf8_no_pipe(spark_id, "spark_id").lower()
    uid = _to_utf8_no_pipe(user_id, "user_id").lower()
    if not ch or not sid or not uid:
        raise ValueError("channel_id, spark_id, and user_id must be non-empty")
    return (
        SPARK_NOTE_AAD_PREFIX
        + ch
        + b"|"
        + sid
        + b"|"
        + uid
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_trace_meta_aad(
    channel_id: str | bytes,
    trace_id: str | bytes,
    surface_id: str | bytes,
    author_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an E2EE Hearth Trace metadata bundle."""
    if isinstance(epoch, bool) or epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id").lower()
    tid = _to_utf8_no_pipe(trace_id, "trace_id").lower()
    surf = _to_utf8_no_pipe(surface_id, "surface_id")
    aid = _to_utf8_no_pipe(author_id, "author_id").lower()
    if not ch or not tid or not surf or not aid:
        raise ValueError("channel_id, trace_id, surface_id, and author_id must be non-empty")
    return (
        TRACE_META_AAD_PREFIX
        + ch
        + b"|"
        + tid
        + b"|"
        + surf
        + b"|"
        + aid
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_trace_blob_aad(
    channel_id: str | bytes,
    trace_id: str | bytes,
    surface_id: str | bytes,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an E2EE Hearth Trace encrypted blob."""
    ch = _to_utf8_no_pipe(channel_id, "channel_id").lower()
    tid = _to_utf8_no_pipe(trace_id, "trace_id").lower()
    surf = _to_utf8_no_pipe(surface_id, "surface_id")
    if not ch or not tid or not surf:
        raise ValueError("channel_id, trace_id, and surface_id must be non-empty")
    return TRACE_BLOB_AAD_PREFIX + ch + b"|" + tid + b"|" + surf


def build_cek_envelope_aad(
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a wrapped channel epoch key (CEK) envelope."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    sender = _to_utf8_no_pipe(sender_device_id, "sender_device_id")
    recipient = _to_utf8_no_pipe(recipient_device_id, "recipient_device_id")
    if not ch or not sender or not recipient:
        raise ValueError(
            "channel_id, sender_device_id, and recipient_device_id must be non-empty"
        )
    return (
        CEK_ENVELOPE_AAD_PREFIX
        + ch
        + b"|"
        + str(epoch).encode("ascii")
        + b"|"
        + sender
        + b"|"
        + recipient
    )


def build_cek_envelope_sig_payload(
    channel_id: str | bytes,
    epoch: int,
    sender_device_id: str | bytes,
    recipient_device_id: str | bytes,
    kem_ciphertext: bytes,
    wrapped_cek: bytes,
) -> bytes:
    """Build canonical payload signed for a wrapped CEK envelope (without domain prefix)."""
    aad = build_cek_envelope_aad(channel_id, epoch, sender_device_id, recipient_device_id)
    return aad + b"|" + kem_ciphertext + wrapped_cek


def build_poll_question_aad(
    channel_id: str | bytes,
    poll_id: str | bytes,
    message_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an encrypted poll question (PROTOCOL.md §3.7)."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    pid = _to_utf8_no_pipe(poll_id, "poll_id")
    mid = _to_utf8_no_pipe(message_id, "message_id")
    if not ch or not pid or not mid:
        raise ValueError("channel_id, poll_id, and message_id must be non-empty")
    return (
        POLL_QUESTION_AAD_PREFIX
        + ch
        + b"|"
        + pid
        + b"|"
        + mid
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_poll_option_aad(
    channel_id: str | bytes,
    poll_id: str | bytes,
    option_id: str | bytes,
    position: int,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for an encrypted poll option label (PROTOCOL.md §3.7)."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    if position < 0:
        raise ValueError(f"position must be >= 0, got {position}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    pid = _to_utf8_no_pipe(poll_id, "poll_id")
    oid = _to_utf8_no_pipe(option_id, "option_id")
    if not ch or not pid or not oid:
        raise ValueError("channel_id, poll_id, and option_id must be non-empty")
    return (
        POLL_OPTION_AAD_PREFIX
        + ch
        + b"|"
        + pid
        + b"|"
        + oid
        + b"|"
        + str(position).encode("ascii")
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_poll_sig_payload(
    channel_id: str | bytes,
    poll_id: str | bytes,
    message_id: str | bytes,
    epoch: int,
    question_nonce: bytes,
    question_ciphertext: bytes,
    options: list[tuple[str | bytes, int, bytes, bytes]],
    *,
    allows_multi_select: bool = False,
    closes_at_iso: str = "",
) -> bytes:
    """Build canonical payload signed under ``POLL_SIG_DOMAIN`` (PROTOCOL.md §3.7).

    ``options`` entries are ``(option_id, position, label_nonce, label_ciphertext)``.
    Entries are sorted lexicographically by normalized lowercase UTF-8 ``option_id``
    bytes before hashing::

        SHA-384(concat(oid_lower || b"|" || be32(position) || b"|"
                       || opt_nonce || be32(len(opt_ct)) || opt_ct))
    """
    question_aad = build_poll_question_aad(channel_id, poll_id, message_id, epoch)
    closes_bytes = _to_utf8_no_pipe(closes_at_iso, "closes_at_iso")
    normalized: list[tuple[bytes, int, bytes, bytes]] = []
    for opt_id, position, opt_nonce, opt_ct in options:
        if position < 0:
            raise ValueError(f"position must be >= 0, got {position}")
        oid_raw = opt_id.encode("utf-8") if isinstance(opt_id, str) else opt_id
        oid = _to_utf8_no_pipe(oid_raw.lower(), "option_id")
        if not oid:
            raise ValueError("option_id must be non-empty")
        normalized.append((oid, position, opt_nonce, opt_ct))
    normalized.sort(key=lambda item: item[0])
    hasher = hashlib.sha384()
    for oid, position, opt_nonce, opt_ct in normalized:
        hasher.update(oid)
        hasher.update(b"|")
        hasher.update(struct.pack(">I", position))
        hasher.update(b"|")
        hasher.update(opt_nonce)
        hasher.update(struct.pack(">I", len(opt_ct)))
        hasher.update(opt_ct)
    options_hash = hasher.digest()
    multi_flag = b"1" if allows_multi_select else b"0"
    return (
        question_aad
        + b"|"
        + multi_flag
        + b"|"
        + closes_bytes
        + b"|"
        + question_nonce
        + struct.pack(">I", len(question_ciphertext))
        + question_ciphertext
        + b"|"
        + options_hash
    )


def build_emoji_fek_aad(
    emoji_id: str | bytes,
    shortcode: str | bytes,
    sender_device_id: str | bytes,
    epoch: int,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a custom emoji wrapped FEK (PROTOCOL.md §3.7)."""
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    eid = _to_utf8_no_pipe(emoji_id, "emoji_id")
    sc = _to_utf8_no_pipe(shortcode, "shortcode")
    sdid = _to_utf8_no_pipe(sender_device_id, "sender_device_id")
    if not eid or not sc or not sdid:
        raise ValueError("emoji_id, shortcode, and sender_device_id must be non-empty")
    return (
        EMOJI_FEK_AAD_PREFIX
        + eid
        + b"|"
        + sc
        + b"|"
        + sdid
        + b"|"
        + str(epoch).encode("ascii")
    )


def build_emoji_sig_payload(
    emoji_id: str | bytes,
    shortcode: str | bytes,
    sender_device_id: str | bytes,
    epoch: int,
    nonce: bytes,
    wrapped_fek: bytes,
    blob_sha384: bytes,
) -> bytes:
    """Build canonical payload signed under ``EMOJI_SIG_DOMAIN`` (PROTOCOL.md §3.7)."""
    if len(blob_sha384) != FINGERPRINT_SHA384_LEN:
        raise ValueError(
            f"blob_sha384 must be {FINGERPRINT_SHA384_LEN} bytes, got {len(blob_sha384)}"
        )
    fek_aad = build_emoji_fek_aad(emoji_id, shortcode, sender_device_id, epoch)
    return fek_aad + b"|" + nonce + wrapped_fek + b"|" + blob_sha384


def _normalize_sha384_hex(digest: str | bytes, field_name: str) -> bytes:
    raw = digest.encode("ascii") if isinstance(digest, str) else digest
    raw = raw.lower()
    if len(raw) != 96:
        raise ValueError(f"{field_name} must be a 96-character hex SHA-384 digest")
    try:
        bytes.fromhex(raw.decode("ascii"))
    except (UnicodeDecodeError, ValueError) as exc:
        raise ValueError(f"{field_name} must be valid lowercase hex SHA-384") from exc
    return raw


def _sha384_hex_bytes(data: bytes) -> bytes:
    """Return lowercase 96-byte ASCII hex SHA-384 digest of ``data``."""
    return hashlib.sha384(data).hexdigest().encode("ascii")


def build_room_pack_sig_payload(
    scene_id: str | bytes,
    source: str | bytes,
    renderer: str | bytes,
    scene_sha384: str | bytes,
    workshop_id: str | bytes | None = None,
    *,
    manifest: dict[str, object] | None = None,
    wrapped_fek: bytes | None = None,
    nonce: bytes | None = None,
) -> bytes:
    """Build canonical payload signed under ``ROOM_PACK_SIG_DOMAIN``.

    Format:
    ``scene_id|source|renderer|scene_sha384|workshop_id|manifest_sha384|wrapped_fek_sha384|nonce_sha384``
    where ``manifest_sha384`` hashes compact sorted JSON (``sort_keys=True, separators=(",", ":")``)
    and optional ``workshop_id``, ``wrapped_fek``, and ``nonce`` encode as empty when omitted.
    """
    sid = _to_utf8_no_pipe(scene_id, "scene_id")
    src = _to_utf8_no_pipe(source, "source")
    ren = _to_utf8_no_pipe(renderer, "renderer")
    if not sid or not src or not ren:
        raise ValueError("scene_id, source, and renderer must be non-empty")
    digest = _normalize_sha384_hex(scene_sha384, "scene_sha384")
    wid = b"" if workshop_id is None else _to_utf8_no_pipe(workshop_id, "workshop_id")
    canonical_manifest = json.dumps(
        manifest if manifest is not None else {},
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest_digest = _sha384_hex_bytes(canonical_manifest)
    fek_digest = _sha384_hex_bytes(wrapped_fek) if wrapped_fek is not None else b""
    nonce_digest = _sha384_hex_bytes(nonce) if nonce is not None else b""
    return (
        sid
        + b"|"
        + src
        + b"|"
        + ren
        + b"|"
        + digest
        + b"|"
        + wid
        + b"|"
        + manifest_digest
        + b"|"
        + fek_digest
        + b"|"
        + nonce_digest
    )


def build_jukebox_sig_payload(
    track_id: str | bytes,
    channel_id: str | bytes | None,
    epoch: int,
    duration_ms: int,
    blob_sha384: str | bytes,
    *,
    title_ciphertext: bytes | None = None,
    title_nonce: bytes | None = None,
    wrapped_fek: bytes | None = None,
    nonce: bytes | None = None,
) -> bytes:
    """Build canonical payload signed under ``JUKEBOX_SIG_DOMAIN``.

    Format:
    ``track_id|channel_id|epoch|duration_ms|blob_sha384|title_ct_sha384|title_nonce_sha384|wrapped_fek_sha384|nonce_sha384``
    """
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    if not (1000 <= duration_ms <= 1_800_000):
        raise ValueError(f"duration_ms must be in [1000, 1800000], got {duration_ms}")
    tid = _to_utf8_no_pipe(track_id, "track_id")
    if not tid:
        raise ValueError("track_id must be non-empty")
    cid = b"" if channel_id is None else _to_utf8_no_pipe(channel_id, "channel_id")
    digest = _normalize_sha384_hex(blob_sha384, "blob_sha384")
    title_ct_digest = _sha384_hex_bytes(title_ciphertext) if title_ciphertext is not None else b""
    title_nonce_digest = _sha384_hex_bytes(title_nonce) if title_nonce is not None else b""
    fek_digest = _sha384_hex_bytes(wrapped_fek) if wrapped_fek is not None else b""
    nonce_digest = _sha384_hex_bytes(nonce) if nonce is not None else b""
    return (
        tid
        + b"|"
        + cid
        + b"|"
        + str(epoch).encode("ascii")
        + b"|"
        + str(duration_ms).encode("ascii")
        + b"|"
        + digest
        + b"|"
        + title_ct_digest
        + b"|"
        + title_nonce_digest
        + b"|"
        + fek_digest
        + b"|"
        + nonce_digest
    )


def build_avatar_asset_sig_payload(
    asset_id: str | bytes,
    owner_id: str | bytes,
    asset_kind: str | bytes,
    blob_sha384: str | bytes,
) -> bytes:
    """Build canonical payload signed under ``AVATAR_ASSET_SIG_DOMAIN``."""
    aid = _to_utf8_no_pipe(asset_id, "asset_id")
    oid = _to_utf8_no_pipe(owner_id, "owner_id")
    kind = _to_utf8_no_pipe(asset_kind, "asset_kind")
    if not aid or not oid or not kind:
        raise ValueError("asset_id, owner_id, and asset_kind must be non-empty")
    digest = _normalize_sha384_hex(blob_sha384, "blob_sha384")
    return aid + b"|" + oid + b"|" + kind + b"|" + digest


def build_recovery_reset_message(
    challenge_id: str | bytes,
    challenge_nonce_b64: str | bytes,
    new_auth_salt_b64: str | bytes,
    new_auth_secret_b64: str | bytes,
) -> bytes:
    """Build canonical v1 message signed with ``IK_sig`` (prefix ``RECOVERY_RESET_SIG_DOMAIN``)."""
    ch_id = _to_utf8_no_pipe(challenge_id, "challenge_id")
    nonce_b64 = _to_utf8_no_pipe(challenge_nonce_b64, "challenge_nonce_b64")
    salt_b64 = _to_utf8_no_pipe(new_auth_salt_b64, "new_auth_salt_b64")
    secret_b64 = _to_utf8_no_pipe(new_auth_secret_b64, "new_auth_secret_b64")
    if not ch_id or not nonce_b64 or not salt_b64 or not secret_b64:
        raise ValueError(
            "challenge_id, challenge_nonce_b64, new_auth_salt_b64, and "
            "new_auth_secret_b64 must be non-empty"
        )
    return ch_id + b"|" + nonce_b64 + b"|" + salt_b64 + b"|" + secret_b64


def build_recovery_reset_message_v2(
    challenge_id: str | bytes,
    challenge_nonce_b64: str | bytes,
    new_auth_salt_b64: str | bytes,
    new_auth_secret_b64: str | bytes,
    new_password_wrapped_vault: bytes,
    kdf_params: dict[str, object],
) -> bytes:
    """Build canonical v2 message signed with ``IK_sig`` (prefix ``RECOVERY_RESET_SIG_DOMAIN_V2``).

    Binds the recovery reset signature to the SHA-384 digest of the new wrapped vault blob
    and canonical compact sorted-key KDF parameters JSON.
    """
    ch_id = _to_utf8_no_pipe(challenge_id, "challenge_id")
    nonce_b64 = _to_utf8_no_pipe(challenge_nonce_b64, "challenge_nonce_b64")
    salt_b64 = _to_utf8_no_pipe(new_auth_salt_b64, "new_auth_salt_b64")
    secret_b64 = _to_utf8_no_pipe(new_auth_secret_b64, "new_auth_secret_b64")
    if not ch_id or not nonce_b64 or not salt_b64 or not secret_b64:
        raise ValueError(
            "challenge_id, challenge_nonce_b64, new_auth_salt_b64, and "
            "new_auth_secret_b64 must be non-empty"
        )
    if not new_password_wrapped_vault:
        raise ValueError("new_password_wrapped_vault must be non-empty")

    memory_kib = kdf_params.get("memory_kib")
    parallelism = kdf_params.get("parallelism")
    time_cost = kdf_params.get("time_cost")
    for field_name, val in (
        ("memory_kib", memory_kib),
        ("parallelism", parallelism),
        ("time_cost", time_cost),
    ):
        if isinstance(val, bool) or not isinstance(val, int):
            raise ValueError(f"kdf_params[{field_name!r}] must be an integer")

    vault_sha384_hex = hashlib.sha384(new_password_wrapped_vault).hexdigest().encode("ascii")
    canonical_kdf_json = json.dumps(
        {
            "memory_kib": memory_kib,
            "parallelism": parallelism,
            "time_cost": time_cost,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    return (
        ch_id
        + b"|"
        + nonce_b64
        + b"|"
        + salt_b64
        + b"|"
        + secret_b64
        + b"|"
        + vault_sha384_hex
        + b"|"
        + canonical_kdf_json
    )


def aead_encrypt(
    key: bytes,
    nonce: bytes,
    plaintext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Encrypt with AES-256-GCM (returns ``ciphertext || tag_16b``)."""
    if len(key) != AES256GCM_KEY_LEN:
        raise ValueError(f"AES-256-GCM key must be {AES256GCM_KEY_LEN} bytes, got {len(key)}")
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise ValueError(
            f"AES-256-GCM nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(nonce)}"
        )
    return AESGCM(key).encrypt(nonce, plaintext, aad if aad else None)


def aead_decrypt(
    key: bytes,
    nonce: bytes,
    ciphertext: bytes,
    aad: bytes = b"",
) -> bytes:
    """Decrypt AES-256-GCM (``ciphertext || tag_16b``); raises ``PqcDecryptionError`` on failure."""
    if len(key) != AES256GCM_KEY_LEN:
        raise ValueError(f"AES-256-GCM key must be {AES256GCM_KEY_LEN} bytes, got {len(key)}")
    if len(nonce) != AES256GCM_NONCE_LEN:
        raise ValueError(
            f"AES-256-GCM nonce must be {AES256GCM_NONCE_LEN} bytes, got {len(nonce)}"
        )
    if len(ciphertext) < AES256GCM_TAG_LEN:
        raise PqcDecryptionError("Ciphertext shorter than 16-byte GCM tag")
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, aad if aad else None)
    except InvalidTag as exc:
        raise PqcDecryptionError("AES-256-GCM authentication failed") from exc


def encrypt_message(
    *,
    cek: bytes,
    channel_id: str | bytes,
    obj_uuid: str | bytes,
    author_id: str | bytes,
    epoch: int,
    plaintext: bytes,
    reply_to_id: str | bytes | None = None,
    nonce: bytes | None = None,
) -> EncryptedMessage:
    """Encrypt a message payload using per-object HKDF key and canonical message AAD."""
    actual_nonce = os.urandom(AES256GCM_NONCE_LEN) if nonce is None else nonce
    k_obj = derive_object_key(cek, actual_nonce, obj_uuid)
    aad = build_message_aad(channel_id, obj_uuid, author_id, epoch, reply_to_id)
    ct = aead_encrypt(k_obj, actual_nonce, plaintext, aad)
    return EncryptedMessage(nonce=actual_nonce, ciphertext=ct, aad=aad)


def decrypt_message(
    *,
    cek: bytes,
    channel_id: str | bytes,
    obj_uuid: str | bytes,
    author_id: str | bytes,
    epoch: int,
    nonce: bytes,
    ciphertext: bytes,
    reply_to_id: str | bytes | None = None,
) -> bytes:
    """Decrypt a message payload using per-object HKDF key and canonical message AAD."""
    k_obj = derive_object_key(cek, nonce, obj_uuid)
    aad = build_message_aad(channel_id, obj_uuid, author_id, epoch, reply_to_id)
    return aead_decrypt(k_obj, nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# 4. Media Epoch Key (MEK) Derivation for LiveKit SFrame E2EE
# ---------------------------------------------------------------------------


def derive_mek(cek: bytes, channel_id: str | bytes, epoch: int) -> bytes:
    """Derive 32-byte LiveKit SFrame Media Epoch Key (MEK).

    ``MEK = HKDF-SHA384(ikm=cek, salt=b"",
    info=b"campfire-livekit-e2ee-v1|" + channel_id + b"|" + str(epoch), length=32)``.
    """
    if len(cek) != AES256GCM_KEY_LEN:
        raise ValueError(f"CEK must be {AES256GCM_KEY_LEN} bytes, got {len(cek)}")
    if epoch < 1:
        raise ValueError(f"epoch must be >= 1, got {epoch}")
    ch = _to_utf8_no_pipe(channel_id, "channel_id")
    if not ch:
        raise ValueError("channel_id must be non-empty")
    info = MEK_INFO_PREFIX + ch + b"|" + str(epoch).encode("ascii")
    return hkdf_sha384(ikm=cek, salt=b"", info=info, length=AES256GCM_KEY_LEN)


def build_booth_key_aad(
    channel_id: str,
    booth_id: str,
    booth_epoch: int,
    sender_device_id: str,
    recipient_device_id: str,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a PQ-wrapped spatial booth key envelope.

    Preserves ``booth_id`` exact case (``.strip()`` only) and lowercases UUID fields.
    """
    if isinstance(booth_epoch, bool) or not isinstance(booth_epoch, int) or booth_epoch < 1:
        raise ValueError(f"booth_epoch must be >= 1, got {booth_epoch}")
    cid = channel_id.strip().lower()
    bid = booth_id.strip()
    sdev = sender_device_id.strip().lower()
    rdev = recipient_device_id.strip().lower()
    if not cid or not bid or not sdev or not rdev:
        raise ValueError(
            "channel_id, booth_id, sender_device_id, and recipient_device_id must be non-empty"
        )
    for field_name, val in (
        ("channel_id", cid),
        ("booth_id", bid),
        ("sender_device_id", sdev),
        ("recipient_device_id", rdev),
    ):
        if "|" in val:
            raise ValueError(f"AAD field {field_name!r} must not contain '|'")
    return BOOTH_KEY_AAD_PREFIX + f"{cid}|{bid}|{booth_epoch}|{sdev}|{rdev}".encode()


def _validate_aad_uuid_field(value: UUID | str, field_name: str) -> str:
    cleaned = str(value).strip().lower()
    if not cleaned:
        raise ValueError(f"AAD field {field_name!r} must be non-empty")
    if "|" in cleaned or any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in cleaned):
        raise ValueError(f"AAD field {field_name!r} must not contain '|' or control characters")
    return cleaned


def build_party_whisper_aad(
    channel_id: UUID | str,
    party_id: UUID | str,
    party_epoch: int,
    sender_device_id: UUID | str,
    recipient_device_id: UUID | str,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a PQ-wrapped squad whisper key (``MEK_party``)."""
    if isinstance(party_epoch, bool) or not isinstance(party_epoch, int) or party_epoch < 1:
        raise ValueError(f"party_epoch must be >= 1, got {party_epoch}")
    cid = _validate_aad_uuid_field(channel_id, "channel_id")
    pid = _validate_aad_uuid_field(party_id, "party_id")
    sdev = _validate_aad_uuid_field(sender_device_id, "sender_device_id")
    rdev = _validate_aad_uuid_field(recipient_device_id, "recipient_device_id")
    return PARTY_WHISPER_AAD_PREFIX + f"{cid}|{pid}|{party_epoch}|{sdev}|{rdev}".encode()


def build_visit_key_aad(
    channel_id: UUID | str,
    visit_epoch: int,
    sender_device_id: UUID | str,
    recipient_device_id: UUID | str,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a PQ-wrapped ephemeral ``CEK_visit`` envelope."""
    if isinstance(visit_epoch, bool) or not isinstance(visit_epoch, int) or visit_epoch < 1:
        raise ValueError(f"visit_epoch must be >= 1, got {visit_epoch}")
    cid = _validate_aad_uuid_field(channel_id, "channel_id")
    sdev = _validate_aad_uuid_field(sender_device_id, "sender_device_id")
    rdev = _validate_aad_uuid_field(recipient_device_id, "recipient_device_id")
    return VISIT_KEY_AAD_PREFIX + f"{cid}|{visit_epoch}|{sdev}|{rdev}".encode()


def build_prekey_sig_payload(
    device_id: UUID | str,
    signed_prekey_id: int,
    spk_x25519_pub: bytes,
    spk_mlkem_pub: bytes,
) -> bytes:
    """Build canonical payload signed under ``PREKEY_SIG_DOMAIN`` for a device's SPK."""
    if (
        isinstance(signed_prekey_id, bool)
        or not isinstance(signed_prekey_id, int)
        or signed_prekey_id < 1
    ):
        raise ValueError(f"signed_prekey_id must be >= 1, got {signed_prekey_id}")
    if len(spk_x25519_pub) != X25519_PUB_LEN:
        raise ValueError(
            f"spk_x25519_pub must be {X25519_PUB_LEN} bytes, got {len(spk_x25519_pub)}"
        )
    if len(spk_mlkem_pub) != MLKEM768_PUB_LEN:
        raise ValueError(
            f"spk_mlkem_pub must be {MLKEM768_PUB_LEN} bytes, got {len(spk_mlkem_pub)}"
        )
    return (
        f"{str(device_id).lower()}|{signed_prekey_id}|".encode()
        + spk_x25519_pub
        + spk_mlkem_pub
    )


def derive_booth_mek(
    booth_secret: bytes,
    channel_id: str,
    booth_id: str,
    booth_epoch: int,
) -> bytes:
    """Derive 32-byte isolated spatial booth LiveKit SFrame Media Epoch Key (MEK_booth).

    Preserves ``booth_id`` exact case (``.strip()`` only) and lowercases ``channel_id``.
    """
    if len(booth_secret) != AES256GCM_KEY_LEN:
        raise ValueError(
            f"booth_secret must be {AES256GCM_KEY_LEN} bytes, got {len(booth_secret)}"
        )
    if isinstance(booth_epoch, bool) or not isinstance(booth_epoch, int) or booth_epoch < 1:
        raise ValueError(f"booth_epoch must be >= 1, got {booth_epoch}")
    cid = channel_id.strip().lower()
    bid = booth_id.strip()
    if not cid or not bid:
        raise ValueError("channel_id and booth_id must be non-empty")
    if "|" in cid:
        raise ValueError("channel_id must not contain '|'")
    if "|" in bid:
        raise ValueError("booth_id must not contain '|'")
    info = BOOTH_MEK_INFO_PREFIX + f"{cid}|{bid}|{booth_epoch}".encode()
    return hkdf_sha384(ikm=booth_secret, salt=b"", info=info, length=AES256GCM_KEY_LEN)


# ---------------------------------------------------------------------------
# 4b. Tabletop WASM Cartridges, Ephemeral State/Slices & Commit-Reveal RNG
# ---------------------------------------------------------------------------

_TABLE_CONTROL_CHARS_RE: Final[re.Pattern[str]] = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_HEX_SHA384_DIGEST_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{96}$")


def _validate_table_field(value: str, field_name: str, *, lowercase: bool = False) -> str:
    if not isinstance(value, str) or not value:
        raise ValueError(f"{field_name} must be a non-empty string")
    if "|" in value:
        raise ValueError(f"{field_name} must not contain '|'")
    if _TABLE_CONTROL_CHARS_RE.search(value):
        raise ValueError(f"{field_name} must not contain control characters")
    if not value.strip():
        raise ValueError(f"{field_name} must not be blank")
    return value.lower() if lowercase else value


def _validate_sha384_hex(value: str, field_name: str) -> str:
    if not isinstance(value, str) or not _HEX_SHA384_DIGEST_RE.fullmatch(value):
        raise ValueError(f"{field_name} must be a 96-character hex SHA-384 digest")
    return value.lower()


def build_cartridge_pack_sig_payload(
    cartridge_id: str,
    version: str,
    wasm_sha384: str,
    manifest_sha384: str,
) -> bytes:
    """Build canonical payload signed under ``CARTRIDGE_PACK_SIG_DOMAIN``."""
    cid = _validate_table_field(cartridge_id, "cartridge_id")
    ver = _validate_table_field(version, "version")
    w_hex = _validate_sha384_hex(wasm_sha384, "wasm_sha384")
    m_hex = _validate_sha384_hex(manifest_sha384, "manifest_sha384")
    return CARTRIDGE_PACK_SIG_DOMAIN + f"{cid}|{ver}|{w_hex}|{m_hex}".encode()


def build_table_state_aad(
    channel_id: UUID | str,
    table_id: str,
    cartridge_id: str,
    table_epoch: int,
    seq: int,
    sender_device_id: UUID | str,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a tabletop state/RNG envelope.

    Preserves exact ``table_id`` case and lowercases UUID fields.
    """
    if isinstance(table_epoch, bool) or not isinstance(table_epoch, int) or table_epoch < 1:
        raise ValueError(f"table_epoch must be >= 1, got {table_epoch}")
    if isinstance(seq, bool) or not isinstance(seq, int) or seq < 0:
        raise ValueError(f"seq must be >= 0, got {seq}")
    cid = _validate_table_field(str(channel_id), "channel_id", lowercase=True)
    tid = _validate_table_field(table_id, "table_id")
    cart_id = _validate_table_field(cartridge_id, "cartridge_id")
    sdev = _validate_table_field(str(sender_device_id), "sender_device_id", lowercase=True)
    return TABLE_STATE_AAD_PREFIX + f"{cid}|{tid}|{cart_id}|{table_epoch}|{seq}|{sdev}".encode()


def build_table_slice_aad(
    channel_id: UUID | str,
    table_id: str,
    table_epoch: int,
    seat_index: int,
    sender_device_id: UUID | str,
    recipient_device_id: UUID | str,
) -> bytes:
    """Build canonical AES-256-GCM AAD for a PQ-wrapped tabletop private seat slice.

    Preserves exact ``table_id`` case and lowercases UUID fields.
    """
    if isinstance(table_epoch, bool) or not isinstance(table_epoch, int) or table_epoch < 1:
        raise ValueError(f"table_epoch must be >= 1, got {table_epoch}")
    if (
        isinstance(seat_index, bool)
        or not isinstance(seat_index, int)
        or not (0 <= seat_index <= 7)
    ):
        raise ValueError(f"seat_index must be in [0, 7], got {seat_index}")
    cid = _validate_table_field(str(channel_id), "channel_id", lowercase=True)
    tid = _validate_table_field(table_id, "table_id")
    sdev = _validate_table_field(str(sender_device_id), "sender_device_id", lowercase=True)
    rdev = _validate_table_field(str(recipient_device_id), "recipient_device_id", lowercase=True)
    return TABLE_SLICE_AAD_PREFIX + f"{cid}|{tid}|{table_epoch}|{seat_index}|{sdev}|{rdev}".encode()


def compute_rng_commit(
    channel_id: UUID | str,
    table_id: str,
    round_id: int,
    seat_index: int,
    salt: bytes,
    seed: bytes,
) -> bytes:
    """Compute canonical HMAC-SHA384 commitment for tabletop commit-reveal RNG."""
    if isinstance(round_id, bool) or not isinstance(round_id, int) or round_id < 0:
        raise ValueError(f"round_id must be >= 0, got {round_id}")
    if (
        isinstance(seat_index, bool)
        or not isinstance(seat_index, int)
        or not (0 <= seat_index <= 7)
    ):
        raise ValueError(f"seat_index must be in [0, 7], got {seat_index}")
    if not isinstance(salt, (bytes, bytearray)) or len(salt) != 32:
        raise ValueError(f"salt must be 32 bytes, got {len(salt)}")
    if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
        raise ValueError(f"seed must be 32 bytes, got {len(seed)}")
    cid = _validate_table_field(str(channel_id), "channel_id", lowercase=True)
    tid = _validate_table_field(table_id, "table_id")
    msg = RNG_COMMIT_PREFIX + f"{cid}|{tid}|{round_id}|{seat_index}|".encode() + bytes(seed)
    return hmac.new(bytes(salt), msg, hashlib.sha384).digest()


def derive_rng_round_seed(
    channel_id: UUID | str,
    table_id: str,
    round_id: int,
    seat_seeds: dict[int, bytes] | list[tuple[int, bytes]],
) -> bytes:
    """Derive canonical HMAC-SHA384 round seed from revealed seat seeds sorted by ``seat_index``.

    ``HMAC-SHA384(key=RNG_SEED_PREFIX + lower(channel_id)|table_id|round_id,
    msg=concat(u8(seat_index) + seed_32b for seat_index asc))``
    """
    if isinstance(round_id, bool) or not isinstance(round_id, int) or round_id < 0:
        raise ValueError(f"round_id must be >= 0, got {round_id}")
    cid = _validate_table_field(str(channel_id), "channel_id", lowercase=True)
    tid = _validate_table_field(table_id, "table_id")
    items = list(seat_seeds.items()) if isinstance(seat_seeds, dict) else list(seat_seeds)
    if not items:
        raise ValueError("seat_seeds must be non-empty")
    seen_seats: set[int] = set()
    validated: list[tuple[int, bytes]] = []
    for seat_idx, seed in items:
        if isinstance(seat_idx, bool) or not isinstance(seat_idx, int) or not (0 <= seat_idx <= 7):
            raise ValueError(f"seat_index must be in [0, 7], got {seat_idx}")
        if seat_idx in seen_seats:
            raise ValueError(f"Duplicate seat_index in seat_seeds: {seat_idx}")
        if not isinstance(seed, (bytes, bytearray)) or len(seed) != 32:
            raise ValueError(f"seed for seat {seat_idx} must be 32 bytes, got {len(seed)}")
        seen_seats.add(seat_idx)
        validated.append((seat_idx, bytes(seed)))
    validated.sort(key=lambda pair: pair[0])
    key = RNG_SEED_PREFIX + f"{cid}|{tid}|{round_id}".encode()
    msg = b"".join(bytes([seat_idx]) + seed_bytes for seat_idx, seed_bytes in validated)
    return hmac.new(key, msg, hashlib.sha384).digest()


# ---------------------------------------------------------------------------
# 5. Password & Recovery KDF (Argon2id + HKDF-SHA384)
# ---------------------------------------------------------------------------


def _derive_argon2id_master(
    secret_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> bytes:
    if len(salt) != ARGON2_SALT_LEN:
        raise ValueError(f"Argon2id salt must be {ARGON2_SALT_LEN} bytes, got {len(salt)}")
    if not (ARGON2_MIN_MEMORY_KIB <= memory_kib <= ARGON2_MAX_MEMORY_KIB):
        raise ValueError(
            f"Argon2id memory_kib must be in [{ARGON2_MIN_MEMORY_KIB}, {ARGON2_MAX_MEMORY_KIB}], "
            f"got {memory_kib}"
        )
    if not (ARGON2_MIN_TIME_COST <= time_cost <= ARGON2_MAX_TIME_COST):
        raise ValueError(
            f"Argon2id time_cost must be in [{ARGON2_MIN_TIME_COST}, {ARGON2_MAX_TIME_COST}], "
            f"got {time_cost}"
        )
    if not (ARGON2_MIN_PARALLELISM <= parallelism <= ARGON2_MAX_PARALLELISM):
        raise ValueError(
            f"Argon2id parallelism must be in "
            f"[{ARGON2_MIN_PARALLELISM}, {ARGON2_MAX_PARALLELISM}], got {parallelism}"
        )
    return hash_secret_raw(
        secret=secret_bytes,
        salt=salt,
        time_cost=time_cost,
        memory_cost=memory_kib,
        parallelism=parallelism,
        hash_len=ARGON2_HASH_LEN,
        type=Argon2Type.ID,
    )


def derive_password_keys(
    password_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> PasswordDerivedKeys:
    """Derive separated ``auth_secret`` and ``vault_key`` from a password."""
    master = _derive_argon2id_master(
        password_bytes,
        salt,
        memory_kib=memory_kib,
        time_cost=time_cost,
        parallelism=parallelism,
    )
    auth_secret = hkdf_sha384(
        ikm=master, salt=b"", info=AUTH_SECRET_INFO, length=ARGON2_HASH_LEN
    )
    vault_key = hkdf_sha384(
        ikm=master, salt=b"", info=VAULT_KEY_INFO, length=ARGON2_HASH_LEN
    )
    return PasswordDerivedKeys(master=master, auth_secret=auth_secret, vault_key=vault_key)


def derive_recovery_keys(
    recovery_key_bytes: bytes,
    salt: bytes,
    *,
    memory_kib: int = ARGON2_MEMORY_KIB,
    time_cost: int = ARGON2_TIME_COST,
    parallelism: int = ARGON2_PARALLELISM,
) -> RecoveryDerivedKeys:
    """Derive separated ``recovery_auth_secret`` and ``recovery_vault_key`` from a Recovery Key."""
    master = _derive_argon2id_master(
        recovery_key_bytes,
        salt,
        memory_kib=memory_kib,
        time_cost=time_cost,
        parallelism=parallelism,
    )
    recovery_auth_secret = hkdf_sha384(
        ikm=master, salt=b"", info=RECOVERY_AUTH_INFO, length=ARGON2_HASH_LEN
    )
    recovery_vault_key = hkdf_sha384(
        ikm=master, salt=b"", info=RECOVERY_VAULT_INFO, length=ARGON2_HASH_LEN
    )
    return RecoveryDerivedKeys(
        master=master,
        recovery_auth_secret=recovery_auth_secret,
        recovery_vault_key=recovery_vault_key,
    )


_SERVER_AUTH_HASHER = argon2.PasswordHasher(
    time_cost=ARGON2_TIME_COST,
    memory_cost=ARGON2_MEMORY_KIB,
    parallelism=ARGON2_PARALLELISM,
    hash_len=ARGON2_HASH_LEN,
    salt_len=ARGON2_SALT_LEN,
    type=Argon2Type.ID,
)


_MAX_PLAIN_PASSWORD_BYTES: Final[int] = 1024
_ARGON2_MAX_CONCURRENT: Final[int] = 2
_ARGON2_MAX_INFLIGHT: Final[int] = 8
_ARGON2_EXECUTOR: Final[ThreadPoolExecutor] = ThreadPoolExecutor(
    max_workers=_ARGON2_MAX_CONCURRENT,
    thread_name_prefix="cf-argon2",
)
_PQC_SIG_MAX_WORKERS: Final[int] = max(2, os.cpu_count() or 2)
_PQC_SIG_EXECUTOR: Final[ThreadPoolExecutor] = ThreadPoolExecutor(
    max_workers=_PQC_SIG_MAX_WORKERS,
    thread_name_prefix="cf-pqc-sig",
)
_ARGON2_SEMAPHORES: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Semaphore] = (
    weakref.WeakKeyDictionary()
)
_ARGON2_INFLIGHT: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, list[int]] = (
    weakref.WeakKeyDictionary()
)
_SIG_VERIFY_MAX_CONCURRENT: Final[int] = max(4, (os.cpu_count() or 2) * 2)
_SIG_VERIFY_SEMAPHORES: weakref.WeakKeyDictionary[
    asyncio.AbstractEventLoop, asyncio.Semaphore
] = weakref.WeakKeyDictionary()


def _get_argon2_gate() -> tuple[asyncio.Semaphore, list[int]]:
    loop = asyncio.get_running_loop()
    sem = _ARGON2_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(_ARGON2_MAX_CONCURRENT)
        _ARGON2_SEMAPHORES[loop] = sem
    counter = _ARGON2_INFLIGHT.get(loop)
    if counter is None:
        counter = [0]
        _ARGON2_INFLIGHT[loop] = counter
    return sem, counter


def _get_argon2_semaphore() -> asyncio.Semaphore:
    sem, _ = _get_argon2_gate()
    return sem


async def _run_argon2_bounded(fn: Any, *args: Any) -> Any:
    sem, counter = _get_argon2_gate()
    if counter[0] >= _ARGON2_MAX_INFLIGHT:
        raise CryptoOverloadedError("Argon2id worker queue saturated; retry shortly")
    counter[0] += 1
    try:
        async with sem:
            loop = asyncio.get_running_loop()
            return await loop.run_in_executor(_ARGON2_EXECUTOR, fn, *args)
    finally:
        counter[0] -= 1


def _get_sig_verify_semaphore() -> asyncio.Semaphore:
    loop = asyncio.get_running_loop()
    sem = _SIG_VERIFY_SEMAPHORES.get(loop)
    if sem is None:
        sem = asyncio.Semaphore(_SIG_VERIFY_MAX_CONCURRENT)
        _SIG_VERIFY_SEMAPHORES[loop] = sem
    return sem


def hash_auth_secret(auth_secret: bytes) -> str:
    """Server-side Argon2id hash of the client-derived 32-byte ``auth_secret``."""
    if len(auth_secret) != ARGON2_HASH_LEN:
        raise ValueError(
            f"auth_secret must be {ARGON2_HASH_LEN} bytes, got {len(auth_secret)}"
        )
    return _SERVER_AUTH_HASHER.hash(auth_secret)


def verify_auth_secret(stored_hash: str, auth_secret: bytes) -> bool:
    """Verify a client-derived 32-byte ``auth_secret`` against a stored Argon2id PHC hash."""
    if len(auth_secret) != ARGON2_HASH_LEN:
        return False
    try:
        return _SERVER_AUTH_HASHER.verify(stored_hash, auth_secret)
    except (
        argon2.exceptions.VerifyMismatchError,
        argon2.exceptions.InvalidHashError,
        argon2.exceptions.VerificationError,
    ):
        return False


def hash_plain_password(password: str) -> str:
    """Server-side Argon2id hash of a variable-length password (e.g. ``server_password``)."""
    raw = password.encode("utf-8")
    if not raw or len(raw) > _MAX_PLAIN_PASSWORD_BYTES:
        raise ValueError(f"password must be 1..{_MAX_PLAIN_PASSWORD_BYTES} UTF-8 bytes")
    return _SERVER_AUTH_HASHER.hash(raw)


def verify_plain_password(stored_hash: str, password: str) -> bool:
    """Verify a variable-length password (<= 1024 UTF-8 bytes) against an Argon2id PHC hash."""
    raw = password.encode("utf-8")
    if not raw or len(raw) > _MAX_PLAIN_PASSWORD_BYTES:
        return False
    try:
        return _SERVER_AUTH_HASHER.verify(stored_hash, raw)
    except (
        argon2.exceptions.VerifyMismatchError,
        argon2.exceptions.InvalidHashError,
        argon2.exceptions.VerificationError,
    ):
        return False


async def hash_auth_secret_async(auth_secret: bytes) -> str:
    """Offload ``hash_auth_secret`` to the isolated Argon2id executor under a bounded queue."""
    return str(await _run_argon2_bounded(hash_auth_secret, auth_secret))


async def verify_auth_secret_async(stored_hash: str, auth_secret: bytes) -> bool:
    """Offload ``verify_auth_secret`` to the isolated Argon2id executor under a bounded queue."""
    return bool(await _run_argon2_bounded(verify_auth_secret, stored_hash, auth_secret))


async def hash_plain_password_async(password: str) -> str:
    """Offload ``hash_plain_password`` to the isolated Argon2id executor under a bounded queue."""
    return str(await _run_argon2_bounded(hash_plain_password, password))


async def verify_plain_password_async(stored_hash: str, password: str) -> bool:
    """Offload ``verify_plain_password`` to the isolated Argon2id executor under a bounded queue."""
    return bool(await _run_argon2_bounded(verify_plain_password, stored_hash, password))


async def sig_sign_async(
    ik_sig_priv: bytes,
    message: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bytes:
    """Offload Hybrid ``Ed25519 + ML-DSA-65`` signing to the isolated PQC signature executor."""
    loop = asyncio.get_running_loop()
    async with _get_sig_verify_semaphore():
        return await loop.run_in_executor(
            _PQC_SIG_EXECUTOR,
            functools.partial(sig_sign, ik_sig_priv, message, domain_prefix=domain_prefix),
        )


async def sig_verify_async(
    ik_sig_pub: bytes,
    message: bytes,
    signature: bytes,
    domain_prefix: bytes = MSG_SIG_DOMAIN,
) -> bool:
    """Offload Hybrid ``Ed25519 + ML-DSA-65`` verify to the isolated PQC signature executor."""
    loop = asyncio.get_running_loop()
    async with _get_sig_verify_semaphore():
        return await loop.run_in_executor(
            _PQC_SIG_EXECUTOR, sig_verify, ik_sig_pub, message, signature, domain_prefix
        )


# ---------------------------------------------------------------------------
# Server-Side Secret Encryption At Rest (HKDF-SHA384(CAMPFIRE_SECRET_KEY) + AES-256-GCM)
# ---------------------------------------------------------------------------


@functools.lru_cache(maxsize=64)
def derive_server_subkey(server_secret_key: bytes, purpose: str) -> bytes:
    """Derive a domain-separated 256-bit subkey from ``CAMPFIRE_SECRET_KEY``."""
    if len(server_secret_key) < 32:
        raise ValueError("server_secret_key must be at least 32 bytes")
    purpose_bytes = _to_utf8_no_pipe(purpose, "purpose")
    if not purpose_bytes:
        raise ValueError("purpose must be non-empty")
    return hkdf_sha384(
        ikm=server_secret_key,
        salt=b"",
        info=SERVER_SECRET_INFO_PREFIX + purpose_bytes,
        length=AES256GCM_KEY_LEN,
    )


def encrypt_server_secret(server_secret_key: bytes, purpose: str, plaintext: bytes) -> bytes:
    """Encrypt server-held secrets at rest (returns ``nonce_12b || ciphertext || tag_16b``)."""
    subkey = derive_server_subkey(server_secret_key, purpose)
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = SERVER_SECRET_INFO_PREFIX + purpose.encode("utf-8")
    return nonce + aead_encrypt(subkey, nonce, plaintext, aad)


def decrypt_server_secret(server_secret_key: bytes, purpose: str, blob: bytes) -> bytes:
    """Decrypt a blob produced by ``encrypt_server_secret``."""
    if len(blob) < AES256GCM_NONCE_LEN + AES256GCM_TAG_LEN:
        raise PqcDecryptionError("Encrypted server secret blob too short")
    subkey = derive_server_subkey(server_secret_key, purpose)
    nonce = blob[:AES256GCM_NONCE_LEN]
    ciphertext = blob[AES256GCM_NONCE_LEN:]
    aad = SERVER_SECRET_INFO_PREFIX + purpose.encode("utf-8")
    return aead_decrypt(subkey, nonce, ciphertext, aad)


# ---------------------------------------------------------------------------
# Phase 15: Immortal Communities M-of-N Quorum & Hash-Chained Replication Log
# ---------------------------------------------------------------------------


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _validate_issued_at(
    value: Any,
    *,
    now: int | None = None,
    max_future_skew_seconds: int = MAX_ISSUED_AT_FUTURE_SKEW_SECONDS,
) -> bool:
    ref_now = int(datetime.now(UTC).timestamp()) if now is None else int(now)
    max_ts = ref_now + max_future_skew_seconds
    if _is_strict_int(value):
        return 0 < value <= max_ts
    if isinstance(value, str):
        if not _STRICT_UTC_ISO_PATTERN.fullmatch(value):
            return False
        iso_norm = value[:-1] + "+00:00" if value.endswith("Z") else value
        try:
            parsed = datetime.fromisoformat(iso_norm)
        except ValueError:
            return False
        if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
            return False
        ts = parsed.timestamp()
        return 0 < ts <= max_ts
    return False


def _decode_strict_b64(raw: Any, expected_len: int) -> bytes | None:
    if not isinstance(raw, str) or not raw:
        return None
    try:
        decoded = base64.b64decode(raw, validate=True)
    except Exception:
        return None
    if len(decoded) != expected_len:
        return None
    return decoded


def _normalize_steward_fingerprint(fp: Any) -> str:
    if not isinstance(fp, str):
        raise ValueError("Steward fingerprint must be a 96-character hex SHA-384 string")
    norm = fp.strip().lower()
    if not _HEX_SHA384_LOWER_PATTERN.fullmatch(norm):
        raise ValueError("Steward fingerprint must be a 96-character hex SHA-384 string")
    return norm


def _validate_steward_entries(
    stewards: Any,
    *,
    require_sorted: bool = False,
) -> tuple[list[dict[str, str]] | None, str]:
    if not isinstance(stewards, list):
        return None, "stewards_must_be_list"
    if not (MIN_COMMUNITY_STEWARDS <= len(stewards) <= MAX_COMMUNITY_STEWARDS):
        return None, "steward_count_out_of_bounds"

    normalized: list[dict[str, str]] = []
    seen_fps: set[str] = set()
    for item in stewards:
        if not isinstance(item, dict):
            return None, "steward_entry_must_be_object"
        label = item.get("label")
        fp_raw = item.get("steward_sig_fp")
        pub_raw = item.get("steward_sig_pub")
        if not isinstance(label, str) or len(label) > 64:
            return None, "invalid_steward_label"
        if not isinstance(fp_raw, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(fp_raw):
            return None, "invalid_steward_fp"
        if fp_raw in seen_fps:
            return None, "duplicate_steward_fp"
        pub_bytes = _decode_strict_b64(pub_raw, HYBRID_SIG_PUB_LEN)
        if pub_bytes is None:
            return None, "invalid_steward_pub"
        actual_fp = sig_fingerprint_sha384(pub_bytes).hex().lower()
        if not hmac.compare_digest(actual_fp, fp_raw):
            return None, "steward_fp_pub_mismatch"
        seen_fps.add(fp_raw)
        normalized.append(
            {
                "label": label,
                "steward_sig_fp": fp_raw,
                "steward_sig_pub": pub_raw,
            }
        )

    if require_sorted:
        fps = [entry["steward_sig_fp"] for entry in normalized]
        if fps != sorted(fps):
            return None, "stewards_not_sorted"
    return normalized, "ok"


def compute_community_id(threshold: int, stewards: list[str] | tuple[str, ...]) -> str:
    """Compute immutable SHA-384 ``community_id`` over ``(threshold, sorted unique fps)``."""
    if not _is_strict_int(threshold):
        raise ValueError("threshold must be an integer")
    if not isinstance(stewards, (list, tuple)):
        raise ValueError("stewards must be a list or tuple of SHA-384 hex fingerprints")
    count = len(stewards)
    if not (MIN_COMMUNITY_STEWARDS <= threshold <= count <= MAX_COMMUNITY_STEWARDS):
        raise ValueError(
            f"Require {MIN_COMMUNITY_STEWARDS} <= threshold ({threshold}) "
            f"<= len(stewards) ({count}) <= {MAX_COMMUNITY_STEWARDS}"
        )
    norm_fps = [_normalize_steward_fingerprint(fp) for fp in stewards]
    if len(set(norm_fps)) != len(norm_fps):
        raise ValueError("Steward fingerprints must be unique")
    sorted_fps = sorted(norm_fps)
    payload = {"steward_fingerprints": sorted_fps, "threshold": threshold}
    return hashlib.sha384(COMMUNITY_ROOT_DOMAIN + canonical_json_bytes(payload)).hexdigest()


def build_migration_cert_payload(
    *,
    community_id: str,
    issued_at: int | str,
    monotonic_seq: int,
    new_api_base_url: str,
    new_domain: str,
    new_server_sig_fp: str,
    new_server_sig_pub: str,
    old_domain: str,
    reason: str,
    threshold: int,
) -> dict[str, Any]:
    """Build the canonical ``DomainMigrationCertificate`` signing payload."""
    cid = _normalize_steward_fingerprint(community_id)
    new_fp = _normalize_steward_fingerprint(new_server_sig_fp)
    if not _is_strict_int(monotonic_seq) or monotonic_seq < 1:
        raise ValueError("monotonic_seq must be a positive integer")
    if not _is_strict_int(threshold) or not (
        MIN_COMMUNITY_STEWARDS <= threshold <= MAX_COMMUNITY_STEWARDS
    ):
        raise ValueError("threshold must be between 1 and 16")
    if not isinstance(reason, str) or len(reason) > MAX_MIGRATION_REASON_LEN:
        raise ValueError(f"reason must be a string of at most {MAX_MIGRATION_REASON_LEN} chars")
    return {
        "community_id": cid,
        "issued_at": issued_at,
        "monotonic_seq": monotonic_seq,
        "new_api_base_url": new_api_base_url,
        "new_domain": new_domain.strip().lower(),
        "new_server_sig_fp": new_fp,
        "new_server_sig_pub": new_server_sig_pub,
        "old_domain": old_domain.strip().lower(),
        "reason": reason,
        "threshold": threshold,
    }


def _verify_quorum_signatures(
    *,
    message: bytes,
    domain_prefix: bytes,
    quorum_sigs: Any,
    active_stewards: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    required_threshold: int,
) -> tuple[bool, str]:
    if not _is_strict_int(required_threshold) or required_threshold < 1:
        return False, "invalid_required_threshold"
    if not isinstance(quorum_sigs, list):
        return False, "quorum_sigs_must_be_list"
    if len(quorum_sigs) > MAX_COMMUNITY_STEWARDS:
        return False, "too_many_quorum_sigs"

    steward_pubs: dict[str, bytes] = {}
    for st in active_stewards:
        if not isinstance(st, dict):
            return False, "invalid_active_steward"
        fp = st.get("steward_sig_fp")
        pub_b64 = st.get("steward_sig_pub")
        if not isinstance(fp, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(fp.lower()):
            return False, "invalid_active_steward_fp"
        fp_norm = fp.lower()
        pub_bytes = _decode_strict_b64(pub_b64, HYBRID_SIG_PUB_LEN)
        if pub_bytes is None:
            return False, "invalid_active_steward_pub"
        if not hmac.compare_digest(sig_fingerprint_sha384(pub_bytes).hex().lower(), fp_norm):
            return False, "active_steward_fp_mismatch"
        steward_pubs[fp_norm] = pub_bytes

    seen_fps: set[str] = set()
    for entry in quorum_sigs:
        if not isinstance(entry, dict):
            return False, "quorum_sig_entry_must_be_object"
        fp_raw = entry.get("steward_fp")
        sig_raw = entry.get("signature")
        if not isinstance(fp_raw, str):
            return False, "invalid_signer_fp"
        fp_norm = fp_raw.strip().lower()
        if not _HEX_SHA384_LOWER_PATTERN.fullmatch(fp_norm):
            return False, "invalid_signer_fp"
        if fp_norm in seen_fps:
            return False, "duplicate_steward_sig"
        pub_bytes = steward_pubs.get(fp_norm)
        if pub_bytes is None:
            return False, "unknown_steward_signer"
        sig_bytes = _decode_strict_b64(sig_raw, HYBRID_SIG_LEN)
        if sig_bytes is None:
            return False, "invalid_steward_signature_format"
        if not sig_verify(pub_bytes, message, sig_bytes, domain_prefix=domain_prefix):
            return False, "invalid_steward_signature"
        seen_fps.add(fp_norm)

    if len(seen_fps) < required_threshold:
        return False, "insufficient_quorum"
    return True, "ok"


_MIGRATION_PAYLOAD_KEYS: Final[frozenset[str]] = frozenset(
    {
        "community_id",
        "issued_at",
        "monotonic_seq",
        "new_api_base_url",
        "new_domain",
        "new_server_sig_fp",
        "new_server_sig_pub",
        "old_domain",
        "reason",
        "threshold",
    }
)


_MIGRATION_CERT_KEYS: Final[frozenset[str]] = _MIGRATION_PAYLOAD_KEYS | {"quorum_sigs"}


def verify_migration_cert(
    cert: dict[str, Any],
    active_stewards: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *,
    required_threshold: int,
    expected_community_id: str | None = None,
    last_seq: int | None = None,
    now: int | None = None,
    max_future_skew_seconds: int = MAX_ISSUED_AT_FUTURE_SKEW_SECONDS,
) -> tuple[bool, str]:
    """Verify an M-of-N PQ-signed ``DomainMigrationCertificate``."""
    if not isinstance(cert, dict):
        return False, "cert_must_be_object"
    cert_keys = set(cert.keys())
    if not _MIGRATION_PAYLOAD_KEYS.issubset(cert_keys):
        return False, "missing_cert_fields"
    if "quorum_sigs" not in cert_keys:
        return False, "missing_quorum_sigs"
    if cert_keys != _MIGRATION_CERT_KEYS:
        return False, "unexpected_cert_fields"

    payload = {key: cert[key] for key in _MIGRATION_PAYLOAD_KEYS}
    cid = payload["community_id"]
    if not isinstance(cid, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(cid):
        return False, "invalid_community_id"
    if expected_community_id is not None and not hmac.compare_digest(
        cid, expected_community_id.strip().lower()
    ):
        return False, "community_id_mismatch"

    seq = payload["monotonic_seq"]
    if not _is_strict_int(seq) or seq < 1:
        return False, "invalid_monotonic_seq"
    if last_seq is not None and seq <= last_seq:
        return False, "stale_monotonic_seq"

    threshold = payload["threshold"]
    if not _is_strict_int(threshold) or threshold != required_threshold:
        return False, "threshold_mismatch"

    if not _validate_issued_at(
        payload["issued_at"],
        now=now,
        max_future_skew_seconds=max_future_skew_seconds,
    ):
        return False, "invalid_issued_at"
    for str_field in ("new_api_base_url", "new_domain", "old_domain", "reason"):
        if not isinstance(payload[str_field], str):
            return False, f"invalid_{str_field}"
    if len(payload["reason"]) > MAX_MIGRATION_REASON_LEN:
        return False, "reason_too_long"
    if not payload["new_domain"].strip() or not payload["old_domain"].strip():
        return False, "empty_domain"
    raw_url = payload["new_api_base_url"].strip()
    if not raw_url:
        return False, "empty_new_api_base_url"
    parsed_mig = urlsplit(raw_url)
    mig_host = (parsed_mig.hostname or "").strip().lower().rstrip(".")
    new_dom = payload["new_domain"].strip().lower().rstrip(".")
    is_loopback = mig_host in ("127.0.0.1", "localhost", "::1")
    if parsed_mig.scheme != "https" and not (parsed_mig.scheme == "http" and is_loopback):
        return False, "insecure_new_api_base_url"
    if parsed_mig.username or parsed_mig.password or parsed_mig.query or parsed_mig.fragment:
        return False, "invalid_new_api_base_url_components"
    if not mig_host or (mig_host != new_dom and not mig_host.endswith(f".{new_dom}")):
        return False, "new_api_base_url_host_mismatch"

    new_pub = _decode_strict_b64(payload["new_server_sig_pub"], HYBRID_SIG_PUB_LEN)
    if new_pub is None:
        return False, "invalid_new_server_sig_pub"
    new_fp = payload["new_server_sig_fp"]
    if not isinstance(new_fp, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(new_fp):
        return False, "invalid_new_server_sig_fp"
    if not hmac.compare_digest(sig_fingerprint_sha384(new_pub).hex().lower(), new_fp):
        return False, "new_server_sig_fp_mismatch"

    return _verify_quorum_signatures(
        message=canonical_json_bytes(payload),
        domain_prefix=COMMUNITY_MIGRATION_SIG_DOMAIN,
        quorum_sigs=cert["quorum_sigs"],
        active_stewards=active_stewards,
        required_threshold=required_threshold,
    )


def build_quorum_update_payload(
    *,
    community_id: str,
    issued_at: int | str,
    new_stewards: list[dict[str, str]] | tuple[dict[str, str], ...],
    new_threshold: int,
    quorum_seq: int,
) -> dict[str, Any]:
    """Build the canonical Quorum Update signing payload sorted by ``steward_sig_fp``."""
    cid = _normalize_steward_fingerprint(community_id)
    if not _is_strict_int(quorum_seq) or quorum_seq < 1:
        raise ValueError("quorum_seq must be a positive integer")
    if not _is_strict_int(new_threshold):
        raise ValueError("new_threshold must be an integer")
    validated, reason = _validate_steward_entries(list(new_stewards), require_sorted=False)
    if validated is None:
        raise ValueError(f"Invalid new_stewards: {reason}")
    sorted_stewards = sorted(validated, key=lambda s: s["steward_sig_fp"])
    if not (MIN_COMMUNITY_STEWARDS <= new_threshold <= len(sorted_stewards)):
        raise ValueError("new_threshold must satisfy 1 <= new_threshold <= len(new_stewards)")
    return {
        "community_id": cid,
        "issued_at": issued_at,
        "new_stewards": sorted_stewards,
        "new_threshold": new_threshold,
        "quorum_seq": quorum_seq,
    }


_QUORUM_UPDATE_KEYS: Final[frozenset[str]] = frozenset(
    {"community_id", "issued_at", "new_stewards", "new_threshold", "quorum_seq"}
)


def verify_quorum_update(
    payload: dict[str, Any],
    quorum_sigs: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    active_stewards: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    *,
    required_threshold: int,
    expected_community_id: str | None = None,
    last_quorum_seq: int | None = None,
    now: int | None = None,
    max_future_skew_seconds: int = MAX_ISSUED_AT_FUTURE_SKEW_SECONDS,
) -> tuple[bool, str]:
    """Verify an M-of-N PQ-signed Quorum Update against the current active stewards."""
    if not isinstance(payload, dict):
        return False, "payload_must_be_object"
    if set(payload.keys()) != _QUORUM_UPDATE_KEYS:
        return False, "invalid_payload_keys"

    cid = payload["community_id"]
    if not isinstance(cid, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(cid):
        return False, "invalid_community_id"
    if expected_community_id is not None and not hmac.compare_digest(
        cid, expected_community_id.strip().lower()
    ):
        return False, "community_id_mismatch"

    if not _validate_issued_at(
        payload["issued_at"],
        now=now,
        max_future_skew_seconds=max_future_skew_seconds,
    ):
        return False, "invalid_issued_at"

    qseq = payload["quorum_seq"]
    if not _is_strict_int(qseq) or qseq < 1:
        return False, "invalid_quorum_seq"
    if last_quorum_seq is not None and qseq <= last_quorum_seq:
        return False, "stale_quorum_seq"

    new_stewards, reason = _validate_steward_entries(
        payload["new_stewards"], require_sorted=True
    )
    if new_stewards is None:
        return False, reason

    new_threshold = payload["new_threshold"]
    if not _is_strict_int(new_threshold) or not (
        MIN_COMMUNITY_STEWARDS <= new_threshold <= len(new_stewards)
    ):
        return False, "invalid_new_threshold"

    return _verify_quorum_signatures(
        message=canonical_json_bytes(payload),
        domain_prefix=COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
        quorum_sigs=list(quorum_sigs) if isinstance(quorum_sigs, tuple) else quorum_sigs,
        active_stewards=active_stewards,
        required_threshold=required_threshold,
    )


def compute_replication_entry_hash(
    prev_entry_hash: str,
    seq: int,
    entry_type: str,
    entity_id: str,
    payload_json: dict[str, Any],
) -> str:
    """Compute SHA-384 hex digest chaining a replication log entry to ``prev_entry_hash``."""
    if not isinstance(prev_entry_hash, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(
        prev_entry_hash
    ):
        raise ValueError("prev_entry_hash must be 96 lowercase hex characters")
    if not _is_strict_int(seq) or seq < 1:
        raise ValueError("seq must be a positive integer")
    if entry_type not in REPLICATION_ENTRY_TYPES:
        raise ValueError(f"Unsupported replication entry_type: {entry_type!r}")
    if not isinstance(entity_id, str) or not entity_id or "|" in entity_id:
        raise ValueError("entity_id must be a non-empty string without '|'")
    canonical_payload = canonical_json_bytes(payload_json).decode("utf-8")
    preimage = f"{prev_entry_hash}|{seq}|{entry_type}|{entity_id}|{canonical_payload}".encode()
    return hashlib.sha384(preimage).hexdigest()


def sign_replication_entry(server_sig_priv: bytes, entry_hash: str) -> bytes:
    """Sign a replication log ``entry_hash`` with the server Hybrid Ed25519+ML-DSA-65 key."""
    if not isinstance(entry_hash, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(entry_hash):
        raise ValueError("entry_hash must be 96 lowercase hex characters")
    return sig_sign(
        server_sig_priv,
        entry_hash.encode("ascii"),
        domain_prefix=REPLICATION_LOG_SIG_DOMAIN,
    )


def verify_replication_entry(
    server_sig_pub: bytes,
    entry_hash: str,
    signature: bytes,
) -> bool:
    """Verify a server Hybrid Ed25519+ML-DSA-65 signature over a replication ``entry_hash``."""
    if not isinstance(entry_hash, str) or not _HEX_SHA384_LOWER_PATTERN.fullmatch(entry_hash):
        return False
    return sig_verify(
        server_sig_pub,
        entry_hash.encode("ascii"),
        signature,
        domain_prefix=REPLICATION_LOG_SIG_DOMAIN,
    )


# ---------------------------------------------------------------------------
# Phase 16: Merkle-Batch CEK Envelope Signing & Hybrid PQ-TreeKEM (O(log D))
# ---------------------------------------------------------------------------


def compute_merkle_leaf_hash(envelope_sig_payload: bytes) -> bytes:
    """Compute 48-byte SHA-384 Merkle leaf hash over a CEK envelope signature payload."""
    return hashlib.sha384(CEK_MERKLE_LEAF_DOMAIN + envelope_sig_payload).digest()


def compute_merkle_node_hash(left: bytes, right: bytes) -> bytes:
    """Compute 48-byte SHA-384 internal Merkle node hash from two 48-byte children."""
    if len(left) != MERKLE_HASH_LEN or len(right) != MERKLE_HASH_LEN:
        raise ValueError(f"Merkle node children must each be {MERKLE_HASH_LEN} bytes")
    return hashlib.sha384(CEK_MERKLE_NODE_DOMAIN + left + right).digest()


def compute_merkle_root(leaf_hashes: list[bytes] | tuple[bytes, ...]) -> bytes:
    """Compute SHA-384 Merkle root promoting any odd trailing node as-is."""
    if not leaf_hashes:
        raise ValueError("leaf_hashes must be non-empty")
    for leaf in leaf_hashes:
        if len(leaf) != MERKLE_HASH_LEN:
            raise ValueError(f"Each leaf hash must be {MERKLE_HASH_LEN} bytes, got {len(leaf)}")
    level = list(leaf_hashes)
    while len(level) > 1:
        next_level: list[bytes] = []
        i = 0
        n = len(level)
        while i < n:
            if i + 1 < n:
                next_level.append(compute_merkle_node_hash(level[i], level[i + 1]))
            else:
                next_level.append(level[i])
            i += 2
        level = next_level
    return level[0]


def build_merkle_proofs(
    leaf_hashes: list[bytes] | tuple[bytes, ...],
) -> tuple[bytes, list[list[dict[str, str]]]]:
    """Compute ``(merkle_root, proofs)`` for all leaves in a single bottom-up pass.

    Each proof step uses ``{"hash": "<96-char lowercase hex>", "side": "L"|"R"}``.
    Odd trailing nodes promoted as-is emit no proof step for that level.
    """
    if not leaf_hashes:
        raise ValueError("leaf_hashes must be non-empty")
    for leaf in leaf_hashes:
        if len(leaf) != MERKLE_HASH_LEN:
            raise ValueError(f"Each leaf hash must be {MERKLE_HASH_LEN} bytes, got {len(leaf)}")
    levels: list[list[bytes]] = [list(leaf_hashes)]
    while len(levels[-1]) > 1:
        cur = levels[-1]
        nxt: list[bytes] = []
        i = 0
        n = len(cur)
        while i < n:
            if i + 1 < n:
                nxt.append(compute_merkle_node_hash(cur[i], cur[i + 1]))
            else:
                nxt.append(cur[i])
            i += 2
        levels.append(nxt)

    root = levels[-1][0]
    proofs: list[list[dict[str, str]]] = []
    for leaf_idx in range(len(leaf_hashes)):
        idx = leaf_idx
        steps: list[dict[str, str]] = []
        for level in levels[:-1]:
            if idx % 2 == 0:
                if idx + 1 < len(level):
                    steps.append({"hash": level[idx + 1].hex(), "side": "R"})
            else:
                steps.append({"hash": level[idx - 1].hex(), "side": "L"})
            idx //= 2
        proofs.append(steps)
    return root, proofs


def verify_merkle_proof(
    leaf_hash: bytes,
    proof: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    expected_root: bytes,
    *,
    leaf_count: int | None = None,
) -> bool:
    """Verify a SHA-384 Merkle inclusion proof against ``expected_root``.

    Strictly accepts bounded steps formatted as exact 2-key dicts:
    ``{"hash": "<96-char lowercase hex>", "side": "L"|"R"}``.
    """
    if len(leaf_hash) != MERKLE_HASH_LEN or len(expected_root) != MERKLE_HASH_LEN:
        return False
    if not isinstance(proof, (list, tuple)):
        return False
    if len(proof) > MAX_MERKLE_PROOF_DEPTH:
        return False
    if leaf_count is not None:
        if not _is_strict_int(leaf_count) or leaf_count < 1:
            return False
        if len(proof) > (leaf_count - 1).bit_length():
            return False
    cur = leaf_hash
    for step in proof:
        if not isinstance(step, dict) or set(step.keys()) != {"hash", "side"}:
            return False
        side = step.get("side")
        hash_hex = step.get("hash")
        if side not in ("L", "R") or not isinstance(hash_hex, str):
            return False
        if not _HEX_SHA384_LOWER_PATTERN.fullmatch(hash_hex):
            return False
        sibling = bytes.fromhex(hash_hex)
        if side == "L":
            cur = compute_merkle_node_hash(sibling, cur)
        else:
            cur = compute_merkle_node_hash(cur, sibling)
    return hmac.compare_digest(cur, expected_root)


def build_merkle_batch_sig_payload(
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    merkle_root: bytes,
    leaf_count: int,
) -> bytes:
    """Build exact 92-byte Merkle-batch root signing payload."""
    ch_uuid = channel_id if isinstance(channel_id, UUID) else UUID(str(channel_id))
    sender_uuid = (
        sender_device_id if isinstance(sender_device_id, UUID) else UUID(str(sender_device_id))
    )
    if not _is_strict_int(epoch) or epoch < 1:
        raise ValueError(f"epoch must be a positive integer, got {epoch}")
    if len(merkle_root) != MERKLE_HASH_LEN:
        raise ValueError(f"merkle_root must be {MERKLE_HASH_LEN} bytes, got {len(merkle_root)}")
    if not _is_strict_int(leaf_count) or leaf_count < 1 or leaf_count > 0xFFFFFFFF:
        raise ValueError(f"leaf_count must be in [1, 2^32 - 1], got {leaf_count}")
    return (
        ch_uuid.bytes
        + epoch.to_bytes(8, "big")
        + sender_uuid.bytes
        + merkle_root
        + leaf_count.to_bytes(4, "big")
    )


def sign_merkle_batch(
    sender_ik_sig_priv: bytes,
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    merkle_root: bytes,
    leaf_count: int,
) -> bytes:
    """Sign a 92-byte Merkle-batch CEK envelope root with a single domain prefix."""
    payload = build_merkle_batch_sig_payload(
        channel_id, epoch, sender_device_id, merkle_root, leaf_count
    )
    return sig_sign(
        sender_ik_sig_priv,
        payload,
        domain_prefix=CEK_MERKLE_BATCH_SIG_DOMAIN,
    )


def verify_merkle_batch_sig(
    sender_ik_sig_pub: bytes,
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    merkle_root: bytes,
    leaf_count: int,
    signature: bytes,
) -> bool:
    """Verify a Merkle-batch CEK envelope root signature with a single domain prefix."""
    try:
        payload = build_merkle_batch_sig_payload(
            channel_id, epoch, sender_device_id, merkle_root, leaf_count
        )
    except (ValueError, TypeError):
        return False
    return sig_verify(
        sender_ik_sig_pub,
        payload,
        signature,
        domain_prefix=CEK_MERKLE_BATCH_SIG_DOMAIN,
    )


async def verify_merkle_batch_sig_async(
    sender_ik_sig_pub: bytes,
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    merkle_root: bytes,
    leaf_count: int,
    signature: bytes,
) -> bool:
    """Verify a Merkle-batch CEK envelope root signature on the bounded PQC executor."""
    try:
        payload = build_merkle_batch_sig_payload(
            channel_id, epoch, sender_device_id, merkle_root, leaf_count
        )
    except (ValueError, TypeError):
        return False
    return await sig_verify_async(
        sender_ik_sig_pub,
        payload,
        signature,
        domain_prefix=CEK_MERKLE_BATCH_SIG_DOMAIN,
    )


def treekem_capacity(leaf_count: int) -> int:
    """Return power-of-two capacity for a left-balanced complete binary TreeKEM tree."""
    if not _is_strict_int(leaf_count) or leaf_count < 1:
        raise ValueError(f"leaf_count must be a positive integer, got {leaf_count!r}")
    return 1 if leaf_count <= 1 else (1 << (leaf_count - 1).bit_length())


def treekem_max_node_index(leaf_count: int) -> int:
    """Return inclusive maximum TreeKEM node index ``2 * capacity - 2``."""
    return 2 * treekem_capacity(leaf_count) - 2


def treekem_leaf_node_index(leaf_idx: int, leaf_count: int) -> int:
    """Return binary-heap node index for leaf ``leaf_idx`` (``0 <= leaf_idx < leaf_count``)."""
    if not _is_strict_int(leaf_idx) or leaf_idx < 0 or leaf_idx >= leaf_count:
        raise ValueError(f"leaf_idx must be in [0, {leaf_count - 1}], got {leaf_idx!r}")
    return (treekem_capacity(leaf_count) - 1) + leaf_idx


def treekem_dirty_nodes_for_removals(
    removed_leaf_indices: list[int] | tuple[int, ...],
    leaf_count: int,
) -> set[int]:
    """Return all leaf nodes and ancestor nodes up to root ``0`` dirty from removals."""
    dirty: set[int] = set()
    for r_leaf in removed_leaf_indices:
        node = treekem_leaf_node_index(r_leaf, leaf_count)
        while True:
            if node in dirty:
                break
            dirty.add(node)
            if node == 0:
                break
            node = (node - 1) // 2
    return dirty


def build_treekem_commit_sig_payload(
    *,
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    leaf_count: int,
    updated_nodes: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    copath_ciphertexts: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    removed_leaf_indices: list[int] | tuple[int, ...],
) -> bytes:
    """Build canonical UTF-8 JSON bytes for a Hybrid PQ-TreeKEM v2 commit signature."""
    sorted_updated = sorted(
        (
            {
                "encrypted_node_priv_b64": str(n["encrypted_node_priv_b64"]),
                "node_idx": int(n["node_idx"]),
                "node_pub_b64": str(n["node_pub_b64"]),
            }
            for n in updated_nodes
        ),
        key=lambda n: n["node_idx"],
    )
    sorted_copath = sorted(
        (
            {
                "kem_ciphertext_b64": str(c["kem_ciphertext_b64"]),
                "node_idx": int(c["node_idx"]),
                "target_node_idx": int(c["target_node_idx"]),
                "wrapped_path_secret_b64": str(c["wrapped_path_secret_b64"]),
            }
            for c in copath_ciphertexts
        ),
        key=lambda c: (c["node_idx"], c["target_node_idx"]),
    )
    sorted_removed = sorted({int(i) for i in removed_leaf_indices})
    return canonical_json_bytes(
        {
            "channel_id": str(channel_id).strip().lower(),
            "copath_ciphertexts": sorted_copath,
            "epoch": int(epoch),
            "leaf_count": int(leaf_count),
            "removed_leaf_indices": sorted_removed,
            "sender_device_id": str(sender_device_id).strip().lower(),
            "updated_nodes": sorted_updated,
        }
    )


def sign_treekem_commit(
    sender_ik_sig_priv: bytes,
    *,
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    leaf_count: int,
    updated_nodes: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    copath_ciphertexts: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    removed_leaf_indices: list[int] | tuple[int, ...],
) -> bytes:
    """Sign a Hybrid PQ-TreeKEM v2 commit payload with a single domain prefix."""
    payload = build_treekem_commit_sig_payload(
        channel_id=channel_id,
        epoch=epoch,
        sender_device_id=sender_device_id,
        leaf_count=leaf_count,
        updated_nodes=updated_nodes,
        copath_ciphertexts=copath_ciphertexts,
        removed_leaf_indices=removed_leaf_indices,
    )
    return sig_sign(
        sender_ik_sig_priv,
        payload,
        domain_prefix=TREEKEM_COMMIT_SIG_DOMAIN,
    )


def verify_treekem_commit_sig(
    sender_ik_sig_pub: bytes,
    *,
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    leaf_count: int,
    updated_nodes: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    copath_ciphertexts: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    removed_leaf_indices: list[int] | tuple[int, ...],
    signature: bytes,
) -> bool:
    """Verify a Hybrid PQ-TreeKEM v2 commit signature with a single domain prefix."""
    try:
        payload = build_treekem_commit_sig_payload(
            channel_id=channel_id,
            epoch=epoch,
            sender_device_id=sender_device_id,
            leaf_count=leaf_count,
            updated_nodes=updated_nodes,
            copath_ciphertexts=copath_ciphertexts,
            removed_leaf_indices=removed_leaf_indices,
        )
    except (ValueError, TypeError, KeyError):
        return False
    return sig_verify(
        sender_ik_sig_pub,
        payload,
        signature,
        domain_prefix=TREEKEM_COMMIT_SIG_DOMAIN,
    )


async def verify_treekem_commit_sig_async(
    sender_ik_sig_pub: bytes,
    *,
    channel_id: UUID | str,
    epoch: int,
    sender_device_id: UUID | str,
    leaf_count: int,
    updated_nodes: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    copath_ciphertexts: list[dict[str, Any]] | tuple[dict[str, Any], ...],
    removed_leaf_indices: list[int] | tuple[int, ...],
    signature: bytes,
) -> bool:
    """Verify a Hybrid PQ-TreeKEM v2 commit signature on the bounded PQC executor."""
    try:
        payload = build_treekem_commit_sig_payload(
            channel_id=channel_id,
            epoch=epoch,
            sender_device_id=sender_device_id,
            leaf_count=leaf_count,
            updated_nodes=updated_nodes,
            copath_ciphertexts=copath_ciphertexts,
            removed_leaf_indices=removed_leaf_indices,
        )
    except (ValueError, TypeError, KeyError):
        return False
    return await sig_verify_async(
        sender_ik_sig_pub,
        payload,
        signature,
        domain_prefix=TREEKEM_COMMIT_SIG_DOMAIN,
    )


# ---------------------------------------------------------------------------
# Phase 19: Constellation Supernode Mesh Verifiers
# ---------------------------------------------------------------------------

CONSTELLATION_VOUCHER_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-voucher-v1|"
CONSTELLATION_ROSTER_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-roster-v1|"
CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN: Final[bytes] = b"campfire-constellation-locator-v1|"
MAX_CONSTELLATION_VOUCHER_TTL_SECONDS: Final[int] = 43200
MAX_MESH_ROSTER_TTL_SECONDS: Final[int] = 7 * 86400
MAX_MESH_ROSTER_PEERS: Final[int] = 16
_CONSTELLATION_HEX96_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-f]{96}$")


def sign_locator_attestation(
    *,
    server_priv: bytes,
    server_sig_pub: bytes,
    domain: str,
    community_id: str | None,
    api_base_url: str,
    issued_at: int,
    expires_at: int,
) -> dict[str, Any]:
    """Sign a compact PQ server locator attestation for Nexus mesh sync."""
    fp = sig_fingerprint_sha384(server_sig_pub).hex().lower()
    att: dict[str, Any] = {
        "v": 1,
        "domain": domain.strip().lower(),
        "community_id": community_id.strip().lower() if community_id else None,
        "api_base_url": api_base_url.strip().rstrip("/"),
        "server_sig_pub": base64.b64encode(server_sig_pub).decode("ascii"),
        "server_sig_fingerprint_sha384": fp,
        "issued_at": int(issued_at),
        "expires_at": int(expires_at),
    }
    sig = sig_sign(
        server_priv,
        _constellation_canonical_ascii(att),
        domain_prefix=CONSTELLATION_LOCATOR_ATTESTATION_SIG_DOMAIN,
    )
    return {
        "attestation": att,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def _constellation_canonical_ascii(obj: Any) -> bytes:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")


def _constellation_norm_url(raw: Any, field_name: str) -> str:
    if not isinstance(raw, str):
        raise ValueError(f"{field_name} must be a string")
    cleaned = raw.strip().rstrip("/")
    if not cleaned or not (cleaned.startswith("https://") or cleaned.startswith("http://")):
        raise ValueError(f"{field_name} must be a valid http(s) URL")
    return cleaned


def _constellation_b64_exact(raw: Any, expected_len: int, field_name: str) -> bytes:
    if not isinstance(raw, str) or not raw.strip():
        raise ValueError(f"{field_name} must be a non-empty base64 string")
    decoded = base64.b64decode(raw.strip(), validate=True)
    if len(decoded) != expected_len:
        raise ValueError(f"{field_name} must be {expected_len} bytes, got {len(decoded)}")
    return decoded


def verify_constellation_voucher(
    envelope: dict[str, Any],
    issuer_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed ConstellationVoucher envelope (matches SDK vectors)."""
    if not isinstance(envelope, dict):
        raise ValueError("Voucher envelope must be an object")
    voucher = envelope.get("voucher")
    sig_b64 = envelope.get("signature")
    if not isinstance(voucher, dict):
        raise ValueError("Voucher payload must be an object")
    if voucher.get("v") != 1:
        raise ValueError("Unsupported voucher version")
    issuer_id = voucher.get("issuer_nexus_id")
    if not isinstance(issuer_id, str) or not _CONSTELLATION_HEX96_RE.fullmatch(issuer_id):
        raise ValueError("Invalid issuer_nexus_id")
    if issuer_id != sig_fingerprint_sha384(issuer_sig_pub).hex():
        raise ValueError("issuer_nexus_id does not match issuer public key")
    _constellation_norm_url(voucher.get("issuer_nexus_url"), "issuer_nexus_url")
    _constellation_norm_url(voucher.get("api_base_url"), "api_base_url")
    domain = voucher.get("domain")
    if not isinstance(domain, str) or not domain.strip():
        raise ValueError("Voucher domain must be non-empty")
    fp = voucher.get("server_sig_fingerprint_sha384")
    if not isinstance(fp, str) or not _CONSTELLATION_HEX96_RE.fullmatch(fp):
        raise ValueError("Invalid server_sig_fingerprint_sha384")
    cid = voucher.get("community_id")
    if cid is not None and (not isinstance(cid, str) or not _CONSTELLATION_HEX96_RE.fullmatch(cid)):
        raise ValueError("Invalid community_id")
    issued_at = voucher.get("issued_at")
    expires_at = voucher.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ValueError("issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ValueError("expires_at must be an integer")
    if expires_at <= issued_at or expires_at - issued_at > MAX_CONSTELLATION_VOUCHER_TTL_SECONDS:
        raise ValueError("Invalid voucher TTL bounds")
    if issued_at > now + max_clock_skew_seconds:
        raise ValueError("Voucher issued_at is too far in the future")
    if expires_at < now - max_clock_skew_seconds:
        raise ValueError("Voucher has expired")
    if "domain_first_seen_at" in voucher and voucher["domain_first_seen_at"] is not None:
        fs = voucher["domain_first_seen_at"]
        if not isinstance(fs, int) or isinstance(fs, bool) or fs <= 0:
            raise ValueError("Invalid voucher domain_first_seen_at")
    if "admission_tier" in voucher and voucher["admission_tier"] is not None:
        at = voucher["admission_tier"]
        if not isinstance(at, str) or at not in ("curated", "automated"):
            raise ValueError("Invalid voucher admission_tier")
    sig_bytes = _constellation_b64_exact(sig_b64, HYBRID_SIG_LEN, "voucher.signature")
    if not sig_verify(
        issuer_sig_pub,
        _constellation_canonical_ascii(voucher),
        sig_bytes,
        domain_prefix=CONSTELLATION_VOUCHER_SIG_DOMAIN,
    ):
        raise ValueError("Invalid ConstellationVoucher hybrid signature")
    return voucher


def verify_constellation_mesh_roster(
    envelope: dict[str, Any],
    issuer_sig_pub: bytes,
    *,
    now: int,
    max_clock_skew_seconds: int = 300,
) -> dict[str, Any]:
    """Verify a PQ-signed 1-hop ConstellationMeshRoster envelope."""
    if not isinstance(envelope, dict):
        raise ValueError("Roster envelope must be an object")
    roster = envelope.get("roster")
    sig_b64 = envelope.get("signature")
    if not isinstance(roster, dict):
        raise ValueError("Roster payload must be an object")
    if roster.get("v") != 1:
        raise ValueError("Unsupported roster version")
    nexus_id = roster.get("nexus_id")
    if not isinstance(nexus_id, str) or not _CONSTELLATION_HEX96_RE.fullmatch(nexus_id):
        raise ValueError("Invalid roster nexus_id")
    if nexus_id != sig_fingerprint_sha384(issuer_sig_pub).hex():
        raise ValueError("Roster nexus_id does not match issuer key")
    _constellation_norm_url(roster.get("nexus_url"), "roster.nexus_url")
    issued_at = roster.get("issued_at")
    expires_at = roster.get("expires_at")
    if not isinstance(issued_at, int) or isinstance(issued_at, bool):
        raise ValueError("roster.issued_at must be an integer")
    if not isinstance(expires_at, int) or isinstance(expires_at, bool):
        raise ValueError("roster.expires_at must be an integer")
    if expires_at <= issued_at or expires_at - issued_at > MAX_MESH_ROSTER_TTL_SECONDS:
        raise ValueError("Invalid roster TTL bounds")
    if issued_at > now + max_clock_skew_seconds:
        raise ValueError("Roster issued_at is too far in the future")
    if expires_at < now - max_clock_skew_seconds:
        raise ValueError("Roster has expired")
    peers = roster.get("peers")
    if not isinstance(peers, list) or len(peers) > MAX_MESH_ROSTER_PEERS:
        raise ValueError("Invalid roster peers list")
    seen: set[str] = set()
    for p in peers:
        if not isinstance(p, dict):
            raise ValueError("Each roster peer must be an object")
        pid = p.get("nexus_id")
        if not isinstance(pid, str) or not _CONSTELLATION_HEX96_RE.fullmatch(pid):
            raise ValueError("Invalid peer nexus_id in roster")
        if pid == nexus_id or pid in seen:
            raise ValueError("Duplicate or self-referencing peer in roster")
        seen.add(pid)
        _constellation_norm_url(p.get("url"), "peer.url")
        pub_raw = _constellation_b64_exact(
            p.get("nexus_sig_pub"), HYBRID_SIG_PUB_LEN, "peer.nexus_sig_pub"
        )
        if sig_fingerprint_sha384(pub_raw).hex() != pid:
            raise ValueError("Roster peer nexus_id does not match peer pubkey")
        if not isinstance(p.get("accept_failover"), bool):
            raise ValueError("peer.accept_failover must be boolean")
    sig_bytes = _constellation_b64_exact(sig_b64, HYBRID_SIG_LEN, "roster.signature")
    if not sig_verify(
        issuer_sig_pub,
        _constellation_canonical_ascii(roster),
        sig_bytes,
        domain_prefix=CONSTELLATION_ROSTER_SIG_DOMAIN,
    ):
        raise ValueError("Invalid ConstellationMeshRoster hybrid signature")
    return roster

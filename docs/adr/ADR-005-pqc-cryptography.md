# ADR-005: Post-Quantum Hybrid Cryptography (`CampfireCrypto` v1) & LiveKit SFrame E2EE

- **Status:** Accepted (Phase 0 Verified)
- **Date:** 2026-12-15
- **Scope:** `campfire-server/` (`src/campfire_server/pqc.py`), `PROTOCOL.md`, cross-language vectors (`tests/vectors/pqc_v1_vectors.json`), and LiveKit E2EE integration
- **Related Risks:** `R-PQC` (BLUEPRINT.md Section 9)

---

## 1. Context

Campfire is designed as a **post-quantum, zero-knowledge** self-hosted communication platform ("PQ by Default & Throughout"). Every persistent message, poll, attachment, user key backup, server identity signature, and real-time voice/video/screen stream must resist both classical adversaries and future cryptographically relevant quantum computers (defeating "Harvest Now, Decrypt Later").

In Phase 0, we needed to lock down:
1. The exact cryptographic backend strategy for `campfire-server` (Python 3.12+) and its wire compatibility with `campfire-client` (Godot 4.5+ C++ GDExtension).
2. Exact byte layouts, domain separation, AAD canonicalization, and `MEK` derivation (`pqc_suite_version = "mlkem768-mldsa65-aes256gcm-v1"`).
3. Transport PQ TLS 1.3 (`X25519MLKEM768`) via Caddy 2.10+.
4. An honest analysis of LiveKit's WebRTC SFrame cipher suite (`AES-128-GCM` vs `AES-256-GCM`) so there are no silent security-level downgrades.

---

## 2. Decision

### 2.1 Backend Choice on `campfire-server`: OpenSSL 3.5+ / 4.x Native FIPS 203 & 204 vs. `liboqs-python`

We evaluated two options for `ML-KEM-768` (FIPS 203) and `ML-DSA-65` (FIPS 204) on `campfire-server`:

| Criterion | OpenSSL 3.5+ / 4.x Native (`libcrypto` via `ctypes`) | `liboqs-python` + `liboqs` |
| :--- | :--- | :--- |
| **Standards Compliance** | Finalized NIST FIPS 203 (`ML-KEM-768`) & FIPS 204 (`ML-DSA-65`) built directly into OpenSSL's default provider | Finalized NIST FIPS 203/204 (also supports draft/experimental algorithms) |
| **Packaging & Multi-Arch Ops** | Zero extra C compilation in Docker: `python:3.12-slim-trixie` ships **OpenSSL 3.5.9** natively for both `linux/amd64` and `linux/arm64`; modern Linux distros ship OpenSSL 3.5+/4.1+ | Requires compiling/bundling `liboqs.so` per arch (`amd64`/`arm64`) and matching `liboqs-python` ABI version |
| **Security Posture & Maintenance** | Constant-time, FIPS-audited OpenSSL EVP layer with distro security patching | High quality (MIT), but explicitly warns in upstream docs against unvetted production builds without careful pinning |
| **License** | Apache-2.0 | MIT |
| **Cross-Language Interop** | Extracts exact raw FIPS 203 (`1184 B` pub / `2400 B` priv / `1088 B` ct / `32 B` ss) and FIPS 204 pure-mode (`1952 B` pub / `4032 B` priv / `3309 B` sig, `ctx=""`) byte encodings — **100% wire-identical to `liboqs`** | Produces identical raw FIPS 203 / FIPS 204 byte encodings |

**Decision:**
- **`campfire-server`** uses **OpenSSL 3.5+ / 4.x `libcrypto`** natively via thin `ctypes` bindings (`src/campfire_server/pqc.py`) for `ML-KEM-768` and `ML-DSA-65`, paired with `pyca/cryptography` (OpenSSL-backed) for `X25519`, `Ed25519`, `AES-256-GCM`, `HKDF-SHA384`, and `SHA-384`, and `argon2-cffi` for `Argon2id`.
- **`campfire-client`** (`CampfireCrypto` GDExtension) may use either **OpenSSL 3.5+** or **`liboqs` (MIT) + OpenSSL/BoringSSL**—because both produce byte-for-byte identical raw FIPS 203 (`ML-KEM-768`) and pure FIPS 204 (`ML-DSA-65`, empty context string) artifacts, verified against `tests/vectors/pqc_v1_vectors.json`.
- Verified directly on both **OpenSSL 3.5.9** (`python:3.12-slim-trixie`) and **OpenSSL 4.1.1** (host Linux x86_64): `EVP_PKEY_get_octet_string_param("pub"/"priv")` and `EVP_PKEY_new_raw_{public,private}_key_ex` produce exact FIPS 203/204 raw lengths and round-trip cleanly.

### 2.2 `CampfireCrypto` v1 Wire Specification (`mlkem768-mldsa65-aes256gcm-v1`)

1. **Hybrid KEM (`X25519 + ML-KEM-768`):**
   - `dk_kem_pub` (`1216 B`) = `x25519_pub (32 B) || mlkem768_pub (1184 B)`
   - `dk_kem_priv` (`2432 B`) = `x25519_priv (32 B) || mlkem768_priv (2400 B)`
   - `kem_ciphertext` (`1120 B`) = `x25519_ephem_pub (32 B) || mlkem768_ct (1088 B)`
   - `ss` (`32 B`) = `HKDF-SHA384(ikm = x25519_ss || mlkem768_ss, salt = b"campfire-hybrid-kem-v1", info = kem_ciphertext || dk_kem_pub, length = 32)`
   - **Rationale:** Combines classical ECDH (`X25519`) with NIST Category 3 lattice KEM (`ML-KEM-768`). Including `kem_ciphertext || dk_kem_pub` in `info` follows modern KEM-combiner design (e.g., X-Wing / IETF hybrid KEM guidance) to prevent ciphertext substitution and multi-target attacks.

2. **Hybrid Signatures (`Ed25519 + ML-DSA-65`):**
   - `ik_sig_pub` (`1984 B`) = `ed25519_pub (32 B) || mldsa65_pub (1952 B)`
   - `ik_sig_priv` (`4064 B`) = `ed25519_priv (32 B) || mldsa65_priv (4032 B)`
   - `signature` (`3373 B`) = `ed25519_sig (64 B) || mldsa65_sig (3309 B)`
   - Input: `domain_prefix || message`; **both** signatures MUST verify.
   - Identity fingerprint: `SHA-384(ik_sig_pub)` (`48 B`, 96 hex chars).
   - **Rationale:** Pure ML-DSA-65 with empty context string (`ctx = ""`) guarantees cross-implementation parity between OpenSSL 3.5+ and `liboqs`, while domain separation (`domain_prefix`) prevents cross-protocol signature replay (e.g., replaying a message signature as a CEK envelope signature).

3. **Symmetric AEAD (`AES-256-GCM`), Per-Object Key & Canonical AAD:**
   - Per-object 256-bit key: `K_obj = HKDF-SHA384(ikm = cek, salt = nonce_12b, info = b"campfire-obj-key-v1:" || obj_uuid_utf8, length = 32)`.
   - Canonical AAD: `b"campfire-msg-aad-v1|" || channel_id || b"|" || obj_uuid || b"|" || author_id || b"|" || str(epoch) || b"|" || reply_to_id` (`b""` when `None`). Separator `|` is forbidden in all AAD fields.
   - **Rationale:** Deriving a unique per-object key `K_obj` from `(CEK, nonce, obj_uuid)` eliminates GCM multi-message wear-out and nonce-reuse catastrophic failure across a channel epoch, while 256-bit keys preserve ~128-bit post-quantum security under Grover's algorithm.

4. **Media Epoch Key (`MEK`) Derivation:**
   - `MEK = HKDF-SHA384(ikm = cek, salt = b"", info = b"campfire-livekit-e2ee-v1|" || channel_id || b"|" || str(epoch), length = 32)`
   - Domain-separated from persistent object keys (`K_obj`) so compromise of a live media key cannot decrypt historical chat ciphertext, and vice versa.

5. **Password & Recovery Key Split (`Argon2id` + `HKDF-SHA384`):**
   - `master = Argon2id(password_bytes, salt_16b, m=65536 KiB, t=3, p=4, len=32)`
   - `auth_secret = HKDF-SHA384(master, salt=b"", info=b"campfire-auth-v1", len=32)`
   - `vault_key = HKDF-SHA384(master, salt=b"", info=b"campfire-vault-v1", len=32)`
   - `campfire-server` re-hashes `auth_secret` with `Argon2id` and never observes `master` or `vault_key`.

6. **PQ-Hybrid Transport TLS 1.3 (`X25519MLKEM768`):**
   - Caddy 2.10.2 (built on Go 1.24+) negotiates `X25519MLKEM768` automatically for TLS 1.3 clients (verified via `openssl s_client` against `docker-compose.dev.yml`).

---

## 3. LiveKit SFrame Cipher-Suite Analysis (Critical Phase 0 Audit Item)

LiveKit's WebRTC Frame E2EE (`libwebrtc` `FrameCryptor` / `livekit-rtc` `E2EEOptions`) encrypts audio, video, and data frames on the client before forwarding them through the LiveKit SFU. However, an important nuance exists across LiveKit SDK versions:

1. **Key Input (`MEK`):** Campfire always derives a full **256-bit (32-byte) `MEK`** via `HKDF-SHA384(CEK, ...)` and supplies all 32 bytes to LiveKit's `KeyProvider` (`shared_key = MEK`).
2. **SFrame / `FrameCryptor` Cipher Suite Audit:**
   - Upstream LiveKit `FrameCryptor` (based on RFC 9605 SFrame / `libwebrtc` `FrameCryptorTransformer`) historically defaulted to **`AES-128-GCM`** (`PBKDF2`/`HKDF` deriving a 16-byte encryption key + 12-byte salt from the supplied shared key) for WebRTC browser compatibility, whereas RFC 9605 SFrame defines `AES_256_GCM_SHA512_128` (cipher suite `0x0002` / 256-bit key).
   - **Action for `godot-livekit` (`ADR-001`) & Python Smoke Bot:** During the Phase 0 interop test between `godot-livekit` and `scripts/e2ee_smoke_bot.py`, we MUST inspect the exact `libwebrtc` / `livekit-rtc` `FrameCryptor` cipher suite negotiated on the wire:
     - **Preferred:** Configure or enable **`AES-256-GCM`** in both `godot-livekit` (`libwebrtc` / `livekit-cpp`) and `livekit-rtc` Python bot so live media matches our 256-bit symmetric post-quantum target.
     - **Documented Interim Fallback (if pinned upstream `libwebrtc` hardcodes `AES-128-GCM` in `FrameCryptor`):** Because live media frames are ephemeral (not stored at rest on disk) and already transported over DTLS-SRTP + PQ-keyed `MEK` rotated on every membership change, an interim `AES-128-GCM` SFrame layer provides immediate zero-knowledge SFU isolation while we track upstream/patched `AES-256-GCM` SFrame support before V1.0—and we MUST document the exact active SFrame cipher suite honestly in `PROTOCOL.md` and UI security indicators (never claiming `AES-256-GCM` on live frames if the underlying `FrameCryptor` truncates to 128-bit!).

---

## 4. Consequences & Verification

### Positive
- Zero custom cryptographic algorithms; relies solely on NIST-standardized FIPS 203/204 in OpenSSL 3.5+/4.x, `pyca/cryptography`, and `argon2-cffi`.
- Clean multi-arch (`linux/amd64` + `linux/arm64`) Docker builds using `python:3.12-slim-trixie` without compiling `liboqs` in server containers.
- Deterministic, versioned cross-language test vectors (`tests/vectors/pqc_v1_vectors.json`) guarantee byte-for-byte parity between `campfire-server` and `campfire-client`.

### Trade-offs & Constraints
- `campfire-server` requires **OpenSSL 3.5+** at runtime (fails fast at startup via `get_pqc_backend()` if run against older OpenSSL 3.0/3.2 libraries).
- Multi-KB PQ artifacts (`dk_kem_pub` 1.2 KB, `ik_sig_pub` 2.0 KB, `signature` 3.4 KB) MUST stay out of LiveKit JWTs and 15 Hz movement packets (enforced by tests and `PROTOCOL.md`).

# Campfire Protocol Specification — v0.2 (Phase 1)

> **Status:** Draft v0.2 (Phase 1 Zero-Knowledge Auth, Chat, Voice & Campfire Core)  
> **Suite Version:** `mlkem768-mldsa65-aes256gcm-v1`  
> **Transport Baseline:** TLS 1.3 with Post-Quantum Hybrid Key Exchange (`X25519MLKEM768`)

This document defines the public wire contract between `campfire-server` and native clients (`campfire-client` or compatible third-party clients/bots) for Phase 0 and Phase 1. All byte layouts, domain-separation labels, and HTTP/WebSocket schemas in this spec are normative and verified by cross-language test vectors in `tests/vectors/pqc_v1_vectors.json`.

---

## 1. Transport Security

* All client-to-server HTTP REST and WebSocket (`/api/*`, `/healthz`, `/livekit/*`) traffic MUST traverse **TLS 1.3** terminated by Caddy 2.10+ (Go 1.24+) with default **`X25519MLKEM768`** post-quantum hybrid key exchange enabled.
* Deployments MUST NOT restrict TLS key-exchange groups to classical-only curves.
* Local/LAN deployments using `tls internal` MUST pin the server certificate's SHA-384 fingerprint via Trust-On-First-Use (TOFU) in the client rather than disabling TLS verification in production.
* LiveKit WebRTC media and transient data channels use **single-port UDP mux (`7882/udp`)** with **TCP fallback (`7881/tcp`)** and application-layer SFrame E2EE keyed by the channel Media Epoch Key (`MEK`).
  * **SFrame Cipher-Suite Disclosure:** While all persistent data, user vaults, and key envelopes use 256-bit `AES-256-GCM` with Hybrid Post-Quantum cryptography (`X25519+ML-KEM-768` / `Ed25519+ML-DSA-65`) and Campfire derives a full 256-bit `MEK`, upstream LiveKit `libwebrtc` SFrame `ENCRYPTION_GCM` currently negotiates **`AES-128-GCM`** on ephemeral live RTP media and data frames (see `docs/adr/ADR-005-pqc-cryptography.md` §3).

---

## 2. Phase 0 HTTP API

### 2.1 `GET /api/v1/info` (Pre-Auth Discovery)

Returns server version, supported cryptographic suite, and the server's Hybrid Post-Quantum signing public key (`Ed25519 + ML-DSA-65`).

**Response (`200 OK`, `application/json`):**

```json
{
  "server_version": "0.1.0-phase0",
  "api_version": "v1",
  "min_client_version": "0.1.0",
  "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
  "server_sig_public_key": "<base64 of 1984-byte Ed25519||ML-DSA-65 public key>",
  "server_sig_fingerprint_sha384": "<96-char lowercase hex SHA-384(server_sig_public_key)>",
  "community_name": "Campfire Dev Community",
  "require_invite": true,
  "capabilities": [
    "e2ee_pqc_v1",
    "livekit_sframe_e2ee",
    "campfire_3d"
  ],
  "scene_ids": [
    "forest_camp_v1"
  ]
}
```

**Client Validation Rules:**
1. Verify `pqc_suite_version == "mlkem768-mldsa65-aes256gcm-v1"`.
2. Base64-decode `server_sig_public_key` and verify its exact raw length is `1984` bytes (`32 B Ed25519 || 1952 B ML-DSA-65`).
3. Verify `SHA-384(raw_server_sig_public_key).hex() == server_sig_fingerprint_sha384`.

---

### 2.2 `GET /healthz` (Liveness & SFU Reachability)

Reports application and LiveKit SFU reachability without exposing API keys, internal hostnames, or secrets.

**Responses:**
* `200 OK` when application is healthy and LiveKit is reachable (`"ok"`) or intentionally unconfigured (`"unconfigured"`):
  ```json
  {
    "status": "ok",
    "checks": {
      "app": "ok",
      "livekit": "ok"
    }
  }
  ```
* `503 Service Unavailable` when LiveKit is configured but unreachable:
  ```json
  {
    "status": "degraded",
    "checks": {
      "app": "ok",
      "livekit": "unreachable"
    }
  }
  ```

---

### 2.3 `POST /api/v1/dev/livekit-token` (Phase 0 Development-Only)

> **Security Gate:** This route is ONLY registered when `CAMPFIRE_DEV_MODE=true`. When `CAMPFIRE_DEV_MODE=false` (the default and required production setting), requests return `404 Not Found`. Replaced in Phase 1 by authenticated `POST /api/v1/channels/{id}/join`.

Mints a **10-minute (`600s`)** LiveKit JWT scoped to room `channel:<channel_id>` with `canUpdateOwnMetadata = false` and compact Participant Attributes (no multi-KB PQ keys inside JWTs).

**Request (`application/json`):**

```json
{
  "channel_id": "01950000-0000-7000-8000-000000000001",
  "user_id": "01950000-0000-7000-8000-000000000002",
  "device_id": "01950000-0000-7000-8000-000000000003",
  "display_name": "Alice",
  "ik_fingerprint": "<96-char hex SHA-384 of user's Hybrid Ed25519+ML-DSA-65 public key>",
  "role": "member",
  "current_key_epoch": 1
}
```

**Response (`200 OK`, `application/json`):**

```json
{
  "livekit_url": "wss://localhost/livekit",
  "token": "<LiveKit HS256 JWT>",
  "room_name": "channel:01950000-0000-7000-8000-000000000001",
  "expires_in_seconds": 600,
  "current_key_epoch": 1
}
```

**Issued JWT Invariants:**
* `sub`: `str(user_id)`
* `name`: `display_name`
* `exp - nbf`: `600` seconds
* `video.roomJoin`: `true`
* `video.room`: `"channel:<channel_id>"`
* `video.canPublish`: `true`, `video.canSubscribe`: `true`, `video.canPublishData`: `true`
* `video.canUpdateOwnMetadata`: `false`
* `attributes`: `{user_id, device_id, ik_fingerprint, display_name, role, seat_id: "", toast_active: "false"}`

---

## 3. `CampfireCrypto` v1 Wire Format (`mlkem768-mldsa65-aes256gcm-v1`)

All multi-component artifacts use fixed-length raw big-endian/standard byte concatenation (`||`) with zero ASN.1/DER/PEM wrapper overhead on the wire.

### 3.1 Hybrid KEM (`X25519 + ML-KEM-768`)

Uses raw RFC 7748 `X25519` keys and raw NIST FIPS 203 `ML-KEM-768` encapsulation/decapsulation keys and ciphertexts.

| Artifact | Length (Bytes) | Exact Byte Layout |
| :--- | :---: | :--- |
| `dk_kem_pub` | `1216` | `x25519_pub (32 B) \|\| mlkem768_pub (1184 B)` |
| `dk_kem_priv` | `2432` | `x25519_priv (32 B) \|\| mlkem768_priv (2400 B)` |
| `kem_ciphertext` | `1120` | `x25519_ephem_pub (32 B) \|\| mlkem768_ct (1088 B)` |
| `shared_secret` | `32` | Combined via `HKDF-SHA384` below |

**Combiner (RFC 5869 `HKDF-SHA384`):**

```text
ikm  = x25519_ss (32 B) || mlkem768_ss (32 B)
salt = b"campfire-hybrid-kem-v1"
info = kem_ciphertext (1120 B) || dk_kem_pub (1216 B)
ss   = HKDF-SHA384(ikm, salt, info, length=32)
```

* Implementations MUST reject all-zero `X25519` shared secrets per RFC 7748 Section 6.1.
* Binding both `kem_ciphertext` and `dk_kem_pub` into `info` provides IND-CCA2 ciphertext/public-key binding across both component KEMs.

### 3.2 Hybrid Digital Signatures (`Ed25519 + ML-DSA-65`)

Uses raw RFC 8032 `Ed25519` and raw NIST FIPS 204 pure `ML-DSA-65` (empty context string `ctx = b""`).

| Artifact | Length (Bytes) | Exact Byte Layout |
| :--- | :---: | :--- |
| `ik_sig_pub` | `1984` | `ed25519_pub (32 B) \|\| mldsa65_pub (1952 B)` |
| `ik_sig_priv` | `4064` | `ed25519_priv (32 B) \|\| mldsa65_priv (4032 B)` |
| `signature` | `3373` | `ed25519_sig (64 B) \|\| mldsa65_sig (3309 B)` |
| `fingerprint_sha384` | `48` | `SHA-384(ik_sig_pub)` |

* **Signing input:** `signing_input = domain_prefix || message` (e.g., `domain_prefix = b"campfire-msg-sig-v1|"`).
* **Verification rule:** Verifiers MUST check **both** `Ed25519` and `ML-DSA-65` over the identical `signing_input`, and MUST reject if either fails or if key/signature byte lengths do not match the table above.

### 3.3 Symmetric AEAD (`AES-256-GCM`) & Canonical Message AAD

* **Cipher:** `AES-256-GCM` (256-bit key, 96-bit / 12-byte nonce, 128-bit / 16-byte authentication tag appended as `ciphertext || tag`). Never 128-bit AES for persisted data.
* **Per-Object Key Derivation:**
  ```text
  K_obj = HKDF-SHA384(
      ikm    = cek (32 B),
      salt   = nonce (12 B),
      info   = b"campfire-obj-key-v1:" || obj_uuid_utf8,
      length = 32
  )
  ```
* **Canonical Message AAD:**
  ```text
  AAD = b"campfire-msg-aad-v1|"
        || channel_id_utf8 || b"|"
        || obj_uuid_utf8   || b"|"
        || author_id_utf8  || b"|"
        || ascii_decimal(epoch) || b"|"
        || reply_to_id_utf8     # b"" when reply_to_id is null/absent
  ```
  None of `channel_id`, `obj_uuid`, `author_id`, or `reply_to_id` may contain the `|` separator (`0x7C`); `epoch` MUST be an integer `>= 1`.

### 3.4 Password & Recovery Key KDF (`Argon2id` + `HKDF-SHA384`)

Executed strictly on the client for user passwords and 24-word Recovery Keys:

```text
master      = Argon2id(
                  password    = password_bytes,
                  salt        = salt_16b,
                  memory_kib  = 65536,   # 64 MiB
                  time_cost   = 3,
                  parallelism = 4,
                  hash_len    = 32
              )
auth_secret = HKDF-SHA384(ikm=master, salt=b"", info=b"campfire-auth-v1",  length=32)
vault_key   = HKDF-SHA384(ikm=master, salt=b"", info=b"campfire-vault-v1", length=32)
```

* Only `auth_secret` is transmitted over PQ TLS 1.3 to `campfire-server`, which re-hashes it with `Argon2id` before storage.
* `master` and `vault_key` never leave the client.
* Note on RFC 5869 `salt = b""`: per RFC 5869 Section 2.2, an empty/absent salt is equivalent to `HashLen` (`48`) zero bytes (`0x00 * 48`).

### 3.5 Recovery Key KDF & Reset Challenge Signing

For the printable 24-word (256-bit entropy) Recovery Key generated on the client at account creation:

```text
recovery_master      = Argon2id(
                           password    = recovery_key_utf8,
                           salt        = recovery_salt_16b,
                           memory_kib  = 65536,   # 64 MiB
                           time_cost   = 3,
                           parallelism = 4,
                           hash_len    = 32
                       )
recovery_auth_secret = HKDF-SHA384(ikm=recovery_master, salt=b"", info=b"campfire-recovery-auth-v1",  length=32)
recovery_vault_key   = HKDF-SHA384(ikm=recovery_master, salt=b"", info=b"campfire-recovery-vault-v1", length=32)
```

* Only `recovery_auth_secret` is transmitted to `campfire-server`, which re-hashes it with `Argon2id` (`users.recovery_auth_hash`).
* `recovery_vault_key` never leaves the client; it wraps/unwraps `user_key_backups.recovery_wrapped_vault` via `AES-256-GCM`.
* **Recovery Reset Challenge Signature Input:**
  ```text
  signing_input = b"campfire-recovery-reset-v1|"
                  || challenge_id_utf8 || b"|"
                  || challenge_nonce_b64 || b"|"
                  || new_auth_salt_b64 || b"|"
                  || new_auth_secret_b64
  ```
  Signed with the user's decrypted `IK_sig` (`Ed25519 + ML-DSA-65`). None of the fields may contain `|`.

### 3.6 `CEK` Envelope Wrapping (`X25519 + ML-KEM-768` + `AES-256-GCM` + `Ed25519 + ML-DSA-65`)

To distribute a 256-bit Channel Epoch Key (`CEK`) to a recipient device:

```text
(kem_ct, ss) = HybridKEM.Encapsulate(recipient_dk_kem_pub)
AAD          = b"campfire-cek-env-aad-v1|"
               || channel_id_utf8 || b"|"
               || ascii_decimal(epoch) || b"|"
               || sender_device_id_utf8 || b"|"
               || recipient_device_id_utf8
wrapped_cek  = nonce_12b || AES-256-GCM(key=ss, nonce=nonce_12b, plaintext=cek, aad=AAD)
sig_payload  = AAD || b"|" || kem_ct || wrapped_cek
sender_sig   = HybridSig.Sign(sender_ik_sig_priv, sig_payload, domain_prefix=b"campfire-cek-env-sig-v1|")
```

---

## 4. LiveKit SFrame E2EE Media Epoch Key (`MEK`)

Each channel's real-time LiveKit session (`channel:<channel_id>`) derives its 256-bit `MEK` from the channel's active `CEK` and `epoch`:

```text
MEK = HKDF-SHA384(
          ikm    = cek (32 B),
          salt   = b"",
          info   = b"campfire-livekit-e2ee-v1|" || channel_id_utf8 || b"|" || ascii_decimal(epoch),
          length = 32
      )
```

* Clients supply `MEK` locally to their LiveKit SFrame `FrameCryptor` / `KeyProvider` (key index derived from `epoch`) and NEVER transmit `CEK` or `MEK` to `campfire-server` or LiveKit Server.
* When a channel rotates to `epoch + 1`, remaining authorized members derive the new `MEK` and ratchet/update the LiveKit key provider immediately.
* **Cipher-Suite Disclosure (Upstream `libwebrtc` SFrame):** All persistent data, vaults, and key envelopes use 256-bit `AES-256-GCM` + Hybrid PQ (`X25519+ML-KEM-768` / `Ed25519+ML-DSA-65`), and Campfire always derives and supplies a full 256-bit `MEK` to LiveKit's `KeyProvider`. However, upstream LiveKit `libwebrtc` SFrame `ENCRYPTION_GCM` currently negotiates **`AES-128-GCM`** on ephemeral live RTP media and data frames (matching `docs/adr/ADR-005-pqc-cryptography.md` §3). Clients and UI indicators MUST state this accurately and MUST NOT claim `AES-256-GCM` for live SFrame frames while upstream `libwebrtc` negotiates `AES-128-GCM`.

---

## 5. Transient LiveKit Data Packet Framing

High-frequency spatial movement and transient room cues travel over **SFrame-encrypted LiveKit Data Channels** using compact, little-endian binary frames—never Godot `bytes_to_var` / Variant deserialization and never multi-KB PQ signatures per tick. Wire layouts MUST match `campfire-client/scripts/network/transient_packet_codec.gd` byte-for-byte.

Every packet starts with a 2-byte header: `[version: uint8 = 0x01, msg_type: uint8]` (little-endian throughout). Receivers MUST drop packets with unknown versions, unknown message types, wrong lengths, `NaN`/`Inf` floats, out-of-range fields, unknown flags/emote IDs, or rates exceeding the per-peer limits below.

### 5.1 `MSG_TRANSFORM` (`msg_type = 0x01`, Lossy / Unreliable Channel, Max Rate `25 Hz`)

Fixed size: **`23 bytes`** (`<BBIffffB>`):

| Offset | Size | Type | Field | Validation Bounds |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `1` | `uint8` | `version` | Must be `0x01` |
| `1` | `1` | `uint8` | `msg_type` | Must be `0x01` |
| `2` | `4` | `uint32` | `seq` | Monotonic sequence number (`0..0xFFFFFFFF`) |
| `6` | `4` | `float32` | `x` | Finite, `[-500.0, 500.0]` |
| `10` | `4` | `float32` | `y` | Finite, `[-50.0, 200.0]` |
| `14` | `4` | `float32` | `z` | Finite, `[-500.0, 500.0]` |
| `18` | `4` | `float32` | `yaw` | Finite radians, `[-6.3, 6.3]` |
| `22` | `1` | `uint8` | `state_flags` | Bitmask `0x07` (`bit0=moving`, `bit1=seated`, `bit2=speaking`); upper bits `0xF8` MUST be `0` |

### 5.2 `MSG_EMOTE` (`msg_type = 0x02`, Reliable Channel, Max Rate `5 Hz`)

Fixed size: **`7 bytes`** (`<BBIB>`):

| Offset | Size | Type | Field | Validation Bounds |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `1` | `uint8` | `version` | Must be `0x01` |
| `1` | `1` | `uint8` | `msg_type` | Must be `0x02` |
| `2` | `4` | `uint32` | `seq` | Sequence number (`0..0xFFFFFFFF`) |
| `6` | `1` | `uint8` | `emote_id` | Enum `1..4`: `1=wave`, `2=cheer`, `3=laugh`, `4=raise_mug` |

### 5.3 `MSG_TYPING` (`msg_type = 0x03`, Reliable Channel, Max Rate `5 Hz`)

Fixed size: **`3 bytes`** (`<BBB>`):

| Offset | Size | Type | Field | Validation Bounds |
| :---: | :---: | :--- | :--- | :--- |
| `0` | `1` | `uint8` | `version` | Must be `0x01` |
| `1` | `1` | `uint8` | `msg_type` | Must be `0x03` |
| `2` | `1` | `uint8` | `is_typing` | Must be `0` (`false`) or `1` (`true`) |

### 5.4 Canonical Hex Test Vectors (v1 Transient Packets)

| Packet | Logical Values | Length | Canonical Hex |
| :--- | :--- | :---: | :--- |
| `MSG_TRANSFORM` | `seq=42`, `x=1.5`, `y=0.0`, `z=-2.25`, `yaw=-1.25`, `state_flags=0x05` (`moving\|speaking`) | `23 B` | `01012a0000000000c03f00000000000010c00000a0bf05` |
| `MSG_EMOTE` | `seq=7`, `emote_id=4` (`raise_mug`) | `7 B` | `01020700000004` |
| `MSG_TYPING` (`true`) | `is_typing=1` | `3 B` | `010301` |
| `MSG_TYPING` (`false`) | `is_typing=0` | `3 B` | `010300` |

---

## 6. Cross-Language Test Vectors

Normative hex-encoded vectors are stored in `tests/vectors/pqc_v1_vectors.json` (generated by `scripts/generate_pqc_vectors.py` and verified in CI by `tests/test_pqc.py`). Any implementation of `CampfireCrypto` v1 MUST:
1. Decapsulate `hybrid_kem.kem_ciphertext_hex` with `hybrid_kem.dk_kem_priv_hex` and match `hybrid_kem.shared_secret_hex`.
2. Verify `hybrid_sig.signature_hex` against `hybrid_sig.ik_sig_pub_hex` and `hybrid_sig.message_hex`, and match `hybrid_sig.fingerprint_sha384_hex`.
3. Reproduce `k_obj_hex`, `aad_hex`, and `ciphertext_with_tag_hex` for both `aead_message.root_message` and `aead_message.reply_message`, and decrypt back to `plaintext_hex`.
4. Reproduce `mek.cases[*].mek_hex` for epochs 1 and 2.
5. Reproduce `password_kdf.master_hex`, `auth_secret_hex`, and `vault_key_hex` under the specified Argon2id parameters.
6. Reproduce `recovery_kdf.master_hex`, `recovery_auth_secret_hex`, `recovery_vault_key_hex`, and `reset_challenge_sample.message_utf8`.
7. Reproduce `cek_envelope.aad_hex`, unwrap `cek_envelope.wrapped_cek_hex` to `cek_hex` via `hybrid_kem`, and verify `cek_envelope.sender_sig_hex` under `b"campfire-cek-env-sig-v1|"`.

---

## 7. Phase 1 HTTP REST API

All authenticated routes require `Authorization: Bearer <access_token>`. Binary fields on JSON wire contracts use standard RFC 4648 base64 (`*_b64` or as explicitly annotated below). All UUIDs are lowercase canonical RFC 4122 strings (`uuidv4` or `uuidv7`). Usernames are normalized to lowercase server-side.

### 7.1 Authentication, Sessions & Zero-SMTP Recovery

#### `POST /api/v1/auth/register`

Creates a new account with strict client-side auth/vault separation, registers its initial PQ device identity, and stores opaque password- and recovery-wrapped key vaults.

**Request (`application/json`):**
```json
{
  "invite_code": "<high-entropy invite code; required when server_settings.require_invite=true>",
  "server_password": "<optional server gate password when configured>",
  "username": "alice",
  "display_name": "Alice",
  "auth_salt": "<base64 16 B Argon2id salt>",
  "auth_secret_b64": "<base64 32 B HKDF(master, 'campfire-auth-v1')>",
  "recovery_salt": "<base64 16 B Argon2id salt>",
  "recovery_auth_secret_b64": "<base64 32 B HKDF(recovery_master, 'campfire-recovery-auth-v1')>",
  "device_id": "01950000-0000-7000-8000-0000000000d1",
  "device_label_ciphertext": "<base64 AES-256-GCM ciphertext of device label>",
  "ik_sig_pub": "<base64 1984 B Ed25519||ML-DSA-65 public key>",
  "dk_kem_pub": "<base64 1216 B X25519||ML-KEM-768 public key>",
  "device_self_sig": "<base64 3373 B Hybrid signature over b'campfire-device-sig-v1|' || lower(device_id) || b'|' || ik_sig_pub || b'|' || dk_kem_pub>",
  "key_backup": {
    "kdf_params_json": {
      "alg": "argon2id",
      "memory_kib": 65536,
      "time_cost": 3,
      "parallelism": 4
    },
    "password_wrapped_vault": "<base64 opaque AES-256-GCM blob>",
    "recovery_wrapped_vault": "<base64 opaque AES-256-GCM blob>"
  }
}
```

**Response (`201 Created`):** Same envelope as `POST /api/v1/auth/login` (`access_token`, `refresh_token`, `expires_in_seconds`, `user`, `key_backup`).

#### `POST /api/v1/auth/login-challenge`

Prevents username enumeration by always returning `200 OK` with a 16-byte base64 `auth_salt`. For unknown or `pending_claim` usernames, the server returns a deterministic pseudo-random salt computed via `HMAC-SHA384(HKDF-SHA384(CAMPFIRE_SECRET_KEY, "campfire-server-secret-v1|dummy_auth_salt"), lower(username))[:16]`.

**Request:** `{ "username": "alice" }`  
**Response (`200 OK`):** `{ "auth_salt": "<base64 16 B>", "kdf_params_json": { "alg": "argon2id", "memory_kib": 65536, "time_cost": 3, "parallelism": 4 } }`

#### `POST /api/v1/auth/login`

Verifies `Argon2id(auth_secret)` against `users.password_hash`, rejects banned/pending users, creates a `sessions` row with a fresh `token_family_id`, and returns JWT access token + opaque refresh token + encrypted key backup.

**Request:**
```json
{
  "username": "alice",
  "auth_secret_b64": "<base64 32 B>",
  "device_id": "01950000-0000-7000-8000-0000000000d1",
  "totp_code": "<optional 6-digit RFC 6238 code or backup code when mfa_enabled=true>"
}
```

**Response (`200 OK`):**
```json
{
  "access_token": "<HS384 JWT, TTL 900s (default)>",
  "refresh_token": "<opaque high-entropy token>",
  "token_type": "bearer",
  "expires_in_seconds": 900,
  "device_id": "01950000-0000-7000-8000-0000000000d1",
  "user": {
    "id": "01950000-0000-7000-8000-0000000000bb",
    "username": "alice",
    "display_name": "Alice",
    "home_domain": "campfire.local",
    "role": "member",
    "is_bot": false,
    "mfa_enabled": false,
    "default_avatar_preset_id": null
  },
  "key_backup": {
    "kdf_params_json": { "alg": "argon2id", "memory_kib": 65536, "time_cost": 3, "parallelism": 4 },
    "password_wrapped_vault": "<base64>",
    "recovery_wrapped_vault": "<base64>",
    "vault_version": 1
  }
}
```

#### `POST /api/v1/auth/refresh`

Rotates the opaque refresh token inside the same `token_family_id`. **Reuse detection:** if a previously rotated/revoked refresh token hash is presented, the server immediately revokes **every** session sharing that `token_family_id` and returns `401 Unauthorized`.

**Request:** `{ "refresh_token": "<opaque token>" }`  
**Response (`200 OK`):** `{ "access_token": "...", "refresh_token": "<new opaque token>", "token_type": "bearer", "expires_in_seconds": 900 }`

#### `POST /api/v1/auth/logout`

Revokes the caller's current device session (or the specified `refresh_token`, or all sessions when `{"all_devices": true}`), immediately invalidating bound access JWTs (`sid` claim checked server-side) and closing active WebSocket connections with `4401`.  
**Response:** `204 No Content`.

#### `GET /api/v1/auth/me`

Returns `{ "user": <UserPublic>, "device_id": "<UUID>" }` for the authenticated session.

#### `POST /api/v1/auth/recovery/challenge` (Zero-SMTP Self-Reset Step 1)

Proves possession of `recovery_auth_secret` (without revealing password or vault key) and issues a short-lived single-use reset challenge plus `recovery_wrapped_vault`.

**Request:**
```json
{
  "username": "alice",
  "recovery_auth_secret_b64": "<base64 32 B>",
  "totp_code": "<required when mfa_enabled=true>"
}
```

**Response (`200 OK`):**
```json
{
  "challenge_id": "01950000-0000-7000-8000-0000000000cc",
  "challenge_nonce_b64": "<base64 32 B random nonce>",
  "expires_in_seconds": 600,
  "expires_at": "<ISO-8601 UTC timestamp>",
  "recovery_wrapped_vault": "<base64 opaque AES-256-GCM blob>",
  "kdf_params_json": { "alg": "argon2id", "memory_kib": 65536, "time_cost": 3, "parallelism": 4 },
  "vault_version": 1
}
```

#### `POST /api/v1/auth/recovery/complete` (Zero-SMTP Self-Reset Step 2)

Verifies the user's Hybrid `Ed25519 + ML-DSA-65` signature over `b"campfire-recovery-reset-v1|" + challenge_id + "|" + challenge_nonce_b64 + "|" + new_auth_salt_b64 + "|" + new_auth_secret_b64` against an active (non-revoked) `user_identity_keys` entry for the user, rotates `auth_salt`/`password_hash` and `password_wrapped_vault`, increments `vault_version`, marks the challenge used, and revokes all existing `sessions`.

**Request:**
```json
{
  "challenge_id": "01950000-0000-7000-8000-0000000000cc",
  "device_id": "01950000-0000-7000-8000-0000000000d1",
  "new_auth_salt_b64": "<base64 16 B>",
  "new_auth_secret_b64": "<base64 32 B>",
  "new_password_wrapped_vault": "<base64 opaque AES-256-GCM blob>",
  "kdf_params_json": { "alg": "argon2id", "memory_kib": 65536, "time_cost": 3, "parallelism": 4 },
  "signature_b64": "<base64 3373 B Hybrid signature>"
}
```

**Response (`200 OK`):** `{ "status": "password_reset", "vault_version": 2, "sessions_revoked": true }`

#### `POST /api/v1/auth/admin-reset`

Consumes a single-use token generated by `campfire-admin reset-password` (or optional SMTP reset) when a user lost **both** password and Recovery Key. Sets a new `auth_salt`, `password_hash`, `recovery_salt`, `recovery_auth_hash`, registers a fresh PQ identity keypair (peers see TOFU *"Identity Key Changed"*), revokes prior sessions/devices, and logs the event to `moderation_logs`.

**Request:**
```json
{
  "reset_token": "<opaque single-use token>",
  "auth_salt": "<base64 16 B>",
  "auth_secret_b64": "<base64 32 B>",
  "recovery_salt": "<base64 16 B>",
  "recovery_auth_secret_b64": "<base64 32 B>",
  "device_id": "<UUID>",
  "device_label_ciphertext": "<base64>",
  "ik_sig_pub": "<base64 1984 B>",
  "dk_kem_pub": "<base64 1216 B>",
  "device_self_sig": "<base64 3373 B>",
  "key_backup": {
    "kdf_params_json": { "alg": "argon2id", "memory_kib": 65536, "time_cost": 3, "parallelism": 4 },
    "password_wrapped_vault": "<base64>",
    "recovery_wrapped_vault": "<base64>"
  },
  "totp_code": "<required if mfa_enabled=true and not admin-reset>"
}
```

**Response (`200 OK`):** Login session bundle (`access_token`, `refresh_token`, `expires_in_seconds`, `user`, `key_backup`).

---

### 7.2 PQ Device Key Directory

* `GET /api/v1/keys/devices` — Lists the caller's registered devices (`device_id`, `device_label_ciphertext`, `ik_sig_pub`, `dk_kem_pub`, `device_self_sig`, `fingerprint_sha384`, `created_at`, `revoked_at`).
* `POST /api/v1/keys/devices` — Registers a new device (`device_id`, `device_label_ciphertext`, `ik_sig_pub`, `dk_kem_pub`, `device_self_sig`); server verifies `device_self_sig` and computes `fingerprint_sha384 = SHA-384(ik_sig_pub).hex()`. Returns `201 Created`.
* `GET /api/v1/users/{id}/keys` — Returns active (and optionally revoked when `?include_revoked=true`) PQ device public keys for user `{id}` so peers can verify safety fingerprints and wrap `CEK` envelopes.
* `GET /api/v1/channels/{id}/keys` — Returns active (non-revoked) PQ device public keys for all authorized members of channel `{id}` (scoped to `channel_members` when `is_private=true`).
* `DELETE /api/v1/keys/devices/{device_id}` — Revokes a device (`revoked_at = now()`), revokes all sessions bound to that `device_id`, closes its App WebSockets, emits `cek_rotation_required` for affected channels, and logs to `moderation_logs`. Returns `204 No Content`.

---

### 7.3 Channels, Key Epochs & `CEK` Envelopes

* `GET /api/v1/channels` — Lists channels visible to the caller (public channels + `is_private` channels where the caller is in `channel_members`). Includes `id`, `name`, `name_ciphertext`, `type` (`text|video|campfire`), `position`, `is_private`, `federation_access`, `current_key_epoch`, `theme_tag`, `scene_id`, `max_occupants`, `occupant_count`.
* `POST /api/v1/channels` *(Owner/Admin)* — Creates a channel (`name`, optional `name_ciphertext`, `type`, `position`, `is_private`, `theme_tag`, `scene_id`, `max_occupants` in `2..16`, optional initial `member_ids`). Initializes `current_key_epoch = 1`.
* `GET /api/v1/channels/{id}/epochs` — Lists epoch metadata (`epoch`, `created_by_device_id`, `rotation_reason`, `created_at`) for an authorized channel member.
* `POST /api/v1/channels/{id}/epochs` *(Moderator/Owner/Admin)* — Advances `current_key_epoch` to `epoch + 1` (rate-limited `10/min` per `user:channel`) with `{ "epoch": 2, "rotation_reason": "kick|ban|device_revoked|member_removed|manual", "sender_device_id": "<UUID>" }`. Emits `cek_rotation_required` / epoch update on WS.
* `POST /api/v1/channels/{id}/envelopes` *(Moderator/Owner/Admin)* — Stores wrapped `CEK` envelopes for a given `epoch` (`sender_device_id` MUST match the caller's authenticated `device_id`):
  ```json
  {
    "epoch": 2,
    "sender_device_id": "<UUID>",
    "envelopes": [
      {
        "recipient_device_id": "<UUID>",
        "kem_ciphertext": "<base64 1120 B>",
        "wrapped_cek": "<base64 12 B nonce || ciphertext || 16 B tag>",
        "sender_sig": "<base64 3373 B>"
      }
    ]
  }
  ```
  Server verifies `sender_sig` against the sender device's active `ik_sig_pub` using `CEK_ENVELOPE_SIG_DOMAIN` before persisting.
* `GET /api/v1/channels/{id}/envelopes/me?device_id=<UUID>&since_epoch=1` — Returns envelopes addressed to the caller's `device_id` for the channel (including `sender_device_id`, `sender_ik_sig_pub`, `kem_ciphertext`, `wrapped_cek`, `sender_sig`, `epoch`).

---

### 7.4 Encrypted Messages (Zero Plaintext)

* `GET /api/v1/channels/{id}/messages?before=<UUID>&limit=50` — Cursor-paginated ciphertext history (max `limit = 100`, ordered newest-first). Never contains plaintext.
* `POST /api/v1/channels/{id}/messages` — Persists an E2EE message envelope and broadcasts `message_created` over `WSS /api/v1/ws`:
  ```json
  {
    "id": "<client-generated UUIDv7/v4>",
    "sender_device_id": "<UUID>",
    "epoch": 1,
    "reply_to_id": null,
    "message_type": "default",
    "nonce": "<base64 12 B>",
    "ciphertext": "<base64 AES-256-GCM ciphertext || 16 B tag>",
    "sender_sig": "<base64 3373 B Hybrid signature>"
  }
  ```
  * **Signature Input:** `sender_sig = HybridSig.Sign(sender_ik_sig_priv, AAD || b"|" || nonce || ciphertext, domain_prefix=b"campfire-msg-sig-v1|")`. Unknown fields (such as plaintext `body`/`content`/`text`) are rejected (`422 Unprocessable Content`).
  * **Decrypted JSON Envelope (Client-Side Only):** Clients decrypt `ciphertext` locally to JSON `{ "v": 1, "kind": "text | embed | command | interactive | toy_event", "body": "..." }` with a plain-`body` fallback for unrecognized `kind` values. The server **never** parses or sees this JSON.

---

### 7.5 Campfire Rooms, Seats, Toast & Moderation

* `POST /api/v1/channels/{id}/join` — Validates `!is_banned`, `is_private` membership, room capacity (`max_occupants` in `2..16`), and optional avatar recipe schema. Holds a **30-second token reservation**, mints a **10-minute LiveKit JWT** (`canUpdateOwnMetadata = false`, compact Participant Attributes — no multi-KB PQ keys), and returns:
  ```json
  {
    "livekit_url": "wss://campfire.example/livekit",
    "token": "<LiveKit HS256 JWT>",
    "room_name": "channel:<channel_id>",
    "expires_in_seconds": 600,
    "reservation_expires_in_seconds": 30,
    "current_key_epoch": 1,
    "room_snapshot": {
      "channel_id": "<UUID>",
      "scene_id": "forest_camp_v1",
      "occupancy": 0,
      "max_occupants": 16,
      "occupants": [],
      "seats": {},
      "toast_user_id": null,
      "toast": null
    }
  }
  ```
* `POST /api/v1/channels/{id}/leave` — Explicitly releases the caller's pending reservation, held seat, and `toast_active` state and broadcasts resulting deltas.
* `POST /api/v1/channels/{id}/seats/claim` — Body `{ "seat_id": "<manifest seat id>" }`. Server atomically arbitrates against `<scene_id>.manifest.json` so two peers cannot double-claim a seat, updates LiveKit Participant Attributes, and broadcasts `seat_updated`.
* `POST /api/v1/channels/{id}/seats/release` — Releases the caller's held seat (`seat_id` optional) and broadcasts `seat_updated`.
* `POST /api/v1/channels/{id}/toast` *(Moderator/Owner/Admin)* — Body `{ "active": true, "duration_seconds": 30 }`. Sets/clears authoritative room-wide Toast/Announce override and broadcasts `toast_updated`.
* `POST /api/v1/channels/{id}/moderation/kick` *(Moderator/Owner/Admin)* — Body `{ "target_user_id": "<UUID>", "ban": false, "reason_ciphertext": "<optional base64>" }`. Executes the 5-step revocation sequence: (1) LiveKit `RemoveParticipant`, (2) revoke `sessions` (and `user_identity_keys` + all `channel_members` on `ban=true`, or the private channel's `channel_members` row on kick), (3) emit `cek_rotation_required` for `epoch + 1` (all accessible channels on `ban=true`), (4) close App WS, (5) append to `moderation_logs`.
* `POST /api/v1/channels/{id}/moderation/mute` *(Moderator/Owner/Admin)* — Body `{ "target_user_id": "<UUID>", "muted": true }`. Applies server-side LiveKit track mute and emits `member_muted`.

---

### 7.6 Avatar Presets, Invites & Internal Webhooks

* `GET /api/v1/avatars/presets` — Returns the caller's saved avatar presets (`id`, `name`, `theme_tag`, `recipe_json`, `is_default`, `created_at`, `updated_at`).
* `POST /api/v1/avatars/presets` — Creates an avatar preset (validates `recipe_json` schema/allowlist and strict `#RRGGBB` hex `tints`; updates `users.default_avatar_preset_id` when `is_default=true`).
* `PUT /api/v1/avatars/presets/{preset_id}` — Creates or updates an owned avatar preset with the same strict `recipe_json` validation.
* `POST /api/v1/invites` *(Owner/Admin)* — Creates a high-entropy invite (`grants_role`, `expires_in_hours`, `max_uses`).
* `GET /api/v1/invites` *(Owner/Admin)* — Lists invites with usage counts and revocation state.
* `DELETE /api/v1/invites/{code}` *(Owner/Admin)* — Revokes an invite code. Returns `204 No Content`.
* `POST /api/v1/webhooks/livekit` *(Internal Docker Network Only)* — Signed with LiveKit API key/secret JWT (`Authorization` header, SHA-256 body hash verified). Caddy MUST return `403 Forbidden` to external requests matching `/api/v1/webhooks/*`. Processes `participant_joined`, `participant_left`, and `room_finished` to maintain occupancy truth and release abandoned seats/screens.

---

## 8. Realtime App WebSocket (`WSS /api/v1/ws`)

### 8.1 Authentication Handshake

Clients MUST **never** pass JWT access tokens in query strings. Immediately after opening `WSS /api/v1/ws`, the client MUST send an auth frame within 5 seconds:

```json
{ "type": "auth", "token": "<access_token JWT>" }
```

Server responds with:
```json
{ "type": "auth_ok", "user_id": "<UUID>", "device_id": "<UUID>", "presence": "online" }
```
or closes the socket with code `4401` (`Unauthorized`).

### 8.2 Server-to-Client Event Envelopes

All events follow `{ "type": "<event>", "ts": "<ISO-8601 UTC>", "payload": { ... } }`:

| Event `type` | `payload` Fields |
| :--- | :--- |
| `presence_update` | `{ user_id, status: "online" \| "idle" \| "dnd" \| "offline" }` |
| `occupancy_update` | `{ channel_id, occupant_count, max_occupants }` |
| `message_created` | `{ id, channel_id, author_id, sender_device_id, epoch, reply_to_id, message_type, nonce, ciphertext, sender_sig, created_at }` |
| `seat_updated` | `{ channel_id, seat_id, user_id \| null }` |
| `toast_updated` | `{ channel_id, active, actor_id, expires_at \| null }` |
| `cek_rotation_required` | `{ channel_id, current_epoch, next_epoch, reason, excluded_user_id \| null, excluded_device_id \| null }` |
| `member_kicked` | `{ channel_id, target_user_id, banned }` |
| `member_muted` | `{ channel_id, target_user_id, muted }` |

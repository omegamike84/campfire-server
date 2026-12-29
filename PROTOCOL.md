# Campfire Protocol Specification — v0.25 (Phase 20 — PQXDH Handshake, Multi-Hub Negotiation & Relayed Calls)

> **Status:** Draft v0.25 (Phase 20: two-sided `ratchet_header.pqxdh_init` with `8192 B` header cap, `constellation_nexus_ids` 1-RTT voucher negotiation, PQ-signed Nexus mesh locator attestations & LWW `relisted_at`, and zero-IP-disclosure relayed 1:1 federated voice/video calls)
> **Suite Version:** `mlkem768-mldsa65-aes256gcm-v1`
> **Transport Baseline:** TLS 1.3 with Post-Quantum Hybrid Key Exchange (`X25519MLKEM768`)

This document defines the public wire contract between `campfire-server`, `campfire-nexus`, and Campfire clients (`campfire-client`, `campfire-desktop`, `campfire-pager`, `campfire-web`, and compatible third-party clients or bots) from Phase 0 through Phase 20 (including Phases 17, 18, 19, and 20). All byte layouts, domain-separation labels, and HTTP/WebSocket schemas in this specification are normative and verified by cross-language test vectors in `vectors/pqc_v1_vectors.json`, `vectors/p2p_file_v1_vectors.json`, `vectors/pqc_tabletop_v1_vectors.json`, `vectors/pqc_ratchet_v1_vectors.json`, `vectors/pqc_immortal_v1_vectors.json`, `vectors/pqc_scale_v2_vectors.json`, `vectors/pqc_privacy_v1_vectors.json`, and `vectors/pqc_constellation_v1_vectors.json`.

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
  "max_stream_bitrate_kbps": 6000,
  "max_concurrent_streams": 4,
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

### 3.7 Phase 2 Canonical AAD & Signature Domains (Edits, Polls, Reactions, Custom Emojis, Attachments)

All Phase 2 encrypted objects use `AES-256-GCM` with 256-bit per-object keys derived via `HKDF-SHA384` (never plaintext metadata columns on the server). No UUID or ASCII field inside any AAD may contain `|` (`0x7C`).

* **Message Edit (`PATCH /api/v1/channels/{id}/messages/{message_id}`):**
  ```text
  AAD         = b"campfire-msg-edit-aad-v1|"
                || channel_id_utf8 || b"|"
                || message_id_utf8 || b"|"
                || author_id_utf8  || b"|"
                || ascii_decimal(epoch)
  sig_payload = AAD || b"|" || nonce || ciphertext
  sender_sig  = HybridSig.Sign(sender_ik_sig_priv, sig_payload, domain_prefix=b"campfire-msg-edit-sig-v1|")
  ```
* **Encrypted Attachment Blob & Preview (`POST /api/v1/channels/{id}/attachments`, `POST /api/v1/attachments/{id}/preview`):**
  * Clients generate a random 256-bit File Encryption Key (`FEK`), encrypt the raw file bytes (and optional thumbnail preview) locally with `AES-256-GCM` using `K_file = HKDF-SHA384(ikm=FEK, salt=nonce, info=b"campfire-att-key-v1:" || attachment_id_utf8, length=32)`, and stream raw ciphertext bytes (`application/octet-stream`, optional `X-Attachment-Id` header or `?attachment_id=` query parameter) to `/data/uploads/<uuid>.enc` and `/data/uploads/<uuid>.preview.enc` (zero filename/MIME type columns on the server). The `FEK`, original filename, MIME type, and `attachment_id` travel strictly inside the message's E2EE ciphertext JSON envelope.
  ```text
  AAD         = b"campfire-att-aad-v1|"
                || channel_id_utf8    || b"|"
                || attachment_id_utf8 || b"|"
                || uploader_id_utf8
  preview_AAD = b"campfire-att-preview-aad-v1|"
                || channel_id_utf8    || b"|"
                || attachment_id_utf8 || b"|"
                || uploader_id_utf8
  ```
* **Encrypted Reaction Slot (`POST /api/v1/channels/{id}/messages/{message_id}/reactions`):**
  * `reaction_slot_id` is the 32..64-char lowercase hex prefix of `HMAC-SHA384(key=HKDF-SHA384(cek, b"", b"campfire-react-slot-v1|" || channel_id_utf8), message_id_utf8 || b"|" || normalized_emoji_utf8)`, providing atomic deduplication per `(message_id, user_id, reaction_slot_id)` without exposing the emoji to the server.
  ```text
  K_react = HKDF-SHA384(ikm=cek, salt=nonce, info=b"campfire-react-key-v1:" || message_id_utf8, length=32)
  AAD     = b"campfire-react-aad-v1|"
            || channel_id_utf8       || b"|"
            || message_id_utf8       || b"|"
            || user_id_utf8          || b"|"
            || reaction_slot_id_utf8 || b"|"
            || ascii_decimal(epoch)
  ```
* **Encrypted Poll Question & Options (`POST /api/v1/channels/{id}/polls`):**
  * Poll questions and option labels are encrypted separately with `AES-256-GCM` under `K_poll = HKDF-SHA384(ikm=cek, salt=nonce, info=b"campfire-poll-key-v1:" || poll_id_utf8, length=32)`.
  * `closes_at_iso` is canonical UTC ISO-8601 (`YYYY-MM-DDTHH:MM:SSZ`) or `""` when `closes_at` is null. `multi_flag` is `b"1"` when `allows_multi_select` is `true`, else `b"0"`.
  * Options are sorted lexicographically by lowercase UTF-8 `option_id` bytes before computing `options_hash`.
  ```text
  question_AAD = b"campfire-poll-q-aad-v1|"
                 || channel_id_utf8 || b"|"
                 || poll_id_utf8    || b"|"
                 || message_id_utf8 || b"|"
                 || ascii_decimal(epoch)
  option_AAD   = b"campfire-poll-opt-aad-v1|"
                 || channel_id_utf8 || b"|"
                 || poll_id_utf8    || b"|"
                 || option_id_utf8  || b"|"
                 || ascii_decimal(position) || b"|"
                 || ascii_decimal(epoch)
  options_hash = SHA-384(concat_sorted_by_oid_lower(
                     oid_lower_utf8 || b"|" || be32(position) || b"|"
                     || opt_nonce || be32(len(opt_ct)) || opt_ct
                 ))
  sig_payload  = question_AAD || b"|" || multi_flag || b"|" || closes_at_iso_utf8
                 || b"|" || question_nonce || be32(len(question_ciphertext)) || question_ciphertext
                 || b"|" || options_hash
  sender_sig   = HybridSig.Sign(sender_ik_sig_priv, sig_payload, domain_prefix=b"campfire-poll-sig-v1|")
  ```
* **Encrypted Custom Emoji (`POST /api/v1/emojis`):**
  * Custom emoji media bytes are encrypted locally with a random 256-bit `FEK`, stored opaquely at `/data/uploads/emojis/<uuid>.enc`, and `wrapped_fek` is wrapped with `AES-256-GCM` under the server-wide emoji epoch key distributed in channel/server E2EE envelopes.
  * `blob_sha384` is the 48-byte `SHA-384(decoded_blob_bytes)` digest binding the signature to the exact encrypted blob uploaded.
  ```text
  blob_AAD    = b"campfire-emoji-blob-aad-v1|"
                || emoji_id_utf8 || b"|"
                || shortcode_utf8 || b"|"
                || ascii_decimal(epoch)
  fek_AAD     = b"campfire-emoji-fek-aad-v1|"
                || emoji_id_utf8 || b"|"
                || shortcode_utf8 || b"|"
                || sender_device_id_utf8 || b"|"
                || ascii_decimal(epoch)
  sig_payload = fek_AAD || b"|" || nonce || wrapped_fek || b"|" || blob_sha384
  sender_sig  = HybridSig.Sign(sender_ik_sig_priv, sig_payload, domain_prefix=b"campfire-emoji-sig-v1|")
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

#### `DELETE /api/v1/auth/me` (Zero-Knowledge Account Deletion)

Permanently deletes the caller's credentials and anonymizes the account while preserving signed message envelope foreign keys. Requires `auth_secret_b64` (never plaintext password), matching `confirm_username` (case-insensitive after trimming), and `totp_code` (6-digit TOTP or backup code) when `mfa_enabled=true`. Refuses deleting the sole active `owner` (`409 Conflict`).

**Request (`extra="forbid"`):**
```json
{
  "auth_secret_b64": "<base64 32 B>",
  "confirm_username": "alice",
  "totp_code": "<optional; required when mfa_enabled=true>"
}
```

**Effects:** Revokes all `sessions` and `user_identity_keys`; deletes `channel_members`, `user_mfa_backup_codes`, `user_key_backups`, `password_reset_tokens`, `account_claim_tokens`, `recovery_reset_challenges`, `channel_read_states`, `user_campfire_avatars`, and `avatar_presets`; removes active room/stream occupancy and releases seats/surfaces/Toast; sets `status='deleted'`, `display_name='Deleted User'`, `username='deleted-<id_hex12>'`, wipes credential/MFA/email fields; preserves `messages` rows; appends a non-PII `moderation_logs` entry (`action='account_deleted'`, encrypted note `{"user_id": "<UUID>"}`); emits `cek_rotation_required` (`reason='member_deleted'`, `excluded_user_id`) and room leave/stream events; disconnects active WebSockets (`4401`).

**Response (`200 OK`):**
```json
{
  "ok": true,
  "deleted_user_id": "<UUID>",
  "affected_channels": ["<UUID>"]
}
```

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
* `GET /api/v1/keys/devices/me` — Lists all devices (active and revoked) owned by the caller with compact summaries (`device_id`, `device_label_ciphertext`, `fingerprint_sha384`, `created_at`, `revoked_at`, `is_current`).
* `POST /api/v1/keys/devices` — Registers a new device (`device_id`, `device_label_ciphertext`, `ik_sig_pub`, `dk_kem_pub`, `device_self_sig`); server verifies `device_self_sig` and computes `fingerprint_sha384 = SHA-384(ik_sig_pub).hex()`. Returns `201 Created`.
* `GET /api/v1/users/{id}/keys` — Returns active (and optionally revoked when `?include_revoked=true`) PQ device public keys for user `{id}` so peers can verify safety fingerprints and wrap `CEK` envelopes.
* `GET /api/v1/channels/{id}/keys` — Returns active (non-revoked) PQ device public keys for all authorized members of channel `{id}` (scoped to `channel_members` when `is_private=true`).
* `POST /api/v1/keys/devices/{device_id}/revoke` — Revokes a device owned by the caller, or (as admin/owner respecting role hierarchy and `require_mfa_for_staff`) another user's device. Returns `{ device_id, user_id, revoked_at, sessions_revoked, channels_notified }`.
* `DELETE /api/v1/keys/devices/{device_id}` — Revokes a device (`revoked_at = now()`), revokes all sessions bound to that `device_id`, closes its App WebSockets, emits `cek_rotation_required` for affected channels, and logs to `moderation_logs`. Returns `204 No Content`.

---

### 7.3 Channels, Key Epochs & `CEK` Envelopes

* `GET /api/v1/channels` — Lists channels visible to the caller (public channels + `is_private` channels where the caller is in `channel_members`). Includes `id`, `name`, `name_ciphertext`, `type` (`text|video|campfire`), `position`, `is_private`, `federation_access`, `current_key_epoch`, `theme_tag`, `scene_id`, `max_occupants`, `occupant_count`.
* `POST /api/v1/channels` *(Owner/Admin)* — Creates a channel (`name`, optional `name_ciphertext`, `type`, `position`, `is_private`, `theme_tag`, `scene_id`, `max_occupants` in `2..16`, optional initial `member_ids`). Validates `scene_id` against server-configured `scene_ids` for `campfire` channels. Initializes `current_key_epoch = 1` and broadcasts `channel_created`.
* `PATCH /api/v1/channels/{id}` *(Owner/Admin)* — Updates channel metadata (`name`, `name_ciphertext`, `position`, `is_private`, `federation_access`, `theme_tag`, `scene_id`, `max_occupants`). Validates `scene_id` for `campfire` channels, ensures the acting admin remains a member when switching `is_private` to `true`, emits `cek_rotation_required` (`reason: "visibility_changed"`) when flipping `is_private` from `false` to `true`, and broadcasts `channel_updated`.
* `DELETE /api/v1/channels/{id}` *(Owner/Admin)* — Deletes a channel and cascades dependent records; broadcasts `channel_deleted`. Returns `204 No Content`.
* `GET /api/v1/channels/{id}/members` *(Moderator/Admin/Owner)* — Lists channel members (`user_id`, `username`, `display_name`, `role`, `is_bot`, `added_at`).
* `POST /api/v1/channels/{id}/members` *(Moderator/Admin/Owner)* — Adds an active user (`{ "user_id": "<UUID>" }`) to an `is_private` channel. Broadcasts `member_updated`.
* `DELETE /api/v1/channels/{id}/members/{user_id}` *(Moderator/Admin/Owner)* — Removes a user from an `is_private` channel (respecting role hierarchy) and broadcasts `cek_rotation_required` with `reason: "member_removed"` and `excluded_user_id`. Returns `204 No Content`.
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
* `PATCH /api/v1/channels/{id}/messages/{message_id}` *(Author only; rejects `message_type="poll"` with `409`)* — Replaces ciphertext with an updated encrypted envelope (`sender_device_id`, `epoch`, `nonce`, `ciphertext`, `sender_sig` signed under `b"campfire-msg-edit-sig-v1|"`), sets `edited_at = now()`, and broadcasts `message_updated`.
* `DELETE /api/v1/channels/{id}/messages/{message_id}` *(Author or Moderator/Admin/Owner)* — Soft-deletes the message (`deleted_at = now()`, zeroing ciphertext fields), and broadcasts `message_deleted`. Returns `204 No Content`.

---

### 7.5 Campfire Rooms, Seats, Toast & Moderation

* `POST /api/v1/channels/{id}/join` — Supported on `video` and `campfire` channels (`422 Unprocessable Content` on `text` channels). Validates `!is_banned`, `is_private` membership, room capacity (`max_occupants` in `2..16`), and optional avatar recipe schema. Holds a **30-second token reservation**, mints a **10-minute LiveKit JWT** (`canUpdateOwnMetadata = false`, compact Participant Attributes — no multi-KB PQ keys), and returns:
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
      "streams": [],
      "surface_bindings": {},
      "toast_user_id": null,
      "toast": null
    }
  }
  ```
  * On `video` channels (e.g., auto-seeded `Lounge` at `position=1`), `room_snapshot.scene_id` is `null`.
  * Each entry in `room_snapshot.streams` contains `{ user_id, stream_type, preset, max_bitrate_kbps, has_audio, surface_id, started_at }`, where `preset` is the effective (clamped) preset.
  * `room_snapshot.surface_bindings` maps manifest `surface_id` strings to broadcaster `user_id` strings.
* `POST /api/v1/channels/{id}/leave` — Explicitly releases the caller's pending reservation, held seat, active stream, surface binding, and `toast_active` state and broadcasts resulting deltas.
* `POST /api/v1/channels/{id}/streams/start` — Supported on `video` and `campfire` channels (`422` on `text`). Body `{ "stream_type": "screen" | "webcam", "preset": "720p30" | "1080p60", "has_audio": false, "surface_id": null }`. Response `{ "channel_id", "user_id", "stream_type", "preset", "effective_preset", "max_bitrate_kbps", "has_audio", "surface_id", "started_at" }`.
  * Atomically requires caller to be joined or hold a live 30s reservation inside the channel lock (`403` otherwise) and prunes stale streams whose reservation expired. Rate-limited (`30/60s` per user).
  * **Bitrate & Preset Policy:** Targets `2500 kbps` (`720p30`) or `6000 kbps` (`1080p60`). If `preset == "1080p60"` and `server_settings.max_stream_bitrate_kbps < 4000`, automatically clamps `effective_preset` to `"720p30"`. Caps `max_bitrate_kbps = min(target(effective_preset), server_settings.max_stream_bitrate_kbps)`.
  * Idempotent if caller already has an active stream; returns `409 Conflict` if a new broadcaster would exceed `max_concurrent_streams`.
  * Optional `surface_id` requires a `campfire` channel and manifest-allowlisted `screens` ID (`422` otherwise); conflicts return `409 Conflict` unless overridden by staff (`owner`/`admin`/`moderator`, respecting `require_mfa_for_staff` — `403 mfa_enrollment_required` if un-enrolled).
  * Updates LiveKit Participant Attributes (`stream_active`, `stream_preset`, `stream_surface_id`) best-effort and emits `stream_started` (plus `stream_surface_unbound` / `stream_surface_bound` on surface changes).
* `POST /api/v1/channels/{id}/streams/stop` — Supported on `video` and `campfire` channels (`422` on `text`). Rate-limited (`30/60s` per user). Response `{ "channel_id", "stopped", "released_surface_id" }`. Releases the caller's active stream and any surface binding, clears LiveKit attributes (`stream_active="false"`, `stream_surface_id=""`, `stream_preset=""`), and emits `stream_stopped` (plus `stream_surface_unbound` if released).
* `PUT /api/v1/channels/{id}/surfaces/{surface_id}` — `campfire` channels only with manifest-allowlisted `surface_id` (`422` otherwise). Rate-limited (`30/60s` per user). Body `{ "broadcaster_user_id": "<optional UUID>" }` (defaults to caller). Response `{ "channel_id", "surface_id", "user_id", "previous_user_id", "previous_surface_id" }`. Requires active stream (`409` otherwise). Binding another user's stream or overriding an occupied surface requires staff (`owner`/`admin`/`moderator`, enforcing `require_mfa_for_staff`; `403` / `409`). Updates LiveKit attrs and emits `stream_surface_bound` (and `stream_surface_unbound` for any displaced surface/broadcaster).
* `DELETE /api/v1/channels/{id}/surfaces/{surface_id}` — `campfire` channels only with manifest-allowlisted `surface_id` (`422` otherwise). Rate-limited (`30/60s` per user). Response `{ "channel_id", "surface_id", "unbound", "previous_user_id" }`. Holder or staff (`owner`/`admin`/`moderator`, enforcing `require_mfa_for_staff`; `403` otherwise). Returns `unbound: false` if already unbound. Clears LiveKit attr and emits `stream_surface_unbound`.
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
* `POST /api/v1/invites` *(Owner/Admin)* — Creates a high-entropy invite (`grants_role`, `expires_in_hours`, `max_uses`). Only `owner` may grant `admin` or `owner`.
* `GET /api/v1/invites` *(Owner/Admin)* — Lists invites (`id`, `code_prefix`, `grants_role`, `max_uses`, `use_count`, `expires_at`, `revoked`, `created_at` — never plaintext code or hash).
* `DELETE /api/v1/invites/{invite_id}` *(Owner/Admin)* — Revokes an invite by UUID. Returns `204 No Content`.
* `POST /api/v1/webhooks/livekit` *(Internal Docker Network Only)* — Signed with LiveKit API key/secret JWT (`Authorization` header, SHA-256 body hash verified). Caddy MUST return `403 Forbidden` to external requests matching `/api/v1/webhooks/*`. Processes `participant_joined`, `participant_left`, and `room_finished` to maintain occupancy truth and release abandoned seats/screens.

---

### 7.7 Phase 2 Rich Encrypted Messaging (Read States, Reactions, Polls, Attachments & Custom Emojis)

All endpoints enforce channel membership, zero-plaintext schemas (`extra="forbid"`), and rate limits.

* **Read States:**
  * `GET /api/v1/read-states` — Returns the caller's per-channel read markers (`channel_id`, `last_read_message_id`, `unread_count`, `muted`, `updated_at`).
  * `POST /api/v1/channels/{id}/read` — Body `{ "last_read_message_id": "<UUID>", "muted": <optional bool> }`. Resets/recomputes `unread_count` and broadcasts `read_state_updated` to the caller's devices.
* **Reactions:**
  * `POST /api/v1/channels/{id}/messages/{message_id}/reactions` — Body `{ "reaction_slot_id", "ciphertext_emoji", "nonce", "epoch" }`. Validates `epoch <= channel.current_key_epoch` and that `channel_key_epochs(channel_id, epoch)` exists, atomically upserts `(message_id, user_id, reaction_slot_id)`, returns aggregated `ReactionSummary` entries (including `sample_user_id` of the sample ciphertext row), and broadcasts `reaction_updated`.
  * `DELETE /api/v1/channels/{id}/messages/{message_id}/reactions/{reaction_slot_id}` — Removes caller's reaction slot and broadcasts `reaction_updated` with the remaining sample row's `sample_user_id`, `epoch`, `nonce_b64`, and `ciphertext_emoji_b64` (or `null` when count reaches `0`). Returns `204 No Content`.
* **Polls:**
  * `POST /api/v1/channels/{id}/polls` — Creates a `message_type="poll"` message + `polls` row (`question_ciphertext`, `question_nonce`, `sender_device_id`, `sender_sig`, `allows_multi_select`, optional `closes_at`) + `poll_options` (`label_ciphertext`, `label_nonce`, `position`). Verifies canonical `build_poll_sig_payload` (binding `allows_multi_select`, canonical UTC `closes_at_iso`, lengths, and option positions). Broadcasts `message_created` and `poll_updated`.
  * `POST /api/v1/polls/{poll_id}/vote` — Body `{ "option_id": "<UUID>" }`. Toggles/replaces vote (enforcing single-select replacement when `allows_multi_select=false` and atomic uniqueness on `(poll_id, option_id, user_id)`); broadcasts `poll_updated`.
  * `POST /api/v1/polls/{poll_id}/close` *(Poll author or Moderator/Admin/Owner; enforces kick exclusion, role hierarchy, and staff MFA policy)* — Sets `closed_by` / `closed_at` and broadcasts `poll_updated`.
* **Encrypted Attachments:**
  * `POST /api/v1/channels/{id}/attachments` — Raw streaming encrypted body (`application/octet-stream`; optional `X-Attachment-Id` header or `?attachment_id=` query parameter) enforcing `max_upload_bytes` and `user_quota_bytes` early and mid-stream. Releases DB connection before streaming and stores `/data/uploads/<uuid>.enc` outside web roots (zero filename/MIME stored). Zero server-side URL unfurling.
  * `POST /api/v1/attachments/{attachment_id}/preview` — Raw streaming encrypted thumbnail body (max 2 MiB; uploader only; rejected with `409 Conflict` once linked to a message). Stores `/data/uploads/<uuid>.preview.enc`.
  * `GET /api/v1/attachments/{attachment_id}` *(Authenticated channel member)* — Streams ciphertext with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`, and `Cache-Control: private, no-store`.
  * `GET /api/v1/attachments/{attachment_id}/preview` *(Authenticated channel member)* — Streams encrypted thumbnail with the same strict security headers.
  * `DELETE /api/v1/attachments/{attachment_id}` *(Uploader or staff respecting hierarchy & MFA policy)* — Deletes DB row and securely unlinks `.enc` / `.preview.enc` blobs. Returns `204 No Content`.
* **Encrypted Custom Emojis:**
  * `GET /api/v1/emojis` — Lists encrypted custom emoji metadata (`id`, `shortcode`, `epoch`, `wrapped_fek_b64`, `nonce_b64`, `sender_device_id`, `sender_sig_b64`, `created_by`, `created_at`).
  * `POST /api/v1/emojis` *(Moderator/Admin/Owner)* — Uploads opaque `.enc` blob with `shortcode` matching `^[a-z0-9_]{2,32}$` and verified `sender_sig_b64` bound to `SHA-384(blob)`. Broadcasts `custom_emoji_updated`.
  * `GET /api/v1/emojis/{emoji_id}/blob` — Serves opaque ciphertext bytes with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`, and `Cache-Control: private, no-store`.
  * `DELETE /api/v1/emojis/{emoji_id}` *(Moderator/Admin/Owner; enforces role hierarchy against creator)* — Removes emoji and blob; broadcasts `custom_emoji_updated`. Returns `204 No Content`.

---

### 7.8 Phase 2 RBAC, Admin/Moderation, Provisioning, TOTP MFA & SMTP Reset

Role hierarchy: **`owner > admin > moderator > member`**. Moderators cannot act on admins/owners; admins cannot demote/ban owners or assign `owner`/`admin`; nobody may improperly demote/ban themselves or the last active `owner`.

* **Admin & Moderation API (`/api/v1/admin/*`):**
  * `GET /api/v1/admin/users?q=&role=&status=&limit=50&offset=0` *(Moderator/Admin/Owner)* — Paginated user directory search.
  * `PATCH /api/v1/admin/users/{user_id}/role` *(Admin/Owner)* — Body `{ "role": "member|moderator|admin", "reason": "<optional>" }`. Admins may toggle `member <-> moderator`; owners may also assign `admin`. Writes AES-256-GCM encrypted `moderation_logs` note under `HKDF-SHA384(CAMPFIRE_SECRET_KEY, "campfire-server-secret-v1|mod_log")` and broadcasts `member_updated`.
  * `GET /api/v1/admin/bans?limit=50&offset=0` *(Moderator/Admin/Owner)* — Lists banned accounts.
  * `POST /api/v1/admin/users/{user_id}/ban` *(Moderator/Admin/Owner)* — Optional `{ "reason": "..." }`. Sets `is_banned=true`, `status='banned'`, revokes all sessions & device keys, removes memberships, attempts LiveKit kick, emits `cek_rotation_required` for all accessible channels, disconnects WS (`4403`), logs encrypted audit note, and broadcasts `member_updated`.
  * `DELETE /api/v1/admin/users/{user_id}/ban?reason=` *(Moderator/Admin/Owner)* — Unbans user, restores `active` (or `pending_claim` if unset), logs encrypted audit note, and broadcasts `member_updated`.
  * `GET /api/v1/admin/audit-logs?action=&target_user_id=&limit=50&offset=0` *(Moderator/Admin/Owner)* — Paginated moderation log with server-side decrypted `notes` (client-encrypted opaque blobs return `notes: null, notes_opaque: true`).
  * `POST /api/v1/admin/users/provision` *(Admin/Owner)* — Creates a `pending_claim` account with random `auth_salt` and single-use SHA-384-hashed `account_claim_tokens` row (default 72h TTL). Returns one-time `claim_token` and `campfire://claim/<home_domain>/<claim_token>` URI.
  * `POST /api/v1/admin/users/{user_id}/reset-mfa` *(Admin/Owner)* — Clears user MFA state; `revoke_sessions` defaults to `true`.
  * `POST /api/v1/admin/users/{user_id}/reset-token` *(Admin/Owner)* — Issues a single-use `source='admin'` password reset token.
  * `GET /api/v1/admin/settings` *(Admin/Owner)* — Returns `server_settings` plus non-secret SMTP summary (`smtp_configured`, `smtp_host`, `smtp_port`, `smtp_username`, `smtp_from_address`, `smtp_use_tls`, `smtp_starttls` — **never** SMTP password).
  * `PATCH /api/v1/admin/settings` *(Admin/Owner)* — Acquires row lock (`FOR UPDATE`), rejects ASCII control characters in `community_name`/SMTP header fields, requires `use_tls=true` or `starttls=true` when `CAMPFIRE_DEV_MODE=false`, and encrypts optional write-only `smtp` config inside `server_settings.encrypted_server_secrets`.
  * `GET /api/v1/admin/health` *(Admin/Owner; rate-limited `30/60s` per user)* — Returns zero-secret operational health diagnostics:
    ```json
    {
      "status": "healthy",
      "server_version": "0.1.0",
      "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
      "uptime_seconds": 123,
      "database": { "ok": true, "latency_ms": 1.2, "alembic_revision": "0010_user_deleted_status" },
      "livekit": { "ok": true, "configured": true, "detail": "reachable" },
      "realtime": { "active_ws_connections": 0, "active_rooms": 0, "active_occupants": 0, "active_streams": 0 },
      "storage": { "uploads_bytes": 0, "uploads_file_count": 0, "disk_free_bytes": 0, "disk_total_bytes": 0 },
      "counts": { "users_active": 1, "channels": 3, "active_devices": 1 }
    }
    ```
    `status` is `"healthy"` or `"degraded"`. LiveKit probes use a tight timeout (`<= 1.5s`) and report only `"reachable"`, `"unreachable"`, or `"not_configured"` (never exposing internal URLs, API keys, secrets, or tracebacks). Storage stats are computed off the event loop and handle missing upload directories gracefully.
* **Claim Tokens (Onboarding `pending_claim` Accounts):**
  * `POST /api/v1/auth/claim-account` — Consumes a single-use `claim_token` (SHA-384 matched against `account_claim_tokens`), sets `auth_salt`, `password_hash`, `recovery_salt`, `recovery_auth_hash`, initial PQ device key, and key vault backup, transitions `status` from `pending_claim` to `active`, and returns a login session bundle.
* **TOTP MFA (RFC 6238):**
  * `POST /api/v1/auth/mfa/enroll` *(rate-limited `10/300s` per user)* — Generates a fresh TOTP secret encrypted at rest in `users.totp_secret_enc` (`AES-256-GCM` under `HKDF-SHA384(CAMPFIRE_SECRET_KEY, "campfire-server-secret-v1|totp")`) and returns the `otpauth://` provisioning URI.
  * `POST /api/v1/auth/mfa/confirm` — Verifies a 6-digit TOTP code (updating `mfa_last_used_step` for replay protection), enables `mfa_enabled=true`, and returns one-time hashed backup codes (`user_mfa_backup_codes`).
  * `POST /api/v1/auth/mfa/disable` — Requires valid `auth_secret_b64` + current TOTP/backup code (blocked if `server_settings.require_mfa_for_staff=true` for staff).
  * `POST /api/v1/auth/mfa/backup-codes/regenerate` — Rotates all single-use backup codes after verifying current TOTP code.
* **Recovery Email & Optional SMTP Password Reset:**
  * Disabled by default (zero-SMTP Recovery Key remains the primary path).
    * `PUT /api/v1/auth/email` — Requires `auth_secret_b64` + MFA code (when `mfa_enabled=true`). Returns generic `400 Bad Request` on collision (anti-enumeration).
    * `DELETE /api/v1/auth/email` — Requires JSON body `{ "auth_secret_b64", "totp_code"?, "backup_code"? }` (MFA required when `mfa_enabled=true`). Clears encrypted email and blind index.
    * `POST /api/v1/auth/smtp-reset/request` — Always returns `200 OK` `{ "status": "if_configured_email_sent" }` and dispatches SMTP delivery asynchronously via `BackgroundTasks` (timing-equalized anti-enumeration). Looks up user via blind index `users.email_lookup_hmac`, mints a single-use `password_reset_tokens` row (`source='smtp'`), and sends via strict TLS (`SMTP_SSL` or `STARTTLS`; cleartext refused when `CAMPFIRE_DEV_MODE=false`).
    * `POST /api/v1/auth/token-reset/complete` — Consumes a single-use `source='admin'` or `source='smtp'` token using the same flow as `POST /api/v1/auth/admin-reset` (requiring a new PQ identity keypair if vault cannot be unlocked).

### 7.9 Phase 5.1 User Avatars, Local Friends Graph & E2EE Direct Messages

Canonical handles follow **`username@home_domain`** (lowercase). REST inputs accepting handles normalize bare `username` to `username@<server home_domain>`. Non-local domains are rejected cleanly until federation is enabled (`federated_friends_not_enabled` / `federated_dms_not_enabled`). `GET /api/v1/info` advertises `"user_avatars"`, `"friends_local"`, and `"dm_e2ee"` in `capabilities`.

* **User Directory & Profile Avatars (`/api/v1/users/*`):**
  * `GET /api/v1/users/me` — Returns caller profile (`id`, `username`, `home_domain`, `handle`, `display_name`, `role`, `is_bot`, `has_avatar`, `avatar_sha256`).
  * `GET /api/v1/users` — Returns active, non-deleted, non-banned local users enriched with live `presence` (`online|idle|dnd|offline`).
  * `PUT /api/v1/users/me/avatar` *(rate-limited `10/60s`)* — Body `{ "image_b64": "<base64 PNG/WebP>" }` (`extra="forbid"`, `16..256 px`, `<= 256 KiB`, magic-byte validated). Broadcasts `user_avatar_updated`.
  * `DELETE /api/v1/users/me/avatar` — Clears caller avatar columns and broadcasts `user_avatar_updated` (`has_avatar: false`, `avatar_sha256: null`).
  * `GET /api/v1/users/{user_id}/avatar` *(Authenticated)* — Queries metadata first (`404` if missing/deleted), returns `304 Not Modified` on matching `If-None-Match`, and serves bytes with `ETag: "<sha256>"`, `Cache-Control: private, max-age=300`, `X-Content-Type-Options: nosniff`, and `Content-Security-Policy: default-src 'none'`.
  * `UserPublic` and `AdminUserPublic` include `handle`, `has_avatar`, `avatar_sha256`, and `is_bot`.
* **Local Friends & Blocking (`/api/v1/friends/*`):**
  * `GET /api/v1/friends` — Lists caller's `friendships` rows (`pending_in`, `pending_out`, `accepted`, `blocked`) enriched with peer metadata. **`blocked` rows never leak `presence` (`presence: null`).**
  * `POST /api/v1/friends/request` — Body `{ "handle": "<username or username@domain>" }` (`extra="forbid"`). Rejects self (`400`), non-local domain (`400 federated_friends_not_enabled`), bot (`400`), missing/banned/deleted (`404`), or block in either direction (`403`, generic message). *Privacy tradeoff:* returning a symmetric `403` in either direction hides *who* initiated the block, though it still reveals that a block exists between the pair. Auto-accepts mutual `pending_in` requests; otherwise creates paired `pending_out` / `pending_in` rows and emits `friend_request_received` (target) and `friend_updated` (caller).
  * `POST /api/v1/friends/{peer_user_id}/accept` — Requires caller `pending_in` row; upgrades both sides to `accepted` and emits `friend_updated` to both.
  * `DELETE /api/v1/friends/{peer_user_id}` — Deletes caller and peer non-`blocked` rows (never deletes the peer's `blocked` row). Emits `friend_removed` to caller, and to peer only if peer held a non-`blocked` row. Returns `204 No Content`.
  * `POST /api/v1/friends/{peer_user_id}/block` — Upserts caller's row to `blocked`, deletes target's non-`blocked` row, emits `friend_updated` to caller and `friend_removed` to target (never revealing block status).
  * `DELETE /api/v1/friends/{peer_user_id}/block` — Removes caller's `blocked` row and emits `friend_removed` to caller's active devices. Returns `204 No Content`.
* **E2EE Direct Messages (`/api/v1/dms/*`):**
  * Backed by `channels` rows with `type='dm'`, `is_private=true`, `federation_access='local_only'`, `max_occupants=2`, plus `dm_threads` (unique order-independent `pair_key`) and `dm_participants`.
  * **Strict Admin Isolation:** `GET /api/v1/channels` and `GET /api/v1/read-states` exclude `type='dm'`. All channel management routes (`PATCH/DELETE /api/v1/channels/{id}`, `GET/POST/DELETE /api/v1/channels/{id}/members*`) reject `type='dm'` with `404`. `ensure_channel_access()`, `GET /api/v1/channels/{id}/keys`, and `GET /api/v1/dms/{dm_id}/keys` strictly require membership with **no admin override**. LiveKit `/join` rejects `type='dm'` (`400`).
  * `GET /api/v1/dms` — Lists caller's DM threads (`dm_id`, `channel_id`, `peer`, `current_key_epoch`, `unread_count`, `muted`, `last_message_at`). Hides `peer.presence` when blocked.
  * `POST /api/v1/dms` — Body `{ "peer_user_id"?: "<UUID>", "peer_handle"?: "<str>" }` (`extra="forbid"`). Idempotently fetches or creates the pair thread (handling unique `pair_key` races cleanly). Rejects self (`400`), bots (`400`), non-local handles (`400 federated_dms_not_enabled`), and blocked pairs (`403`, symmetric generic message with the same existence-disclosure tradeoff as `/api/v1/friends/request`). Emits `dm_thread_created` to both participants when newly created.
  * `GET /api/v1/dms/{dm_id}/keys` — Strictly returns active PQ device keys for both participants (`403` for non-participants including admins).
  * Regular `'member'` participants may bootstrap/rotate epochs (`POST /api/v1/channels/{dm_id}/epochs`) and upload PQ-wrapped CEK envelopes (`POST /api/v1/channels/{dm_id}/envelopes`) when `type='dm'` and not blocked.
  * Block checks (`403`) are enforced on DM epoch/envelope writes, message send/edit, reactions, polls, and attachment uploads. DM WS broadcasts always scope strictly to the 2 participant UUIDs.

### 7.10 Phase 5.5 Scoped E2EE Bots, `/command` Manifests & Web Mount

`GET /api/v1/info` advertises `"bots_e2ee"`, `"slash_commands"`, and `"web_lite"` in `capabilities`. Bots are first-class zero-plaintext E2EE participants (`users.is_bot=true`, `role='member'`, nullable password/recovery columns) authenticated via scoped `cfb_` bearer tokens rather than passwords/JWTs.

* **Bot Token Authentication (`cfb_`):**
  * Format: `cfb_<urlsafe_random_32b>`. The server persists only `token_prefix` (first 12 chars) and `token_hash` (SHA-384 hex digest) in `bot_tokens` — plaintext tokens are returned **once** at creation/minting time.
  * Pre-key bootstrap: a freshly minted `cfb_` token may call **only** `POST /api/v1/keys/devices` (restricted to its assigned `device_id`) and `GET /api/v1/users/me` before its Hybrid PQ `UserIdentityKey` is registered. All other REST routes and `WSS /api/v1/ws` require an active (non-revoked) `UserIdentityKey` matching `bot_tokens.device_id`.
* **Default-Deny Channel Isolation (`bot_channel_grants`):**
  * Bots are denied access (`403`) to **all** channels by default — including public channels — unless `(bot_user_id, channel_id)` exists in `bot_channel_grants` and `channels.type != 'dm'`.
  * Bots are rejected (`403`) on LiveKit `/join`, `/api/v1/friends/*`, `/api/v1/dms/*`, and `/api/v1/admin/*` endpoints. Bot role updates away from `'member'` are rejected (`400`).
  * Real-time WebSocket fanout (`AppWsHub`) enforces the exact same `bot_channel_grants` allowlist so ungranted channel events never leak to bot sockets.
  * Channel list/detail responses (`ChannelPublic`) expose `has_bots: bool`, `bot_count: int`, and `bot_names: list[str]` (active granted bots holding CEK access).
* **Admin Bot Management (`/api/v1/admin/bots/*`, owner/admin + MFA policy):**
  * `POST /api/v1/admin/bots` — `{ "username", "display_name", "token_label"?, "expires_in_days"? }` (`extra="forbid"`). Creates bot user (`role='member'`), allocates `device_id`, mints initial `cfb_` token (returned once), writes encrypted `moderation_logs`.
  * `GET /api/v1/admin/bots` — Lists non-deleted bots with token metadata (never hashes), `granted_channel_ids`, `commands`, `device_id`, and active `fingerprint_sha384`.
  * `POST /api/v1/admin/bots/{bot_id}/tokens` — `{ "label"?, "expires_in_days"? }` (`extra="forbid"`). Mints an additional `cfb_` token for the bot's device (returned once).
  * `DELETE /api/v1/admin/bots/{bot_id}/tokens/{token_id}` — Revokes the token and immediately disconnects the bot's WebSocket sessions (`4401`).
  * `POST /api/v1/admin/bots/{bot_id}/channels/{channel_id}` — Idempotently grants a non-DM channel (`404` for DMs) and broadcasts `channel_updated`.
  * `DELETE /api/v1/admin/bots/{bot_id}/channels/{channel_id}` — Deletes grant and channel-scoped commands, sets `channels.cek_rotation_pending=true`, and emits `cek_rotation_required` (`reason: "bot_removed"`) + `channel_updated`.
  * `DELETE /api/v1/admin/bots/{bot_id}` — Revokes all tokens and identity keys, clears all grants/commands, marks every affected channel `cek_rotation_pending=true`, scrubs avatar, marks `status='deleted'`, disconnects WS, and emits `cek_rotation_required` (`reason: "bot_removed"`) + `channel_updated`.
* **Slash Command Manifests:**
  * `PUT /api/v1/bots/me/commands` *(bot auth only, `403` for humans)* — `{ "channel_id"?: "<UUID>", "commands": [{ "name": "^[a-z0-9_-]{1,32}$", "description": "<=200 chars", "args_schema": { ... } }] }` (`extra="forbid"`, max 25 commands). Replaces the bot's manifest for that scope (`null` = global, or a specific granted channel) and emits `bot_commands_updated` to affected channel(s).
  * `GET /api/v1/channels/{channel_id}/commands` *(channel members)* — Returns active granted bots and their merged command manifests (global + channel-specific; channel overrides global on matching `name`). Returns `{ "channel_id": ..., "bots": [] }` for `type='dm'`.
* **Canonical E2EE Bot Message Payloads (client-encrypted inside `messages.ciphertext`):**
  The server never parses, validates, or inspects these JSON objects — they are encrypted under the channel `CEK` (AES-256-GCM) and signed with `IK_sig` (`Ed25519 + ML-DSA-65`) identically to text messages:
  * **Slash Command Invocation (`kind: "command"`):**
    ```json
    {
      "v": 1,
      "kind": "command",
      "body": "/roll 2d6+3",
      "command": "roll",
      "args": "2d6+3"
    }
    ```
  * **Rich Embed (`kind: "embed"`):** *(max 25 `fields`, max 5 `buttons`)*
    ```json
    {
      "v": 1,
      "kind": "embed",
      "body": "fallback",
      "embed": {
        "title": "Status Report",
        "description": "All checks passing",
        "fields": [{ "name": "Latency", "value": "12 ms", "inline": true }],
        "footer": "ops-bot"
      },
      "buttons": [
        { "id": "approve_btn", "label": "Approve", "style": "accent|default|danger" }
      ]
    }
    ```
  * **Interactive Button Action (`kind: "interactive"`):**
    ```json
    {
      "v": 1,
      "kind": "interactive",
      "body": "label",
      "interaction": {
        "action_id": "approve_btn",
        "target_message_id": "<UUID>"
      }
    }
    ```
* **Static Web Lite Mount:** Caddy serves `/srv/web` (`${CAMPFIRE_WEB_DIR:-../campfire-web/dist}:/srv/web:ro`) with SPA fallback (`try_files {path} /index.html`) and strict CSP headers, preserving `@webhooks` (`403`), `@attachment_uploads` (`55MB`), `@api_paths` (`2MB`), and `/livekit/*` precedence.

---

### 7.11 Phase 6 Wave 1 Custom Rooms, Jukebox, Custom Avatars, Group DMs & Room Toys

All Phase 6 additions preserve the zero-plaintext server invariant and advertise capabilities `custom_rooms_cfroom`, `workshop_rooms`, `jukebox_e2ee`, `custom_avatars`, `group_dms_e2ee`, and `room_toys` via `GET /api/v1/info`. `SceneInfo` on `GET /api/v1/info`, `ChannelPublic`, and `room_snapshot` all include `scene_source` (`"builtin" | "server_e2ee" | "workshop"`), `scene_sha384` (optional 96-char hex), and `workshop_id` (optional).

#### Hybrid PQ Signature Domains
* **Custom Room Pack:** `ROOM_PACK_SIG_DOMAIN = b"campfire-room-pack-sig-v1|"`
  * Payload: `scene_id || "|" || source || "|" || renderer || "|" || scene_sha384_hex_lower || "|" || workshop_id_or_empty || "|" || manifest_sha384_hex_lower || "|" || wrapped_fek_sha384_or_empty || "|" || nonce_sha384_or_empty`
  * `manifest_sha384_hex_lower` is the lowercase SHA-384 hex digest of compact sorted JSON (`sort_keys=True, separators=(",", ":")`) over the submitted `manifest` object; `wrapped_fek_sha384_or_empty` and `nonce_sha384_or_empty` are lowercase SHA-384 hex digests of the decoded bytes (empty string for `workshop` rooms when omitted).
* **Jukebox Track:** `JUKEBOX_SIG_DOMAIN = b"campfire-jukebox-sig-v1|"`
  * Payload: `track_id || "|" || channel_id_or_empty || "|" || epoch || "|" || duration_ms || "|" || blob_sha384_hex_lower || "|" || title_ct_sha384_or_empty || "|" || title_nonce_sha384_or_empty || "|" || wrapped_fek_sha384_or_empty || "|" || nonce_sha384_or_empty`
  * `title_ct_sha384`, `title_nonce_sha384`, `wrapped_fek_sha384`, and `nonce_sha384` are lowercase SHA-384 hex digests of the decoded `title_ciphertext`, `title_nonce`, `wrapped_fek`, and `nonce` byte arrays.
* **Custom Avatar Asset:** `AVATAR_ASSET_SIG_DOMAIN = b"campfire-avatar-asset-sig-v1|"`
  * Payload: `asset_id || "|" || owner_id || "|" || asset_kind || "|" || blob_sha384_hex_lower`

#### REST Endpoints
* **Custom Rooms & Workshop References** (owner/admin + MFA for writes; built-in `scene_id` collisions return `409`; delete while assigned to a channel returns `409`):
  * `GET /api/v1/custom-rooms` — authenticated listing with manifest, wrapped FEK/nonce (`server_e2ee`), `workshop_id` (`workshop`), `scene_sha384`, `has_blob`, and `sender_sig_b64`.
  * `POST /api/v1/admin/custom-rooms` — register manifest (`spawns`/`seats`/`screens`/`audio_zones` each `<= 64` valid IDs) signed under `ROOM_PACK_SIG_DOMAIN`. `source == "workshop"` requires `workshop_id`; `source == "server_e2ee"` requires `wrapped_fek_b64` and `nonce_b64`.
  * `POST /api/v1/admin/custom-rooms/{scene_id}/blob` — streaming `.cfroom.enc` upload (`<= 32 MiB`, Caddy 55 MB body cap) verified against `scene_sha384` (`422` on mismatch).
  * `GET /api/v1/custom-rooms/{scene_id}/blob` — authenticated download with `Content-Disposition: attachment`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`, and `Cache-Control: private, no-store`.
  * `DELETE /api/v1/admin/custom-rooms/{scene_id}` — deletes unreferenced custom room and safely unlinks its blob.
* **E2EE Jukebox Tracks** (owner/admin + MFA for writes; `.ogg.enc` blobs `<= 15 MiB`):
  * `GET /api/v1/jukebox/tracks[?channel_id=<UUID>]` — returns server-wide tracks plus tracks scoped to channels the caller can access.
  * `POST /api/v1/admin/jukebox/tracks` — register ciphertext title, `duration_ms` (`1000..1800000`), `wrapped_fek_b64`, `nonce_b64`, `blob_sha384`, and `sender_sig_b64` under `JUKEBOX_SIG_DOMAIN`.
  * `POST /api/v1/admin/jukebox/tracks/{track_id}/blob` — streaming `.ogg.enc` upload verified against `blob_sha384` (`422` on mismatch, Caddy 55 MB body cap).
  * `GET /api/v1/jukebox/tracks/{track_id}/blob` — authenticated (+ channel access checked if scoped) download with strict attachment security headers.
  * `DELETE /api/v1/admin/jukebox/tracks/{track_id}` — deletes track and unlinks blob.
* **Custom Avatar Assets** (non-bot users; max `10` assets/user; `.enc` blobs `<= 8 MiB`, counts against `user_quota_bytes`):
  * `GET /api/v1/avatars/assets[?owner_id=<UUID>]` — lists caller's own assets or requested user's public asset metadata.
  * `POST /api/v1/avatars/assets` — register `asset_kind` (`"vrm_3d" | "glb_3d" | "sheet_2d"`), `blob_sha384`, bounded `wrapped_key_meta` (`<= 4096 B`, depth `<= 4`), and `sender_sig_b64` under `AVATAR_ASSET_SIG_DOMAIN`.
  * `POST /api/v1/avatars/assets/{asset_id}/blob` — owner-only streaming `.enc` upload verified against `blob_sha384` (`422` on mismatch, Caddy 55 MB body cap).
  * `GET /api/v1/avatars/assets/{asset_id}/blob` — authenticated non-bot download with strict attachment security headers.
  * `DELETE /api/v1/avatars/assets/{asset_id}` — owner-only deletion and blob unlink.
* **E2EE Group DMs** (strictly zero admin override; `3..16` local active non-bot members; `pair_key = NULL`, `is_group = true`):
  * `POST /api/v1/dms/group` — creates group DM with `member_user_ids` (`2..15` unique other users) and optional `name_ciphertext_b64` (`<= 1024 B`) + `name_nonce_b64` (`12 B`). Rejects blocked pairs (`403`).
  * `POST /api/v1/dms/{dm_id}/members` — owner-only add member (max 16 total, rejects bots and blocks with caller or existing members), sets `cek_rotation_pending = true`, emits `dm_thread_created`, `dm_members_updated`, and `cek_rotation_required`.
  * `DELETE /api/v1/dms/{dm_id}/members/{target_user_id}` — self-leave or owner kick; transfers `owner_id` to earliest remaining participant if owner left (or deletes thread if last participant leaves); sets `cek_rotation_pending = true`; emits `dm_removed`, `dm_members_updated`, and `cek_rotation_required`.
  * `PATCH /api/v1/dms/{dm_id}` — owner-only encrypted group name update; emits `dm_members_updated`.
  * `DmThreadPublic` extends Phase 5.1 with `is_group`, `owner_id`, `name_ciphertext_b64`, `name_nonce_b64`, `participants`, and nullable `peer` (`null` for group DMs).
  * Block checks in `ensure_dm_not_blocked()` apply strictly to 1:1 DMs (`is_group = false`).

#### Canonical `toy_event` Plaintext Payloads (Encrypted inside `message_type: "default"`)
Interactive room toys are transported strictly as end-to-end encrypted message ciphertexts (`message_type: "default"`) sent by either human users or channel-granted bots. The server never sees or parses the JSON below. All toy events use the single unified canonical nested envelope:

```json
{
  "v": 1,
  "kind": "toy_event",
  "body": "<summary <= 512 chars>",
  "toy": {
    "toy_id": "dice_tray | turn_tracker | whiteboard | timer",
    "action": "...",
    "data": { ... }
  }
}
```

* **Dice Tray (`"toy_id": "dice_tray"`):**
  * `action`: `"roll" | "clear"`
  * Bounds: `1..100` dice, `2..1000` sides, `modifier` in `-999..999`, `total == sum(results) + modifier`, history cap `50`.
  ```json
  { "v": 1, "kind": "toy_event", "body": "Rolled 2d6+3 = 13", "toy": { "toy_id": "dice_tray", "action": "roll", "data": { "roll_id": "<UUID>", "count": 2, "sides": 6, "modifier": 3, "results": [4, 6], "total": 13 } } }
  ```
* **Turn Tracker (`"toy_id": "turn_tracker"`):**
  * `action`: `"add" | "remove" | "sort_desc" | "next" | "set" | "start" | "advance" | "reset" | "clear"`
  * Entries: `{ "id": "<id>", "label": "Alice", "score": 14 }` with `score` in `-99..999`, max `32` entries.
  ```json
  { "v": 1, "kind": "toy_event", "body": "Turn tracker updated", "toy": { "toy_id": "turn_tracker", "action": "advance", "data": { "tracker_id": "<UUID>", "entries": [{ "id": "<id>", "label": "Alice", "score": 14 }], "active_index": 0, "round": 1 } } }
  ```
* **Whiteboard (`"toy_id": "whiteboard"`):**
  * `action`: `"stroke" | "undo" | "clear"`
  * Bounds: `points` as `[[x, y]]` finite floats in `[0..1]`, max `128` points per stroke × `200` strokes, `width` in `1..10`, `color_slot` in `{"accent", "text_primary", "success", "warning", "danger"}`.
  ```json
  { "v": 1, "kind": "toy_event", "body": "Whiteboard stroke", "toy": { "toy_id": "whiteboard", "action": "stroke", "data": { "board_id": "<UUID>", "stroke_id": "<UUID>", "color_slot": "accent", "width": 3, "points": [[0.1, 0.2], [0.3, 0.4]] } } }
  ```
* **Timer (`"toy_id": "timer"`):**
  * `action`: `"start" | "pause" | "reset"`
  * Bounds: duration `10_000..10_800_000` ms (`10s..180m`), `ends_at_ms` as UTC epoch milliseconds (or `null` when paused/reset).
  ```json
  { "v": 1, "kind": "toy_event", "body": "Started 5m timer", "toy": { "toy_id": "timer", "action": "start", "data": { "timer_id": "<UUID>", "duration_ms": 300000, "remaining_ms": 300000, "ends_at_ms": 1766776800000 } } }
  ```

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
| `message_updated` | `{ id, channel_id, author_id, sender_device_id, epoch, nonce, ciphertext, sender_sig, edited_at }` |
| `message_deleted` | `{ id, channel_id, deleted_at }` |
| `read_state_updated` | `{ channel_id, last_read_message_id \| null, unread_count, muted, updated_at }` *(sent to user's own devices)* |
| `reaction_updated` | `{ channel_id, message_id, user_id, sample_user_id \| null, reaction_slot_id, action: "add" \| "remove", count, epoch \| null, nonce_b64 \| null, ciphertext_emoji_b64 \| null }` |
| `poll_updated` | `{ channel_id, poll_id, message_id, action: "created" \| "voted" \| "unvoted" \| "closed", counts: { "<option_id>": int }, closed_at \| null }` |
| `channel_created` | `{ channel: <ChannelPublic> }` |
| `channel_updated` | `{ channel: <ChannelPublic> }` |
| `channel_deleted` | `{ channel_id }` |
| `member_updated` | `{ user_id, role, status, is_banned, channel_id \| null, action \| null }` |
| `server_settings_updated` | `{ community_name, max_upload_bytes, max_stream_bitrate_kbps, max_concurrent_streams }` |
| `custom_emoji_updated` | `{ action: "created" \| "deleted", emoji_id, shortcode \| null }` |
| `seat_updated` | `{ channel_id, seat_id, user_id \| null }` |
| `stream_started` | `{ channel_id, user_id, stream_type, preset, effective_preset, max_bitrate_kbps, has_audio, surface_id \| null, started_at }` |
| `stream_stopped` | `{ channel_id, user_id, released_surface_id \| null }` |
| `stream_surface_bound` | `{ channel_id, surface_id, user_id, previous_user_id \| null }` |
| `stream_surface_unbound` | `{ channel_id, surface_id, user_id \| null }` |
| `toast_updated` | `{ channel_id, active, actor_id, expires_at \| null }` |
| `cek_rotation_required` | `{ channel_id, current_epoch, next_epoch, reason, excluded_user_id \| null, excluded_device_id \| null }` |
| `member_kicked` | `{ channel_id, target_user_id, banned }` |
| `member_muted` | `{ channel_id, target_user_id, muted }` |
| `user_avatar_updated` | `{ user_id, username, has_avatar, avatar_sha256 \| null }` |
| `friend_request_received` | `<FriendshipPublic>` *(sent to target user)* |
| `friend_updated` | `<FriendshipPublic>` *(sent to affected user(s))* |
| `friend_removed` | `{ peer_user_id }` *(sent to caller; sent to peer only if peer had non-blocked row)* |
| `dm_thread_created` | `<DmThreadPublic>` *(sent individually to all DM/group participants)* |
| `dm_members_updated` | `<DmThreadPublic>` *(sent individually to remaining/updated group DM participants)* |
| `dm_removed` | `{ dm_id, channel_id }` *(sent to user leaving or kicked from a group DM)* |
| `custom_room_updated` | `{ action: "created" \| "blob_uploaded" \| "deleted", scene_id, source, has_blob }` |
| `jukebox_updated` | `{ action: "created" \| "blob_uploaded" \| "deleted", track_id, channel_id \| null, has_blob }` |
| `bot_commands_updated` | `{ channel_id, bot_user_id, scope: "global" \| "channel" }` |
| `ai_memory_request` | `{ request_id, bot_user_id, user_id, action: "view", created_at }` *(sent to owning AI agent bot)* |
| `ai_memory_forget` | `{ request_id, bot_user_id, user_id, action: "forget", created_at }` *(sent to owning AI agent bot)* |
| `ai_memory_purge` | `{ request_id, bot_user_id, user_id, action: "ban_purge", created_at }` *(sent to active AI agent bots on user ban)* |

---

## 8.3 Phase 7 Wave 1 — Opt-In BYOK AI Agent Rails (`ai_agents_opt_in`)

AI agents are **strictly off by default** (`server_settings.ai_agents_enabled = false`). While disabled, `GET /api/v1/info` reports `ai_agents_enabled: false` (alongside capability `"ai_agents_opt_in"`), and agent creation, updates, handshake probes, and bot runtime routes fail closed with `403 Forbidden` (`"AI agents are disabled on this server"`).

### Text-Channel-Only Invariant & Badges

* Inviting a bot with an `ai_agent_configs` row via `POST /api/v1/admin/bots/{bot_id}/channels/{channel_id}` is **restricted strictly to `channel.type == "text"`**. Attempts against `campfire` or `video` channels return `400 Bad Request` (`"AI agents may only be invited to text channels"`); `dm` channels return `404 Not Found`.
* AI agent badge metadata (`AiAgentBadgePublic`: `{ bot_user_id, username, display_name, provider_type: "cloud" | "local", provider_label }`) is exposed on:
  * `ChannelPublic.ai_agents: list[AiAgentBadgePublic]`
  * `BotListItem.ai_agent: AiAgentBadgePublic | null`
  * `UserDirectoryEntry.ai_agent: AiAgentBadgePublic | null` (`GET /api/v1/users`, `GET /api/v1/users/me`)

### At-Rest Secret Encryption & SSRF Policy

* Provider `api_key` and `SOUL.md` instructions are encrypted at rest using `AES-256-GCM` with `HKDF-SHA384(CAMPFIRE_SECRET_KEY)` under purposes `"ai_agent_api_key"` and `"ai_agent_soul_md"`, and are rotated atomically by `rotate_server_secret_key()`.
* Admin responses **never** return plaintext `api_key` or `soul_md` (only `has_api_key` / `has_soul_md`).
* `endpoint_url` is strictly validated by the SSRF guard: `https://` is required by default; userinfo, fragments, control chars, non-HTTP(S) schemes, private/loopback/link-local/multicast/reserved/unspecified/CGNAT (`100.64.0.0/10`), and cloud metadata (`169.254.169.254`) are blocked on literal IPs and DNS answers. Plaintext `http://` and private/LAN hosts are allowed **only** when `provider_kind == "ollama"`, `allow_local_endpoint == true`, and the normalized hostname is explicitly listed in `CAMPFIRE_OLLAMA_ALLOWLIST` (cloud metadata and link-local remain blocked even on allowlist).

### Endpoints

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /api/v1/admin/ai-agents` | `owner`, `admin` | List AI agents with usage/caps/actions/grants (never plaintext secrets). |
| `POST /api/v1/admin/ai-agents` | `owner`, `admin` (`ai_agents_enabled`) | Provision bot user, one-time `cfb_` token, and encrypted `ai_agent_configs`. |
| `PATCH /api/v1/admin/ai-agents/{bot_id}` | `owner`, `admin` (`ai_agents_enabled`) | Update provider/model/endpoint/caps/actions/write-only `api_key`/`soul_md`/`enabled`; emits `channel_updated`. |
| `DELETE /api/v1/admin/ai-agents/{bot_id}` | `owner`, `admin` | Revoke tokens/keys, clear grants/commands/config, mark channels `cek_rotation_pending`, emit `cek_rotation_required` & disconnect WS. |
| `POST /api/v1/admin/ai-agents/{bot_id}/test-handshake` | `owner`, `admin` (`ai_agents_enabled`) | SSRF-validated async HTTP handshake probe returning `{ ok, provider_kind, provider_type, model_name, latency_ms, error }` (API key scrubbed). |
| `GET /api/v1/bots/me/ai-config` | Owning bot `cfb_` token (`ai_agents_enabled`) | Deliver runtime config + decrypted `api_key` and `soul_md` strictly to the owning companion bot over PQ TLS. |
| `POST /api/v1/bots/me/ai-usage` | Owning bot `cfb_` token (`ai_agents_enabled`) | Increment `{ tokens_delta }` (`1..1000000`) with UTC day/month rollover and return `budget_exceeded`. |
| `GET /api/v1/bots/me/memory-requests` | Owning bot `cfb_` token (`ai_agents_enabled`) | List pending `view`/`forget`/`ban_purge` requests for this bot. |
| `POST /api/v1/bots/me/memory-requests/{req_id}/fulfill` | Owning bot `cfb_` token (`ai_agents_enabled`) | Mark request fulfilled with optional scrubbed `response_json` (`<= 16 KiB`). |
| `GET /api/v1/ai-agents/{bot_id}/memories/me` | Non-bot user | Return latest `view` request (creating one if none exists or `?refresh=true`) and emit WS `ai_memory_request`. |
| `DELETE /api/v1/ai-agents/{bot_id}/memories/me` | Non-bot user | Enqueue `forget` request and emit WS `ai_memory_forget`. |

* Banning a user via `POST /api/v1/admin/users/{user_id}/ban` automatically enqueues `ai_memory_requests(action="ban_purge")` for all active AI agent bots and emits WS `ai_memory_purge`.

---

## 9. Client Deep-Link URI Grammar (`campfire://join`)

Clients and invite generators use the following canonical deep-link grammar to prefill server host and optional invite codes without transmitting secrets in HTTP logs:

```text
campfire-join-uri = "campfire://join/" host [ ":" port ] [ "/" invite-code ]
host              = reg-name / IPv4address / "[" IPv6address "]"
port              = 1*5DIGIT  ; range 1..65535
invite-code       = 1*128( ALPHA / DIGIT / "-" / "_" )
```

* Examples:
  * `campfire://join/chat.example.org`
  * `campfire://join/chat.example.org:8443`
  * `campfire://join/chat.example.org:8443/AB12-CD34-EF56`
* Clients MUST strip query strings/fragments if absent from grammar, validate host/port strictly before dialing, and always negotiate TLS 1.3 (`X25519MLKEM768`) with TOFU pinning of `server_sig_fingerprint_sha384`.
* Account claim and password reset links follow analogous formats: `campfire://claim/<home_domain>/<claim_token>` and `campfire://reset-password/<home_domain>/<reset_token>`.

---

## 10. Phase 8 Post-Quantum Trusted-Server Federation (`federation_v1`)

Federation is **safe default-deny**: although `server_settings.federation_enabled` defaults to `true` (flipping to `false` acts as a global kill-switch), servers ship with **zero peered servers**, `dm_federation_policy = "peered_only"`, and all channels set to `federation_access = "local_only"`.

### 10.1 Discovery (`GET /.well-known/campfire-server`)

Proxied via Caddy (`@api_paths` includes `/.well-known/campfire-server`). Returns:

```json
{
  "domain": "alpha.example",
  "api_base_url": "https://alpha.example",
  "api_version": "v1",
  "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
  "server_sig_fingerprint_sha384": "<96-char hex SHA-384>",
  "federation_enabled": true
}
```

Peers verify `GET /api/v1/info` returns a matching `pqc_suite_version`, valid 1984-byte `Ed25519 + ML-DSA-65` `server_sig_public_key`, and matching SHA-384 fingerprint.

### 10.2 Domain-Separation & Deterministic DM Constants

| Constant | Value |
| --- | --- |
| `FED_S2S_SIG_DOMAIN` | `b"campfire-fed-s2s-v1|"` |
| `GUEST_PASSPORT_SIG_DOMAIN` | `b"campfire-guest-passport-v1|"` |
| `FEDERATED_DM_NAMESPACE_UUID` | `6f4e6a9c-3b2a-4c11-9d8e-7a5b2c1d0e8f` |

* **Federated 1:1 DM UUID:** `uuid5(FEDERATED_DM_NAMESPACE_UUID, f"campfire-fed-dm-v1|{h_low}|{h_high}")` where `(h_low, h_high) = sorted((handle_a.lower(), handle_b.lower()))`.
* **Federated 1:1 DM `pair_key`:** `f"fed:{sha384(f'{h_low}:{h_high}').hexdigest()[:64]}"`.
* **Shadow user `username`:** `f"fed_{sha384(canonical_handle).hexdigest()[:24]}"` (`<= 28` chars lowercase, collision-immune); `users.id` ALWAYS binds to the remote server's canonical `user_id` UUID (`409 Conflict` on collision) so `build_message_aad()` matches byte-for-byte on both servers.
* **Federated Group DMs:** Explicitly unsupported in V1 (`400 federated_group_dms_not_supported`).

### 10.3 Signed S2S Request Authentication

Every server-to-server request carries 6 headers signed with `FED_S2S_SIG_DOMAIN`:

* `X-Campfire-Origin-Domain`, `X-Campfire-Target-Domain`
* `X-Campfire-Timestamp` (Unix seconds; max skew `±300s`)
* `X-Campfire-Nonce` (atomic replay protection via `federation_replay_nonces`)
* `X-Campfire-Key-Id` (96-char hex SHA-384 of origin server key)
* `X-Campfire-Signature` (base64 of 3373-byte Hybrid `Ed25519 + ML-DSA-65` signature)

Canonical signing string:
`f"{METHOD}|{path_with_query}|{origin_domain}|{target_domain}|{timestamp}|{nonce}|{sha384_hex(raw_body)}"`.

Outbound HTTP uses DNS-pinned `httpcore` transport with `follow_redirects=False`, timeout `<= 10s`, response cap `<= 2 MiB`, blocking loopback/private/CGNAT/link-local/metadata/obfuscated IPs unless explicitly listed in `CAMPFIRE_FEDERATION_ALLOWLIST`.

### 10.4 Compact PQ Guest Passports (`cfp1.<hdr>.<payload>.<sig>`)

* Header: `{"alg": "Ed25519+ML-DSA-65", "typ": "cf-passport+jwt", "kid": "<server_sig_fp_sha384>"}`
* Payload: `iss`, `aud`, `sub`, `username`, `handle`, `display_name`, `device_id`, `ik_sig_pub`, `dk_kem_pub`, `device_self_sig`, `fingerprint_sha384`, `iat`, `exp` (`exp - iat <= 300`), `jti` (single-use), optional `channel_id`.
* Signing input: `f"{b64url_header}.{b64url_payload}"` with `GUEST_PASSPORT_SIG_DOMAIN`.
* Exchange via `POST /api/v1/federation/guest/exchange` verifies pinned peer key, `iss`, `aud`, `kid`, TTL, `jti` (`<= 128` chars) replay, and `device_self_sig`, issuing a **non-refreshable** 1-hour `role="guest"` session (`is_remote=true`). `GuestExchangeResponse` includes the host peer's `allow_stream_broadcast: bool` flag. If the passport carries `channel_id`, the session is strictly scoped to that channel.

### 10.5 Default-Deny Channel Access & Zero-History E2EE Floor

A guest can see/enter a channel **only** if ALL hold:
1. `federation_enabled == true`
2. `channel.type != "dm"` and `channel.is_private == false`
3. `channel.federation_access != "local_only"`
4. Home peer `status == "peered"`
5. If `federated_allowlist`, `(channel.id, peer_domain)` is in `channel_federation_peers`
6. Channel type allowed (`text` -> `peer.allow_text_channels`, `campfire`/`video` -> `peer.allow_campfires`)

On `POST /api/v1/channels/{id}/guest/enter`:
* Computes `min_epoch = current_key_epoch + 1` if ANY messages exist in `current_key_epoch`, else `current_key_epoch` under a channel row lock, and atomically enforces `peer.max_concurrent_guests`.
* When `cek_rotation_required` is `true`, WebSocket channel delivery is deferred until `POST /api/v1/channels/{id}/envelopes` stores envelopes for `epoch >= min_epoch`.
* After committing new non-DM envelopes or federated DM envelopes, the server emits WebSocket event `cek_envelope_available` (`{"channel_id": "<uuid>", "epoch": <int>}`) directly to recipients (and immediately grants WS access to waiting guests whose `min_epoch <= epoch`).
* Guests can NEVER read messages, download attachments, react, or fetch/receive CEK envelopes below `min_epoch`.
* Leaving, kicking, banning, narrowing `federation_access`, disabling federation, or suspending a peer deletes grants + guest envelopes, evicts LiveKit, disconnects guest WS sockets (`4403`), sets `cek_rotation_pending = true`, and emits `cek_rotation_required`.

### 10.6 Endpoints Summary

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /.well-known/campfire-server` | Public | Federation discovery & PQ key fingerprint. |
| `GET /api/v1/federation/users/{username}/keys` | S2S signed | Remote user profile & active PQ device keys. |
| `GET /api/v1/federation/users/{username}/avatar` | S2S signed | Remote user avatar proxy fetch. |
| `POST /api/v1/federation/friend-requests` | S2S signed | Receive cross-server friend request / accept / remove. |
| `POST /api/v1/federation/dm/deliver` | S2S signed | Store-and-forward delivery of encrypted 1:1 DM messages & CEK envelopes. |
| `GET /api/v1/federation/peers` | Local human | List active peered servers. |
| `POST /api/v1/federation/passports` | Local human | Mint short-lived `cfp1.*` PQ Guest Passport (`<= 300s`). |
| `POST /api/v1/federation/guest/exchange` | Passport | Exchange passport for non-refreshable guest JWT (`1h`). |
| `POST /api/v1/channels/{id}/guest/enter` | Guest | Acquire zero-history `FederatedGuestGrant`, emit `guest_entered` (+ `cek_rotation_required`). |
| `POST /api/v1/channels/{id}/guest/leave` | Guest | Revoke grant & envelopes, emit `guest_left` + `cek_rotation_required`. |
| `GET/PATCH /api/v1/admin/federation/settings` | `owner`, `admin` | Toggle `federation_enabled` & `dm_federation_policy`. |
| `GET/POST /api/v1/admin/federation/peers` | `owner`, `admin` | List or discover+pin a peer server. |
| `PATCH/DELETE /api/v1/admin/federation/peers/{domain}` | `owner`, `admin` | Update capabilities/caps or remove peer. |
| `POST /api/v1/admin/federation/peers/{domain}/suspend` / `unsuspend` | `owner`, `admin` | One-click peer suspension & eviction / reactivation. |
| `GET /api/v1/admin/federation/domain-rules` / `PUT/DELETE .../domain-rules/{domain}` | `owner`, `admin` | Domain allow/block rules (encrypted reason at rest). |
| `GET/PUT /api/v1/admin/channels/{id}/federation-peers` | `owner`, `admin` | Manage `federated_allowlist` peer domains per channel. |
| `POST/DELETE /api/v1/admin/federation/guests/{handle}/ban` | `owner`, `admin` | Ban or unban a remote guest handle. |
| `GET /api/v1/admin/federation/outbox` / `POST .../outbox/retry` | `owner`, `admin` | Inspect and retry pending/failed store-and-forward S2S deliveries. |

---

## 11. Phase 9 "The Campsite" Discovery Graph & Opt-In Nexus (`discovery_v1`)

Discovery, peer gossip, public Nexus listing, and anonymous telemetry are **strictly double opt-in and default-off** (`nexus_list_publicly = false`, `discovery_gossip_enabled = false`, `telemetry_opt_in = false`, and `channels.is_listed = false`).

### 11.1 Unified PQ-Signed Server Card

* **Domain-separation label:** `SERVER_CARD_SIG_DOMAIN = b"campfire-server-card-v1|"`
* **Canonical signing bytes:** `canonical_json_compact(card).encode("utf-8")` = `json.dumps(card, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode("utf-8")`
* **Envelope shape:**
  ```json
  {
    "card": {
      "schema_version": 1,
      "domain": "alpha.example",
      "api_base_url": "https://alpha.example",
      "community_name": "Alpha Campfire",
      "description": "Cozy late-night retro chats.",
      "tags": ["cozy", "retro-gaming"],
      "public_link": "https://alpha.example/welcome",
      "require_invite": true,
      "server_sig_public_key": "<base64 of 1984-byte Ed25519||ML-DSA-65 public key>",
      "server_sig_fingerprint_sha384": "<96-char lowercase hex SHA-384>",
      "listed_rooms": [
        {
          "channel_id": "<uuid>",
          "name": "hearth",
          "type": "campfire",
          "scene_id": "retro_forest_camp_2d_v1",
          "theme_tag": "forest",
          "federation_access": "federated_public",
          "occupant_count": 2,
          "max_occupants": 16
        }
      ],
      "linked_portals": ["beta.example"],
      "issued_at": "2026-12-26T21:00:00Z",
      "expires_at": "2026-12-26T22:00:00Z"
    },
    "signature": "<base64 of 3373-byte Hybrid Ed25519+ML-DSA-65 signature>"
  }
  ```

**Strict Verification Rules:**
1. `schema_version == 1`.
2. `domain` is a valid lowercase hostname.
3. `api_base_url` host matches `domain` and contains no query string (`?`); `https://` is required unless host is explicitly allowlisted in `CAMPFIRE_FEDERATION_ALLOWLIST`.
4. `community_name` `1..120` chars, `description` `0..500` chars, `tags` `<= 12` matching `^[a-z0-9-]{1,24}$`, `public_link` `null` or `https://` `<= 512` chars.
5. `issued_at <= now + 300s`, `expires_at > now`, and `0 < (expires_at - issued_at) <= 86400` (default `3600`).
6. `server_sig_public_key` decodes to exact `1984` bytes and `SHA-384(pub).hex()` matches `server_sig_fingerprint_sha384` in constant time.
7. Hybrid `Ed25519 + ML-DSA-65` signature verifies over `SERVER_CARD_SIG_DOMAIN || canonical_json_compact(card).encode("utf-8")`.
8. `listed_rooms` (`<= 32`) NEVER include private, `dm`, or `local_only` channels (enforced both by DB `CheckConstraint` and SQL predicates). Zero E2EE content and zero user identities ever appear on cards. `linked_portals` (`<= 64`) list active `'peered'` lowercase domains.

### 11.2 1–2 Hop Decentralized Gossip

* Servers with `federation_enabled = true` and `discovery_gossip_enabled = true` fetch `GET /api/v1/federation/card` (hop 1) and signed S2S `GET /api/v1/federation/directory` (hop 2) from active `'peered'` peers using the SSRF-hardened DNS-pinned transport.
* Every card is verified locally before upserting into `federation_directory_cards`. Blocked (`federated_domain_rules.rule = 'block'`), suspended, expired, self, tampered, and `hop_distance > 2` cards are rejected.
* Cache bounds: max `128` cached cards, max `24` hop-2 cards inspected and cached per `source_peer_domain`, payload cap `<= 512 KiB`. When total cached cards exceed `128`, eviction removes the oldest hop-2 cards from the most over-represented `source_peer_domain` first (falling back to oldest hop-1 cards only if hop-1 cards alone exceed `128`) so a single peer cannot eclipse legitimate hop-2 entries.

### 11.3 Opt-In Central Nexus Check-In, Directory, Ownership Verification & Self-Unlist

* `nexus_url` MUST NOT contain a query string (including a trailing `?`) before appending `/api/v1/nexus/checkin` or `/api/v1/nexus/telemetry`.
* When `nexus_list_publicly = true` (and `federation_enabled = true`) and `nexus_url` is configured, the server posts `{ "card": ..., "signature": ..., "admin_contact"?: "..." }` to `POST <nexus_url>/api/v1/nexus/checkin`.
  * `admin_contact` is stored encrypted at rest in `server_settings.nexus_admin_contact_enc` (`AES-256-GCM` with `HKDF-SHA384(CAMPFIRE_SECRET_KEY)`, purpose `"nexus_admin_contact"`, rotated by `rotate_server_secret_key()`), never returned on any public or admin API endpoint (`has_nexus_admin_contact: bool` only).
  * The Nexus verifies domain ownership by fetching `GET {api_base_url}/api/v1/info` and matching `home_domain`, `federation_enabled == true`, and `server_sig_public_key` (and optionally checking `/.well-known/campfire-server` / `/api/v1/federation/card` fingerprint consistency) before publishing the listing.
  * `CheckinResponse` includes `expires_at` (ISO-8601 UTC string indicating when the published listing expires if not refreshed).
* **Public Nexus Directory (`GET /api/v1/nexus/directory`):** returns the verified active listing snapshot with:
  ```json
  {
    "generated_at": "2026-12-26T21:15:00Z",
    "cards": [
      { "card": { "...": "..." }, "signature": "<base64>" }
    ],
    "edges": [
      { "source": "alpha.example", "target": "beta.example" }
    ],
    "total": 1
  }
  ```
  where `generated_at` is an ISO-8601 UTC timestamp, `edges` contains `{ "source", "target" }` portal links between listed domains, `cards` contains verified non-expired card envelopes, and `total` is the total count of active listings.
* **Self-Unlist & Signed Removal (`DELETE /api/v1/nexus/listings/{domain}`):**
  * Setting `nexus_list_publicly = false` immediately makes `GET /api/v1/federation/card` return `404 card_not_listed` and halts check-ins so listings expire naturally.
  * A server may also actively remove its listing via `DELETE /api/v1/nexus/listings/{domain}`, signed with the server's Hybrid `Ed25519 + ML-DSA-65` key using the dedicated domain separator `b"campfire-nexus-unlist-v1|"`. Subsequent check-ins for a delisted domain return `403 domain_delisted` while a delist tombstone is active.

### 11.4 Zero-PII Anonymous Telemetry (Independent Opt-In)

* Sent **only** when `telemetry_opt_in = true` and `nexus_url` is configured (completely independent from `nexus_list_publicly`) to `POST <nexus_url>/api/v1/nexus/telemetry`:
  ```json
  {
    "schema_version": 1,
    "install_hash": "<first 32 hex chars of SHA-384(server_sig_public_key + b'campfire-telemetry-v1')>",
    "server_version": "0.1.0",
    "os_name": "linux",
    "arch": "x86_64",
    "active_campfire_rooms": 2,
    "occupancy_bucket": "1-5",
    "feature_flags": ["federation_enabled", "require_invite"]
  }
  ```
* `occupancy_bucket` is one of `"0"`, `"1-5"`, `"6-15"`, `"16-50"`, `"51+"`. Contains **zero** IPs, domains, URLs, usernames, channel names, or secrets.

### 11.5 Endpoints Summary

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /api/v1/federation/card` | Public (rate-limited) | Return PQ-signed Server Card, or `404 card_not_listed` when `federation_enabled == false` OR both `nexus_list_publicly` and `discovery_gossip_enabled` are `false`. |
| `GET /api/v1/federation/directory` | Local non-guest Bearer or S2S signed | Return `{ local_card, cards: [{ hop_distance, card, signature }] }` excluding expired/blocked/suspended. |
| `GET /api/v1/admin/discovery/settings` | `owner`, `admin` | Read discovery, gossip, Nexus & telemetry settings (never plaintext `nexus_admin_contact`). |
| `PATCH /api/v1/admin/discovery/settings` | `owner`, `admin` | Update settings (SSRF-validates `nexus_url` with no query string, validates tags & `https://` link, encrypts contact). |
| `POST /api/v1/admin/discovery/gossip/sync` | `owner`, `admin` | Trigger immediate 1–2 hop peer directory gossip sync. |
| `POST /api/v1/admin/discovery/nexus/checkin` | `owner`, `admin` | Trigger immediate opt-in Nexus check-in and/or anonymous telemetry ping. |
| `GET /api/v1/nexus/directory` | Public (Nexus service) | Return `{ generated_at, cards, edges: [{ source, target }], total }` of active verified listings. |
| `POST /api/v1/nexus/checkin` | Signed Server Card (Nexus service) | Verify ownership via `GET {api_base_url}/api/v1/info` and publish listing; returns `CheckinResponse` including ISO-8601 UTC `expires_at` (or `403 domain_delisted` on tombstone). |
| `DELETE /api/v1/nexus/listings/{domain}` | Hybrid PQ sig `b"campfire-nexus-unlist-v1\|"` (Nexus service) | Immediately unlist a domain and record a delist tombstone (`403 domain_delisted`). |

---

## 12. Phase 9.1 Pagination, Guest-Scope & Operational Hardening Clarifications

All Phase 9.1 wire additions are backwards-compatible with existing Phase 1–9 clients.

### 12.1 Backwards-Compatible Cursor Pagination & Conditional Caching
* **`GET /api/v1/channels/{channel_id}/keys`:**
  * When `paginated=false` (default), returns a plain JSON array of device key objects.
  * When `paginated=true`, accepts `limit` (`1..200`, default `200`) and `after_device_id` (`UUID`, ordered by `device_id`) and returns `{ "items": [...], "has_more": bool, "next_cursor": "<uuid>" | null }`.
  * Emits an `ETag` header computed over the page's device rows **plus** `has_more` and `next_cursor`, and honors RFC 9110 `If-None-Match` (exact/weak tags, comma-separated lists, and `*`) with `304 Not Modified`.
* **`GET /api/v1/users`** (blocked for bots via `ensure_not_bot`) and **`GET /api/v1/channels/{channel_id}/members`:**
  * Exclude remote shadow users (`is_remote = true`).
  * Return plain JSON arrays when `paginated=false` (default); accept `paginated=true`, `limit` (`1..200`, default `200`), and `after_id` (`UUID`) to return `{ "items": [...], "has_more": bool, "next_cursor": "<uuid>" | null }`.
* **`GET /api/v1/envelopes/me`:** Accepts optional `limit` (`1..1000`, default `500`), returning a plain JSON array of `EnvelopePublic` objects.
* **`POST /api/v1/channels/{channel_id}/envelopes`:** Rate limit raised to `120/minute` so chunked `<= 200`-device `CEK` rotations succeed without mid-epoch `429` stalls.

### 12.2 Federated Guest Scope, Zero-History WS & Expiry Reaper
* **JWT `gch` (`scoped_channel_id`) Claim:** Guest access tokens issued from a channel-scoped Guest Passport embed `gch: "<channel_uuid>"` so channel scope survives server restarts. Enforced with `403 passport_channel_scope_mismatch` across `GET /channels`, `GET /channels/{id}`, `GET /channels/{id}/keys`, `ensure_channel_access()` on all channel sub-endpoints (`/messages`, `/envelopes/me`, `/reactions`, `/attachments`, `/rooms/*`, `/jukebox/*`, `/read-states`, `/polls/*`, `/avatars/*`, `/bots/*`), and guest list filters.
* **WS `min_epoch` Deferral & Presence Ignore:** On WebSocket authentication and `reauth`, guest channel subscriptions join `Channel` and include only channels where `Channel.current_key_epoch >= FederatedGuestGrant.min_epoch`. Guest-originated WS `presence` frames are ignored.
* **60s Expired Grant Reaper:** A background lifespan loop evicts expired `FederatedGuestGrant` holders from LiveKit rooms, purges their `ChannelKeyEnvelope` rows, broadcasts `cek_rotation_required`, and cleans `ws_hub._guest_users` once no active grants remain.
* **Jukebox Isolation:** Global (`channel_id IS NULL`) jukebox tracks are hidden from federated guests on list and download routes.

### 12.3 Service Protection & Validation Guards
* **Argon2id Queue Backpressure:** Server-side `Argon2id` hashing runs on an isolated 2-worker executor with bounded in-flight queueing (`8` slots), returning `503 Service Unavailable` with `Retry-After: 2` under burst load without blocking `ML-DSA-65`/`Ed25519` verification.
* **Bot Access & Custom Room Guards:** `GET /api/v1/federation/directory` rejects bot tokens (`ensure_not_bot`). Custom room manifest uploads verify `manifest["scene_id"] == payload.scene_id` (when present) before PQ signature verification.
* **Web / Edge CSP:** `Caddyfile` and `Caddyfile.dev` serve `connect-src 'self' https: wss:` and `frame-ancestors 'none'` on `/` so cross-origin Phase 8 Portals and Phase 9 Nexus relays are permitted by browsers.

---

## 13. Phase 9.8 — DM Calling, Federated DM Attachments & `campfire-p2p-file-v1`

New server capabilities advertised in `GET /api/v1/info`:
* `"dm_calling_v1"`
* `"federated_dm_attachments_v1"`
* `"p2p_file_transfer_v1"`

### 13.1 DM Calling (1:1 Local, Group DM & Federated 1:1)

All `/api/v1/dms/{dm_id}/call/*` endpoints require non-bot, non-guest local users who are active `DmParticipant` members (zero admin override) and not blocked (`ensure_dm_not_blocked` for 1:1 DMs).

| Method & Path | Request | Response / Behavior |
| --- | --- | --- |
| `GET /api/v1/dms/{dm_id}/call` | — | `DmCallStatePublic \| null` |
| `POST /api/v1/dms/{dm_id}/call/ring` | `{ call_type: "audio" \| "video" }` | `409` if already ringing/active. Creates in-memory `DmCall` (`ring_timeout` default `40s`, clamped `15..60s`). On federated 1:1 DM, verifies `federation_enabled`, `check_dm_domain_allowed`, active `peered` status, upserts `FederatedGuestGrant(remote_peer.id, dm_id)` (`min_epoch = max(existing_min_epoch, current_key_epoch)`, TTL `3600s`), and sends PQ-signed S2S `POST /api/v1/federation/dm/call/signal` (`action="ring"`). Rolls back call & grant and returns `502` on S2S failure. Emits WS `dm_call_ring`. |
| `POST /api/v1/dms/{dm_id}/call/accept` | `{ call_id: UUID }` | Rejects expired ringing calls (`404`). Promotes caller to `accepted_user_ids` / `status="active"` (setting a `4h` `remote_active_expires_at` lease on federated calls so a dead host cannot wedge the DM forever). On remote-hosted federated call, verifies active device key, relays S2S `action="accept"` (rolling back local accept state on `404`/`409`/`5xx`/transport error instead of wedging `status="active"`), mints scoped `cfp1` Guest Passport (`aud=host_domain`, `channel_id=dm_id`, TTL `300s`), and returns `{ call, federated_join: { host_domain, host_api_base_url, passport, dm_id } }`. Emits WS `dm_call_accept`. |
| `POST /api/v1/dms/{dm_id}/call/decline` | `{ call_id: UUID, reason?: str }` | Requires caller in `ringing_user_ids \| accepted_user_ids` (`403` otherwise). Emits WS `dm_call_decline`. Ends call on 1:1 DM or when `< 2` remain (evicts LiveKit + `room_state`, revokes DM `FederatedGuestGrant`, emits `dm_call_end` with `reason="declined"`). Relays S2S `action="decline"` if federated. |
| `POST /api/v1/dms/{dm_id}/call/end` | `{ call_id?: UUID }` | Requires caller in `ringing_user_ids \| accepted_user_ids` (`403` otherwise). Ends call on 1:1 DM, initiator cancel while ringing, or `< 2` remaining (evicts LiveKit + `room_state`, revokes DM `FederatedGuestGrant`, emits `dm_call_end`, relays S2S `action="end"`). In Group DM with `>= 2` remaining, removes only caller and emits `dm_call_end` with `ended: false`. |

**Room Join / Stream Guard Lifted for Active Calls:**
* `POST /api/v1/channels/{dm_id}/join` returns **`400`** when NO ringing or active call exists on `dm_id`.
* When a ringing or active call exists, invited `DmParticipant`s (including remote guests with active `FederatedGuestGrant` for `dm_id` and matching JWT `gch` claim) receive a 10-minute LiveKit JWT (`max_participants = 2` for 1:1 DM, `min(max_occupants, 16)` for Group DM). **Note:** 1:1 federated DM calls intentionally bypass peer-level `max_concurrent_guests` and `allow_stream_broadcast` caps for 1:1 usability; channel-level peering, active `FederatedGuestGrant`, and block checks remain strictly enforced.
* When a ringing invitee calls `/join`, the server auto-promotes them to `accepted_user_ids`, emits WS `dm_call_accept`, and relays S2S `action="accept"` if federated (rolling back on remote-hosted failure).
* `POST /api/v1/channels/{dm_id}/streams/start` and `/streams/stop` require an active/ringing `DmCall` when `channel.type == "dm"` (`400` otherwise). `/seats/*` and `/toast` remain strictly `campfire`-only (`422`).
* Background reaper runs every `5s`, expiring stale ringing calls (`dm_call_timeout` + `dm_call_end`, `reason="timeout"`, S2S `action="timeout"`) and expired federated active call leases (`remote_active_expires_at`, default `4h`, `dm_call_end`, `reason="lease_expired"`, S2S `action="end"`), revoking grants and evicting LiveKit.
* `block_user()` unconditionally revokes `FederatedGuestGrant` rows on all shared 1:1 DMs regardless of active call state, terminates any active/ringing 1:1 DM call, evicts LiveKit, marks `cek_rotation_pending=true`, emits `cek_rotation_required` **only to the blocker**, emits `dm_call_end` (`reason="blocked"`) to the blocker and generic `reason="ended"` (no `actor_id`) to the blocked target / S2S peer.
* `remove_group_dm_member()` evicts the removed member from any active/ringing Group DM call + LiveKit. If `< 2` remain, ends the call with `reason="member_removed"`; otherwise emits `dm_call_end` (`ended: true`) to the removed user and `dm_call_end` (`ended: false`, `reason="member_removed"`) to all remaining participants so active caller lists stay accurate.
* When DM `room_state` occupant count drops to `0` on `/leave` or LiveKit `participant_left` webhook while `status != "ringing"`, the call auto-closes with `dm_call_end` (`reason="empty"`).
* **S2S Call Signal Origin Pinning:** On `POST /api/v1/federation/dm/call/signal`, `action="ring"` MUST have `host_domain == verified.origin_domain` (`403` otherwise); `host_api_base_url` is pinned to the verified `FederatedPeer.base_url` (or validated against `verified.origin_domain` with no userinfo/query/fragment). Non-ring signals (`accept`/`decline`/`end`/`timeout`) MUST have `host_domain` equal to `verified.origin_domain` or the local domain (`403` otherwise). Terminal signals (`decline`/`end`/`timeout`) match `expected_call_id` so stale signals never kill a newer call or revoke its guest grant.

**WebSocket Events:**
* `dm_call_ring`, `dm_call_accept`, `dm_call_decline`, `dm_call_end`, `dm_call_timeout` (all carry `DmCallStatePublic` fields plus `actor_id`/`reason`/`ended` where applicable).
* `dm_p2p_signal` (ephemeral, never stored in DB).

### 13.2 Federated DM Encrypted Attachments

* **Zero-Plaintext Metadata:** Outbox payloads to `POST /api/v1/federation/dm/deliver` carry an optional `attachments` list (max 10 items) containing strictly `{ "attachment_id": "<uuid>", "ciphertext_byte_size": int, "has_preview": bool }` (`has_preview` MUST be a JSON boolean, not a coerced string) — **never** filenames, MIME types, or file keys. Concurrent duplicate `msg_id` inserts resolve cleanly to `{ "ok": true, "duplicate": true, "id": "<uuid>" }`.
* **Non-Transitive Reference Rows:** Recipient server stores local `Attachment` rows with `storage_uuid_path=""`, `origin_domain=from_domain`, `origin_has_preview=has_preview`.
* **Blinded Streaming S2S Proxy Download:**
  * `GET /api/v1/federation/dm/{dm_id}/attachments/{attachment_id}` and `/preview`: PQ-signed S2S endpoints serving origin-hosted opaque `.enc` / `.preview.enc` blobs (`origin_domain IS NULL` and `message_id IS NOT NULL` enforced to prevent transitive re-proxying, `nosniff`, `CSP: default-src 'none'`).
  * `GET /api/v1/attachments/{attachment_id}` and `/preview`: when `origin_domain IS NOT NULL`, recipient server verifies `message_id IS NOT NULL`, `DmParticipant`, `ensure_dm_not_blocked`, `federation_enabled`, `check_dm_domain_allowed`, and **streams** the opaque ciphertext via `signed_s2s_stream` (`StreamingResponse`, up to `60 MiB` for attachments and `2 MiB` for previews — leaving the default `2 MiB` cap for JSON S2S calls unchanged) without buffering full blobs in RAM or leaking the recipient's IP to the origin server.

### 13.3 Normative `campfire-p2p-file-v1` Wire Spec

Cross-language canonical test vectors: **`campfire-sdk/vectors/p2p_file_v1_vectors.json`** (suite `mlkem768-mldsa65-aes256gcm-v1`).

* **Key Derivation (`derive_p2p_signal_key`):**
  * `signal_key = HKDF-SHA384(ikm=CEK (32 B), salt=b"", info=b"campfire-p2p-signal-v1|" + lower(dm_id) + b"|" + str(epoch).encode("ascii"), length=32)`
  * `epoch` MUST be an integer `>= 1`; `dm_id` MUST be non-empty lowercase UTF-8 with no `|`.
* **Domain Separation & Signal AAD (`build_p2p_signal_aad`):**
  * `P2P_SIG_DOMAIN = b"campfire-p2p-sig-v1|"`
  * `aad = b"campfire-p2p-signal-v1|" + lower(dm_id) + b"|" + lower(transfer_id) + b"|" + lower(sender_user_id) + b"|" + str(epoch).encode("ascii")`
  * `ciphertext = AES-256-GCM-Encrypt(key=signal_key, nonce=nonce (12 B), plaintext, aad=aad)` (output length `16..32768 B`, tag `16 B`).
  * Hybrid `Ed25519 + ML-DSA-65` `sender_sig` (`3373 B`) signs `aad + b"|" + nonce (12 B) + ciphertext` under `P2P_SIG_DOMAIN`. Receivers MUST fail-closed verify `sender_sig` **before** attempting decryption.
* **Binary DataChannel Chunk Framing (`CFP2`):**
  * Default chunk size: `65536` bytes (`64 KiB`).
  * Flag constants: `P2P_FLAG_DATA = 0`, `P2P_FLAG_FINAL = 1`.
  * **Frame layout:**
    * Bytes `0..3`: ASCII magic `b"CFP2"` (`4 B`)
    * Byte `4`: `flags` (`uint8`, strictly `0` or `1`)
    * Bytes `5..12`: `chunk_index` (`uint64` big-endian, strict monotonic `0, 1, 2, ...`)
    * Bytes `13..24`: `nonce` (`12 B` AES-256-GCM IV)
    * Bytes `25..end`: `ciphertext || tag` (`AES-256-GCM`, `>= 16 B` tag)
    * Total fixed header length: `13` bytes (`4 + 1 + 8`); minimum valid frame length: `13 + 12 + 16 = 41` bytes.
  * **Chunk AAD (`build_p2p_chunk_aad`):**
    * `chunk_aad = b"campfire-p2p-chunk-v1|" + lower(transfer_id) + b"|" + str(flags).encode("ascii") + b"|" + str(chunk_index).encode("ascii")`
  * Ciphertext is encrypted under the per-transfer 256-bit `file_key` carried inside the E2EE `P2pFileOffer`. Receivers enforce strict monotonic `chunk_index`, reject duplicate/out-of-order/truncated frames, verify full-stream `SHA-384` against `offer.sha384` after `P2P_FLAG_FINAL`, and zeroize `file_key` on completion or abort.
* **Encrypted `P2pFileOffer` JSON Schema (carried inside `signal_type="offer"` plaintext):**
  ```json
  {
    "transfer_id": "<UUID lowercase, non-empty, no '|'>",
    "filename": "<string, encrypted end-to-end; never seen by server>",
    "size_bytes": 123,
    "sha384": "<96 lowercase hex chars>",
    "file_key_b64": "<base64 32 B AES-256-GCM per-transfer key>",
    "mime": "application/octet-stream",
    "chunk_size": 65536
  }
  ```
  `size_bytes` MUST be an integer `>= 0`; `chunk_size` MUST be an integer `>= 1` (default `65536`); `mime` defaults to `"application/octet-stream"`.
* **Signaling Relay (`POST /api/v1/dms/{dm_id}/p2p-signal`, rate limit `120/min/user`):**
  * Accepts `transfer_id`, `target_user_id`, optional `target_device_id`, `signal_type` (`"offer" | "accept" | "decline" | "cancel" | "sdp_offer" | "sdp_answer" | "ice_candidate"`), `epoch >= 1`, `sender_device_id`, `nonce`, `ciphertext`, `sender_sig`.
  * Enforces both users are `DmParticipant`s of `dm_id`, have an **`accepted` friendship**, and are **not blocked** (`403` otherwise).
  * Ephemeral only — **never persisted to DB**.
  * Delivered locally via WS `dm_p2p_signal` (optionally scoped to `target_device_id`). For remote peers, forwarded via PQ-signed S2S `POST /api/v1/federation/dm/p2p/signal` where the target server re-verifies S2S auth, accepted friendship, and Hybrid PQ `sender_sig`.
* **Optional ICE Configuration (`GET /api/v1/p2p/ice-servers`):**
  * Auth required (non-bot, non-guest). Returns `{ "ice_servers": [] }` by default (zero third-party STUN leaks when `CAMPFIRE_P2P_STUN_URLS` and `CAMPFIRE_P2P_TURN_URLS` are empty).
  * When `CAMPFIRE_P2P_TURN_URLS` and `CAMPFIRE_P2P_TURN_SECRET` are configured, returns coturn REST HMAC-SHA1 time-limited credentials (`username = "<unix_exp>:<user_id>"`, `credential = base64(HMAC-SHA1(secret, username))`, TTL `CAMPFIRE_P2P_TURN_TTL_SECONDS`).

### 13.4 New S2S Endpoints Summary

| Method & Path | Auth | Purpose |
| --- | --- | --- |
| `GET /api/v1/federation/dm/{dm_id}/attachments/{attachment_id}` | S2S signed | Stream origin-hosted opaque `.enc` DM attachment blob (non-transitive). |
| `GET /api/v1/federation/dm/{dm_id}/attachments/{attachment_id}/preview` | S2S signed | Stream origin-hosted opaque `.preview.enc` DM attachment preview. |
| `POST /api/v1/federation/dm/call/signal` | S2S signed | Relay federated 1:1 DM call signals (`ring`, `accept`, `decline`, `end`, `timeout`). |
| `POST /api/v1/federation/dm/p2p/signal` | S2S signed | Relay ephemeral PQ-signed `campfire-p2p-file-v1` signaling frame (friends only). |
| `POST /api/v1/federation/guest/exchange` | Guest Passport `cfp1` | Extended to issue `gch = dm_id` scoped guest JWT for an active federated DM call with active `FederatedGuestGrant`. |

---

## 14. Phase 10 — "The Living Hearth" (v0.13)

### 14.1 Discovery Capabilities (`GET /api/v1/info`)

Phase 10 appends the following capability strings to `capabilities`:
* `hearth_rituals` — Hearth Sparks, `campfire_lit` thresholds, and `/api/v1/hearth/status`.
* `webpush_wakeup` — Zero-metadata RFC 8291/8292 WebPush & UnifiedPush wakeup engine.
* `hearth_traces` — Expiring E2EE surface-pinned Traces and coarse decayed `ember_warmth`.
* `archive_import` — Read-only archived channels (`is_archived`) and `import-batch`.
* `sidecar_bridges` — Opt-in external bridge bot configs and `active_bridges` channel badges.

### 14.2 Wave 1: Scoped Presence (`subscribe_channel`) & O(1) Seq Unreads

* **WebSocket Control Frame:** Clients send `{"type":"subscribe_channel","channel_id":"<uuid>|null"}` to bind their connection to a single actively viewed channel (or `null` to unsubscribe). Server verifies channel access (`ChannelMember` for private channels, `DmParticipant` for DMs where `DmThread.id == channels.id`, `BotChannelGrant` for bots, active `FederatedGuestGrant` for guests) and responds with `{"type":"subscribed","channel_id":"<uuid>|null"}` or `{"type":"error","code":"forbidden"}`.
* **Scoped `presence_update` Fanout:** Broadcast strictly to accepted friends, DM/private-channel peers, active room co-occupants, and users subscribed to the same channel (excluding blocked peers, bots, and guests outside shared active rooms). Removing a private-channel member, DM participant, or revoking a guest/bot grant immediately clears any stale subscription.
* **O(1) Unreads:** Channels maintain monotonic message `seq` counters; read states compare `last_read_seq` against the channel's head sequence rather than running full-table `COUNT(*)` scans.

### 14.3 Wave 2: Hearth Sparks & Zero-Metadata Push Wakeups

* **Hearth Status & Sparks:**
  * `GET /api/v1/hearth/status` returns active non-expired `sparks`, `lit_channels` (`occupant_count >= 2` with coarse `ember_warmth` and `ember_tier`), and `server_time`.
  * `POST /api/v1/sparks` (rate-limited `10/min/user`, non-bot, non-guest) replaces the caller's active Spark (`eta_minutes` `0..120`, `ttl_minutes` `5..180`). Rejects DM channels (`422`) and archived channels (`403 channel_archived`).
  * Optional E2EE note bundle is **all-or-nothing** (`epoch`, `sender_device_id`, `note_nonce` 12 B, `note_ciphertext` `16..2048` B, `sender_sig` `3373` B). Requires `channel_id` and `epoch <= current_key_epoch`.
  * **AAD & Signature:** `build_spark_note_aad` = `b"campfire-spark-note-v1|" + lower(channel_id) + b"|" + lower(spark_id) + b"|" + lower(author_id) + b"|" + str(epoch)`. Hybrid `Ed25519 + ML-DSA-65` `sender_sig` signs `aad + b"|" + note_nonce + note_ciphertext` under `SPARK_SIG_DOMAIN = b"campfire-spark-sig-v1|"`.
  * `DELETE /api/v1/sparks/me` extinguishes the caller's Spark and emits WS `spark_extinguished`.
* **`campfire_lit` Gathering Trigger:** Cooldown `900s` per `campfire`/`video` channel (resets when occupancy drops to `0`), emitted when occupancy crosses `>= 2`.
* **Zero-Metadata WebPush / UnifiedPush:**
  * Endpoints: `GET /api/v1/push/vapid-public-key`, `GET/PUT /api/v1/push/preferences`, `GET/POST /api/v1/push/subscriptions` (max `8`/user, SSRF-validated via federation guard), `DELETE /api/v1/push/subscriptions/{sub_id}`.
  * When `device_id` is supplied on `POST /api/v1/push/subscriptions`, the server verifies it belongs to an **active, unrevoked** `user_identity_keys` row owned by the caller (`400` otherwise); if omitted, binds to `auth.device_id`.
  * **Zero-Metadata Payload Invariant:** Push relays receive ONLY opaque wakeup tickles — WebPush (RFC 8291 `aes128gcm` + RFC 8292 VAPID ES256): `{"v":1,"t":"wakeup","ts":<unix_s>,"n":"<16_hex>"}`; UnifiedPush (plain): `{"v":1,"t":"wakeup"}`.
  * Outbound deliveries run asynchronously via `schedule_push_wakeups(...)` (never stalling HTTP responses) with concurrency bounded by `asyncio.Semaphore(8)` and automatic pruning on `404`/`410`.

### 14.4 Wave 3: Async E2EE Hearth Traces & Living Ember Warmth

* **Endpoints:**
  * `GET /api/v1/channels/{channel_id}/traces` — returns active non-expired traces (excluding blocked authors) plus coarsely decayed `ember_warmth` and `ember_tier`.
  * `POST /api/v1/channels/{channel_id}/traces` (`20/min/user`, non-DM, non-bot, non-guest, rejects archived channels with `403 channel_archived`) — max `24` active traces per channel, `ttl_hours` `24..168` (default `72`).
  * `PUT /api/v1/channels/{channel_id}/traces/{trace_id}/blob` (`20/min/user`, author-only, rejects archived channels with `403 channel_archived`, Caddy body cap `6MB`) — streams raw ciphertext bytes matching `expected_blob_bytes` (`pin_image <= 5 MiB`, `audio_postcard <= 512 KiB`, `pin_note == 0`). Uses a unique temp file + atomic conditional `UPDATE ... WHERE blob_uploaded = false` (returning `409` on concurrent duplicates without clobbering the winning file) and emits WS `trace_updated` after commit.
  * `GET /api/v1/channels/{channel_id}/traces/{trace_id}/blob` — streams opaque ciphertext with `Content-Disposition: attachment; filename="blob.enc"`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`, `Cache-Control: no-store`.
  * `DELETE /api/v1/channels/{channel_id}/traces/{trace_id}` — author or staff only; unlinks blob and emits WS `trace_deleted`.
* **Quota Accounting:** `get_user_used_bytes()` includes both uploaded `ciphertext_byte_size` and pending `expected_blob_bytes` for unexpired traces (`blob_uploaded == false`).
* **Surface Validation & Case-Preservation:** `surface_id` MUST match an exact entry from the channel scene manifest's `valid_trace_ids(scene_id)` and MUST NOT contain `|`. **Case is strictly preserved** (never lowercased) in both storage and cryptographic AADs.
* **Trace AAD, Signature & Encrypted Metadata Payload:**
  * `TRACE_META_AAD_PREFIX = b"campfire-trace-meta-v1|"`
  * `meta_aad = b"campfire-trace-meta-v1|" + lower(channel_id) + b"|" + lower(trace_id) + b"|" + surface_id + b"|" + lower(author_id) + b"|" + str(epoch)`
  * `TRACE_SIG_DOMAIN = b"campfire-trace-sig-v1|"` — `sender_sig` (`3373` B) signs `meta_aad + b"|" + meta_nonce + meta_ciphertext + b"|" + str(expected_blob_bytes)`.
  * `TRACE_BLOB_AAD_PREFIX = b"campfire-trace-blob-v1|"`
  * `blob_aad = b"campfire-trace-blob-v1|" + lower(channel_id) + b"|" + lower(trace_id) + b"|" + surface_id`
  * For media traces (`pin_image`, `audio_postcard`), the client-decrypted `meta_ciphertext` JSON carries `fek_b64` (per-trace AES-256-GCM file encryption key), `blob_nonce_b64` (12 B nonce), and `blob_sha384` (**lowercase hex `SHA-384(plaintext)`**, verified after decryption).
* **Living Ember Warmth:** Decays exponentially (`half_life_hours = 6.0`) and is coarsely quantized down to `0.05` steps (`< 0.05` snaps to `0.0`, tiers: `cold`, `smoldering`, `warm`, `glowing`, `blazing`) to prevent high-precision activity timing fingerprinting. WS event `ember_warmth_updated` fires only when the quantized step changes.

### 14.5 Wave 4: Archived Read-Only Channels & Batch E2EE Imports

* **Archived Channels:** Channels expose `is_archived: bool`. Archived channels remain readable for history and key rotation but reject new live messages, Spark creation, Trace creation, and Trace blob uploads with `403 channel_archived`.
* **Batch E2EE Import (`POST /api/v1/channels/{channel_id}/messages/import-batch`, `owner`/`admin` + MFA required, `300/min/user`, non-DM, Caddy body cap `10MB`):**
  * Accepts `{ "sender_device_id": "<uuid>", "messages": [1..100 strict ciphertext-only items] }` (`extra="forbid"`).
  * Each item carries `id`, `epoch` (must match `current_key_epoch`; `409` on stale, `400` on future), optional `reply_to_id`, `message_type` (`"default"|"system"`), `nonce`, `ciphertext`, `sender_sig`, optional timezone-aware historical `created_at`, and `attachment_ids` (unique across the batch, max `10`/message).
  * Idempotent on message `id`; returns `{ "channel_id", "imported_count", "skipped_duplicate_count", "imported_ids" }`.
  * **Client-Side `archived_origin` Anti-Spoofing:** Any historical provenance metadata (e.g., `archived_origin`) travels **inside the E2EE ciphertext** and MUST only be rendered by clients when the message author holds server-verified `owner`/`admin` authority (or was imported via an admin-only historical archive channel).

### 14.6 Wave 5: Open Sidecar Bridges & Canonical `bridged_author` Anti-Spoofing

* **Bridge Bot Metadata (`bridge_bot_configs`):** Bound 1:1 to a `users(is_bot=true)` row with `network` in `('matrix','xmpp','discord','irc')` and `network_label` (`1..48` chars).
  * `PUT /api/v1/admin/bots/{bot_id}/bridge` (`owner`/`admin`): upserts bridge config and emits `channel_updated` with updated `active_bridges` on all granted channels.
  * `DELETE /api/v1/admin/bots/{bot_id}/bridge` (`owner`/`admin`): **atomically** deletes all `BotChannelGrant` rows and channel-scoped `BotCommand` rows for the bot, marks affected channels `cek_rotation_pending = true`, deletes `BridgeBotConfig`, logs `bot_bridge_removed`, emits `cek_rotation_required` (`reason="bot_removed"`, `excluded_user_id=bot.id`) and `channel_updated` (with `active_bridges` emptied) on every affected channel.
* **Channel Badge Exposure:** Channels include `active_bridges: list[BridgeBadgePublic]` (`bot_user_id`, `username`, `display_name`, `network`, `network_label`) so clients visibly indicate active sidecar bridges.
* **Canonical 4-Rule Client Anti-Spoofing for `bridged_author`:**
  Clients displaying an E2EE `bridged_author` attribution label MUST only trust and render it when ALL four rules hold:
  1. The message's verified `author_id` corresponds to a server-flagged **bot account** (`is_bot == true`).
  2. That bot is currently registered in the channel's server-authoritative `active_bridges` list.
  3. The message's Hybrid `Ed25519 + ML-DSA-65` `sender_sig` verifies against an active device key owned by that exact bridge bot.
  4. The claimed bridge network/origin in the decrypted `bridged_author` payload matches the server-authoritative `network` recorded for that bot in `active_bridges`.
  If any rule fails, clients MUST ignore `bridged_author` and display the message as authored directly by the underlying sender account.

---

## 15. Phase 11 — Cryptographic Spatial Booths & Graduated Presence Postures

### 15.1 Capabilities & Scene Manifest Schema

* `GET /api/v1/info` advertises `"crypto_booths"` and `"presence_postures"` in `capabilities`.
* Scene manifests (`audio_zones[]`) support mutually exclusive `crypto_isolated: bool` and `acoustic_only: bool` flags (default `acoustic_only=true`, `crypto_isolated=false`; setting both `true` is rejected). Only `crypto_isolated=true` zones act as valid cryptographic booths.
* Scene manifests expose optional `environment_cycle` (`default_mode`, `dusk_hour`, `midnight_hour`, `dawn_hour`, `weather_presets`) for client-side ambient lighting/weather progression.

### 15.2 Booth Cryptographic Domains & Exact Case Preservation

* **`BOOTH_KEY_AAD_PREFIX`:** `b"campfire-booth-key-v1|"`
  * `aad = BOOTH_KEY_AAD_PREFIX + lower(channel_id) + "|" + booth_id + "|" + str(booth_epoch) + "|" + lower(sender_device_id) + "|" + lower(recipient_device_id)`
  * **`booth_id` case is strictly preserved** (trimmed, never lowercased, and MUST NOT contain `|`).
* **`BOOTH_KEY_SIG_DOMAIN`:** `b"campfire-booth-key-sig-v1|"`
  * The booth leader's Hybrid `Ed25519 + ML-DSA-65` `sender_sig` (`3373` B) signs `aad + b"|" + kem_ciphertext + wrapped_booth_key`.
* **`BOOTH_MEK_INFO_PREFIX`:** `b"campfire-booth-mek-v1|"`
  * `MEK_booth = HKDF-SHA384(ikm=booth_secret, salt=b"", info=BOOTH_MEK_INFO_PREFIX + lower(channel_id) + "|" + booth_id + "|" + str(booth_epoch), len=32)` — preserving exact `booth_id` case and cryptographically isolating booth media from room-level `MEK`.

### 15.3 Booth State Arbitration & Monotonic Epochs

* `POST /api/v1/channels/{channel_id}/booths/{booth_id}/enter` (optional `{"position": [x, y, z]}` validated within `radius + 1.5m`) and `POST /api/v1/channels/{channel_id}/booths/leave` require active room membership/reservation on a `campfire` channel (plus active `FederatedGuestGrant` for guests) and reject bots (`403`) and kick-excluded users (`403`).
* Entering a booth switches atomically out of any prior booth, updates LiveKit Participant Attribute `booth_id`, increments `booth_epoch`, purges prior-epoch envelopes, and broadcasts WS `booth_state_changed`.
* **`booth_epoch` Monotonicity:** Within a server worker lifetime, `RoomStateManager` retains per-`(channel_id, booth_id)` monotonic epoch floors across `room_finished` webhooks and `prune_idle_rooms()` sweeps so a booth's epoch never resets back to `1`.
* **Automatic Exit Broadcasts:** Leaving a room, kick, admin ban, account deletion, federation grant revocation, LiveKit `participant_left`, `room_finished`, and expired-reservation pruning all remove the occupant from their booth, bump `booth_epoch`, purge in-memory envelopes, and broadcast `booth_state_changed` (`action="leave"`) to remaining room members.

### 15.4 Leader-Only Ephemeral Booth Envelope Relay

* Ephemeral PQ-wrapped `booth_secret` envelopes are held **strictly in memory** (zero plaintext or DB persistence).
* `POST /api/v1/channels/{channel_id}/booths/{booth_id}/envelopes`:
  * Requires authenticated sender matching `sender_device_id`, active booth membership, and active `FederatedGuestGrant` for guests.
  * **Leader-Only Enforcement:** `sender_user_id` MUST equal the booth's deterministic `key_leader_user_id` (`min(occupant_ids)`); non-leaders receive `403 not_booth_leader`.
  * **Anti-Overwrite & Atomicity:** Rejects overwriting an existing `(booth_epoch, recipient_device_id)` entry with different bytes (`kem_ciphertext`, `wrapped_booth_key`, `sender_sig`, or `sender_device_id`) with `409 booth_envelope_already_exists` before mutating state; identical retries are idempotent (`201`).
  * **Targeted Device WS Delivery:** Server pushes `booth_key_envelope` strictly via `send_to_user(recipient_user_id, ..., device_id=recipient_device_id)` — never broadcast to the room or to other devices of the same user.
* `GET /api/v1/channels/{channel_id}/booths/{booth_id}/envelopes?epoch=<n>&device_id=<uuid>`:
  * Requires active booth membership, active `FederatedGuestGrant` for guests, and ownership of an **active, unrevoked** (`revoked_at IS NULL`) `user_identity_keys` record matching `device_id`.

### 15.5 Graduated Presence Postures

* Valid postures: `"open"` (default), `"listening"`, `"heads_down"`.
* **REST:** `PUT /api/v1/channels/{channel_id}/posture` (`{"posture": "<value>"}`, non-bot, `campfire` channels, active occupant/reservation). Updates LiveKit Participant Attribute `posture` and broadcasts WS `posture_updated`.
* **WebSocket:** Control frame `{"type": "set_posture", "channel_id": "<uuid>", "posture": "<value>"}`. Fails closed if the DB session factory or channel is unavailable, enforces `channel.type == "campfire"`, private-channel membership, guest `scoped_channel_id` and active DB `FederatedGuestGrant`, drains any pruned booth exits (`booth_state_changed`), updates LiveKit attribute `posture`, and broadcasts `posture_updated`.

---

## 16. Phase 12 — Synchronized Bard Mode, Co-Watch Screenings & Ephemeral Activity Presence

### 16.1 Capabilities & Zero-Persistence Invariant

* `GET /api/v1/info` advertises `"bard_mode"`, `"cowatch_sync"`, and `"ephemeral_activity"` in `capabilities`.
* **Zero PostgreSQL Persistence:** Bard Mode queues, Co-Watch presenter/transport state, and local Steam game activity presence live **strictly in RAM** (zero new tables, columns, or Alembic migrations). No plaintext local filenames or gameplay histories are ever stored on the server.
* **Strict Local Media + E2EE Jukebox Only:** External streaming URLs (`http://`, `https://`, `rtsp://`, `rtmp://`, `file://`, `youtube`, `youtu.be`, `spotify`) are rejected with HTTP `422` server-side and refused client-side.

### 16.2 Room Media Sync REST Endpoints (`/api/v1/channels/{channel_id}`)

All request bodies use `extra="forbid"`. Bots are rejected (`403`).

* `GET /media-sync`: Returns `{ "channel_id", "bard": BardState, "cowatch": CoWatchState }` (also hydrated inside `room_snapshot`).
* `POST /bard/queue`: Enqueues either a verified server E2EE jukebox track (`source_kind="jukebox"`, `jukebox_track_id` required) or a local SFrame-streamed audio slot (`source_kind="local_stream"`, `jukebox_track_id=null`, optional opaque `title_ciphertext`, zero plaintext filenames). Rejects ASCII/C1 control chars and forbidden URL tokens. Hard cap: `50` items (`409`). Broadcasts WS `bard_state_updated`.
* `DELETE /bard/queue/{item_id}`: Allowed for item owner, active Bard controller, or staff (`403`/`404`). Broadcasts WS `bard_state_updated`.
* `PUT /bard/transport`: Actions `enable | disable | play | pause | seek | next | prev | clear | claim_aux` (`position_ms` clamped to track duration on `play`/`pause`/`seek`). `claim_aux` rejects hijacking an active occupant's controller role without `STAFF_ROLES`; guests are blocked from `claim_aux`, `disable`, and `clear`. Broadcasts WS `bard_state_updated`.
* `PUT /cowatch/transport`: Actions `start | stop | play | pause | seek` with `surface_id` constrained to `^[A-Za-z0-9._-]+$` (no control chars), `playback_rate` (`0.25..2.0`), and `requested_bitrate_kbps` clamped server-side to `ServerSettings.max_stream_bitrate_kbps`. `play`/`pause`/`seek` require the active presenter; `stop` allows presenter or staff. Broadcasts WS `cowatch_state_updated`.
* `POST /cowatch/handoff` ("Pass the Remote"): Actions `offer | accept | decline | cancel` (`target_user_id` must be an active non-bot occupant on `offer`). On `accept`, transfers `presenter_user_id`, clears `pending_handoff_to_user_id`, preserves `position_ms`, sets `playing=false`, and preserves the server bitrate cap. Broadcasts WS `cowatch_state_updated`.
* Room leave, kick, ban, flip-to-private eviction, `room_finished`, and expired-reservation pruning automatically clear orphaned Bard controller (and pause), Co-Watch presenter, and `pending_handoff_to_user_id`, broadcasting updated state (plus `booth_state_changed` on flip-to-private eviction).

### 16.3 LiveKit E2EE Reliable Media Sync Topic (`campfire-media`)

* Clients exchange monotonic clock beacons over LiveKit reliable data channel topic `"campfire-media"` (SFrame-encrypted by the room `MEK`).
* Maximum payload size: `1024` bytes UTF-8 JSON (`{"v": 1, "kind": "bard_beacon"|"cowatch_beacon", "seq", "item_id", "playing", "pos_ms", "sender_mono_ms", "rate"}`). Receivers enforce per-peer rate limiting **before** JSON decoding, never use `bytes_to_var`, fail closed when `controller_user_id`/`presenter_user_id` is empty, and anchor elapsed extrapolation to the receiver's local arrival monotonic clock (`< 50 ms` drift tolerance).

### 16.4 Ephemeral Local Steam Game Activity Presence

* **Strictly Opt-In (`OFF` by default):** Local client polling resolves running Steam games offline from OS state + `libraryfolders.vdf`/`appmanifest_<appid>.acf` (zero Steam Web API keys, zero OAuth, zero DLL injection).
* **WS Client->Server Frame `set_activity`:**
  * `{"type": "set_activity", "activity": {"title": str (1..128, ASCII/C1 control chars stripped), "app_id": int (1..2147483647), "started_at": iso_str | null} | null, "visibility": "friends_only" | "all_communities"}`
  * Bots and guests are rejected.
  * Rate-limited (`ws_control` + `ws_activity`); an explicit `{"type": "set_activity", "activity": null}` kill switch from a non-bot, non-guest user with active activity bypasses `ws_control` so clearing always succeeds immediately.
* **WS Server->Client Event `activity_updated`:** `{"user_id": str, "activity": {"title", "app_id", "started_at"} | null}`.
  * `friends_only`: strictly scoped to accepted local friends (excluding bidirectional `Friendship.status == "blocked"` and bots) — never sent to non-friend channel peers.
  * `all_communities`: scoped to related/channel/room peers minus bidirectional blocks and bots (guests only if co-occupants).
  * Visibility downgrades (`all_communities` -> `friends_only`), `block_user()`, last-tab WS disconnect, and forced `disconnect_user()` (kick/ban/delete/revoke) immediately send `activity: null` to peers who lost visibility and clear `_activity_audience`.
* Hydrated on `GET /api/v1/friends` (accepted non-blocked friends) and `room_snapshot` occupants (explicitly setting `activity: null` when absent or not visible so stale badges clear).

---

## 17. Phase 13 — Capability-Safe Tabletop OS (`.cfcart` `WASM` Cartridges) & Tavern Table Games

### 17.1 Capabilities, Zero Persistence & Canonical `cartridge_sha384`

* `GET /api/v1/info` advertises `"tabletop_wasm"` in `capabilities`.
* **Zero PostgreSQL Persistence:** Table sessions, PQ-signed state envelopes, and per-seat `ML-KEM-768` private slices live **strictly in RAM** (zero new tables, columns, or Alembic migrations).
* Scene manifests (`tables[]`) declare optional `Table_<id>` markers (default `"Table_hearth_01"` on all 3 built-in scenes; `"Table_bar_01"` also on `medieval_tavern_2d_v1`). Custom rooms without `tables` remain backwards-compatible and allow `"Table_hearth_01"`.
* **Canonical `cartridge_sha384`:** Lowercase 96-hex SHA-384 digest of the **`.cfcart` ZIP archive bytes** (`archive_sha384`).

### 17.2 `.cfcart` Package Format & `"campfire"` WASM Host ABI

* **Package Constraints:** ZIP archive `<= 2 MiB` (`2,097,152` B), strictly 3 unique entries (`manifest.json` `<= 16 KiB`, `cartridge.wasm` `<= 2 MiB`, `signature.json` `<= 16 KiB`), zero traversal/symlinks/encryption/ZIP64/multi-disk, CRC-32 verified. Loaders fail closed when `trusted_signer_fp_sha384` is empty unless an explicit untrusted-probe flag is set.
* **Hybrid PQ Signature:** `signature.json` (`suite="mlkem768-mldsa65-aes256gcm-v1"`, `1984` B pubkey, `3373` B signature) verifies over:
  * `CARTRIDGE_PACK_SIG_DOMAIN = b"campfire-cartridge-pack-sig-v1|"`
  * `CARTRIDGE_PACK_SIG_DOMAIN + cartridge_id + "|" + version + "|" + lower(wasm_sha384) + "|" + lower(manifest_sha384)`
* **Hard Sandbox Caps (Both Native `CampfireWasm` C++20 GDExtension & Web `WasmCartridgeHost`):**
  * WebAssembly 1.0 MVP binary only: zero WASI/fs/net/clock/threads; `SEC_START` (`8`), `0xFC` bulk memory (`>= 8`), `0xFD` SIMD, and `0xFE` atomics rejected; `memory` max explicitly declared and `<= 256` pages (`16 MiB`).
  * Per-tick fuel budget: `250,000` ops + `< 4 ms` wall-clock abort (`global.get`/`global.set` targeting reserved `__cf_fuel` rejected in Web instrumentor).
  * Call stack `128`, operand stack `1024`, draw commands `2048`/tick, SFX cues `8`/tick (`0..5`), `emit_state <= 16,384` B, `draw_text <= 128` B (ASCII/C1 control chars stripped).
  * Runtime `unload()` / reload securely zeroes and clears `private_slice`, `rng_seed`, and resets `local_seat = -1`.
* **Exact 10 Host Imports (module `"campfire"` ONLY):** `clear`, `draw_rect`, `draw_circle`, `draw_line`, `draw_text`, `draw_pixel`, `play_sfx`, `emit_state`, `get_private_slice(seat_index, dst_ptr, max_len) -> i32` (returns `0` when `local_seat < 0` or `seat_index != local_seat`), `get_rng_u32(index) -> i32`.
* **Required Exports:** `memory`, `cf_io_buf`, `cf_io_cap`, `cf_init`, `cf_on_input`, `cf_on_state_sync`, `cf_render`.
* **First-Party Input Convention:** All 5 signed first-party cartridges (`deck_52`, `liars_dice`, `tavern_chess`, `hearth_battlemap`, `pixel_coaster`) accept `{"action": "click", "type": "click", "x", "y", "seat"}`.

### 17.3 PQ Table Domains & Commit-Reveal RNG (`pqc_tabletop_v1_vectors.json`)

Exact `table_id` case is preserved; UUIDs are lowercased; `|` and control chars are rejected.

* `TABLE_STATE_AAD_PREFIX = b"campfire-table-state-v1|"`
  * `aad = prefix + lower(channel_id) + "|" + table_id + "|" + cartridge_id + "|" + str(table_epoch) + "|" + str(seq) + "|" + lower(sender_device_id)`
* `TABLE_STATE_SIG_DOMAIN = b"campfire-table-sig-v1|"` — signs `aad + b"|" + nonce + ciphertext`.
* `TABLE_SLICE_AAD_PREFIX = b"campfire-table-slice-v1|"`
  * `aad = prefix + lower(channel_id) + "|" + table_id + "|" + str(table_epoch) + "|" + str(seat_index) + "|" + lower(sender_device_id) + "|" + lower(recipient_device_id)`
* `TABLE_SLICE_SIG_DOMAIN = b"campfire-table-slice-sig-v1|"` — signs `aad + b"|" + kem_ciphertext + wrapped_slice` (`wrapped_slice = nonce_12B || ciphertext_and_tag`).
* **Commit-Reveal RNG (`HMAC-SHA384`):**
  * `RNG_COMMIT_PREFIX = b"campfire-table-rng-commit-v1|"`
    * `commit_i = HMAC-SHA384(key=salt_32b, msg=prefix + lower(channel_id) + "|" + table_id + "|" + str(round_id) + "|" + str(seat_index) + "|" + seed_32b)`
  * `RNG_SEED_PREFIX = b"campfire-table-rng-seed-v1|"`
    * `round_seed = HMAC-SHA384(key=prefix + lower(channel_id) + "|" + table_id + "|" + str(round_id), msg=concat(u8(seat_index) || seed_32b for seat_index asc))`
  * `derive_rng_u32(round_seed, index)`: big-endian first 4 bytes of `SHA-384(round_seed || u32_be(index))`.

### 17.4 Ephemeral Table Arbitration REST & WS (`/api/v1/channels/{channel_id}/tables`)

All request bodies use `extra="forbid"`. Bots are rejected (`403`).

* `GET /tables`: Returns `{ "channel_id", "tables": list[TableSummaryDict] }` (also hydrated inside `room_snapshot`).
* `POST /tables/{table_id}/open`: Body `{ "cartridge_id", "cartridge_sha384", "max_seats" (1..8) }` -> seats opener at `0`, monotonic `table_epoch`, initial `seq = -1` (so first envelope uses `seq = 0`). Returns `{ "channel_id", "table" }`. Broadcasts WS `table_session_updated`.
* `POST /tables/{table_id}/seat`: Body `{ "action": "join"|"leave", "seat_index": 0..7|null }`. Returns `{ "channel_id", "table" }`. On partial leave (table stays open), increments `table_epoch`, clears `latest_envelope` and `slices`, and updates monotonic epoch floor. Broadcasts WS `table_session_updated`.
* `POST /tables/{table_id}/close`: Host/seated member/staff; purges RAM envelopes & slices. Returns `{ "channel_id", "table" }`. Broadcasts WS `table_session_updated`.
* `POST /tables/{table_id}/envelope`: Body `{ "table_epoch", "seq", "envelope_kind": "state"|"rng_commit"|"rng_reveal", "nonce_b64" (12B), "ciphertext_b64" (<=32 KiB), "sender_device_id", "sender_sig_b64" (3373B) }`. Verifies active unrevoked device ownership + `TABLE_STATE_SIG_DOMAIN` signature + strict monotonic `seq > table.seq`. Broadcasts WS `table_state_updated`.
* `POST /tables/{table_id}/slices`: Body `{ "table_epoch", "seat_index" (0..7), "sender_device_id", "envelopes": [{ "recipient_user_id", "recipient_device_id", "kem_ciphertext_b64" (1120B), "wrapped_slice_b64" (<=8 KiB), "sender_sig_b64" (3373B) }] }`. Verifies seated sender/recipient, active unrevoked recipient device, and `TABLE_SLICE_SIG_DOMAIN`. Delivers **strictly** to target `recipient_device_id` via WS `table_private_slice` (never broadcast).
* `GET /tables/{table_id}/slices?epoch=<n>&device_id=<uuid>`: Returns strictly slices addressed to caller's own active unrevoked `device_id` and currently held seat.
* Room leave, kick, ban, flip-to-private eviction, `room_finished`, and expired-reservation pruning unseat departed users (bumping `table_epoch` & purging slices if remaining seated, or closing & purging if empty) and broadcast `table_session_updated`.

---

## 18. Phase 14 — Diegetic Federation, Open Reachability & Party Travel

### 18.1 Capabilities, Migration `0025` & PQ Domains

* `GET /api/v1/info` advertises `"diegetic_portals"`, `"party_travel"`, `"open_reachability"`, and `"cek_visit"`.
* **Alembic Head (Phase 14):** `0025_phase14_portals_reachability` (`portal_bindings`, `user_contact_cards` storing SHA-384 `intro_token_hash` only, `users.inbound_reachability` default `"peered_servers"`, `channels.federation_access` expanded to `local_only | federated_public | federated_allowlist | peered_only | open_guests`).
* **Domains:**
  * `PARTY_WHISPER_AAD_PREFIX = b"campfire-party-whisper-v1|"` (`prefix + lower(channel_id) + "|" + lower(party_id) + "|" + str(party_epoch) + "|" + lower(sender_device_id) + "|" + lower(recipient_device_id)`)
  * `PARTY_WHISPER_SIG_DOMAIN = b"campfire-party-whisper-sig-v1|"`
  * `VISIT_KEY_AAD_PREFIX = b"campfire-visit-key-v1|"` (`prefix + lower(channel_id) + "|" + str(visit_epoch) + "|" + lower(sender_device_id) + "|" + lower(recipient_device_id)`)
  * `VISIT_KEY_SIG_DOMAIN = b"campfire-visit-key-sig-v1|"`
  * `WELL_KNOWN_SIG_DOMAIN = b"campfire-well-known-sig-v1|"` (REQUIRED when apex `/.well-known/campfire-server` delegates `api_base_url` to a subdomain).
* **Contact Card URI:** `campfire://contact/<user@domain>?fp=<96-hex-sha384>&intro=<urlsafe-token>` (strict parameter validation; no duplicates, extras, or `..`).

### 18.2 Portals, Party Travel, Reachability & `CEK_visit`

* **Portals (`portal_updated`):** `GET /api/v1/channels/{id}/portals`, `PUT`/`DELETE /api/v1/admin/channels/{id}/portals/{portal_id}` (exact `portal_id` case preserved; hydrated in `room_snapshot` as `"portals"` with live `warmth_status: "warm"|"full"|"offline"`, `occupant_count`, `max_occupants`, `open_seats`; unlisted remote rooms report `"offline"`).
* **Party Travel (`party_updated`, `party_whisper_envelope`):** `POST /api/v1/channels/{id}/party/{gather,join,leave,depart,return-home}`, signed S2S `POST /api/v1/federation/party/reserve` (atomic all-or-nothing reservation reusing `can_guest_access_channel` + pending RAM reservation counting + `DEFAULT_OPEN_GUESTS_MAX_CONCURRENT = 6`), `POST`/`GET /api/v1/channels/{id}/party/whisper-envelopes` (`send_to_user(..., device_id=...)`). `return-home` requires staff or party membership (leader/staff for full revoke, self-only for non-leader) and advances `visit_epoch` only when grants are revoked.
* **WebFinger & Delegation:** `GET /.well-known/webfinger?resource=acct:<user>@<domain>` (RFC 7033 JRD, bots excluded). Delegated subdomain `api_base_url` (`api_host.endswith("." + domain)`) accepted across Server, Nexus, SDKs, Godot, and Web.
* **Reachability & Contact Cards:** `PUT /api/v1/users/me/reachability`, `GET`/`POST`/`DELETE /api/v1/users/me/contact-cards`. S2S friend `action="accept"` requires an existing `pending_out` edge; DM reachability fails closed.
* **`open_guests` & `CEK_visit` (`visit_key_available`):** `PUT /api/v1/admin/channels/{id}/federation-access` (narrowing revokes unpeered guests), `POST`/`GET /api/v1/channels/{id}/visit-keys` (non-guest sender, channel-member/guest/occupant recipients only, epoch `floor` or `floor+1`).
* **Hardening & Scale:** 15s local Server Card cache (invalidated on peer/channel changes; bypassed by `checkin_to_nexus`), `asyncio.Semaphore(16)` concurrent gossip, DNS-pinned SMTP SSRF guard (`resolve_dns=True` + `_PinnedSMTP`/`_PinnedSMTPSSL`), `Caddyfile` `trusted_proxies` notes, Nexus IPv6 `/64` daily quotas (`max_keys=65536`), and `limit <= 500` directory pagination.

---

## 19. Phase 14.5 — Post-Quantum Per-Message Forward Secrecy & Self-Healing DM Ratchets

### 19.1 Capabilities & Migration `0026`

* `GET /api/v1/info` advertises `"pq_megolm_ratchet"`, `"pqxdh_spqr_dm"`, and `"disappearing_messages"`.
* **Alembic Head:** `0026_phase145_ratchet_prekeys_ttl` (`user_prekey_bundles`, `user_one_time_prekeys` unique `(device_id, opk_id)`, `messages.{chain_index, ratchet_header_json, expires_at}`, `{channels, dm_threads}.disappearing_ttl_seconds` `NULL` or `300..2592000`).

### 19.2 Normative Ratchet Domains (`vectors/pqc_ratchet_v1_vectors.json`)

* **PQ-Megolm Per-Sender Symmetric Hash Ratchet:**
  * `SENDER_CHAIN_INIT_PREFIX = b"campfire-sender-chain-v1|"` -> `ChainKey_0 = HKDF-SHA384(ikm=cek, salt=b"", info=prefix + lower(channel_id) + "|" + str(epoch) + "|" + lower(sender_device_id), len=32)`.
  * `MSG_RATCHET_STEP_INFO = b"campfire-msg-ratchet-v1"` -> `HKDF-SHA384(chain_key_n, "", info, 64)` = `(next_chain_key, message_key_n)`.
  * `MSG_RATCHET_AAD_PREFIX = b"campfire-msg-ratchet-aad-v1|"` -> `prefix + lower(channel_id) + "|" + lower(obj_uuid) + "|" + lower(author_id) + "|" + str(epoch) + "|" + lower(sender_device_id) + "|" + str(chain_index) + "|" + lower(reply_to_id)`.
  * `MAX_SKIPPED_CHAIN_KEYS = 256`; atomic post-AEAD commit; immediate `OPENSSL_cleanse` / `.fill(0)` wiping.
* **`PQXDH` Prekeys & Sparse `ML-KEM-768` Double Ratchet (`SPQR`):**
  * `PREKEY_SIG_DOMAIN = b"campfire-prekey-sig-v1|"` -> signs `lower(device_id) + "|" + str(signed_prekey_id) + "|" + spk_x25519_pub + spk_mlkem_pub`.
  * `PQXDH_SALT = b"campfire-pqxdh-v1"` -> `SK = HKDF-SHA384(dh_ek_spk || dh_ik_spk || kem_ss_spk [|| dh_ek_opk || kem_ss_opk], salt, info=lower(dm_id) + "|" + lower(init_device_id) + "|" + lower(resp_device_id), 32)`.
  * `SPQR_DH_RATCHET_INFO = b"campfire-dm-dh-ratchet-v1"`, `SPQR_PQ_RATCHET_INFO = b"campfire-dm-pq-ratchet-v1"` (every `SPQR_KEM_INTERVAL = 16` turns or manual Re-Key; retains 1 previous `local_pq_priv` for in-flight `pq_ct`), `SPQR_CHAIN_STEP_INFO = b"campfire-dm-chain-v1"`.
  * Constant-time all-zero X25519 shared-secret rejection across C++, Python, TS, GDScript, and Web JS.

### 19.3 Prekey, Retention & Disappearing Reaper Endpoints

* `POST /api/v1/keys/prekeys` (upload SPK `1..2147483647` + up to 100 OPKs; rejects all-zero X25519 pubkeys; verifies `PREKEY_SIG_DOMAIN`).
* `GET /api/v1/keys/prekeys/me/count`
* `GET /api/v1/keys/prekeys/{user_id}` (non-guest, non-bot; atomically consumes at most 1 OPK per active device via `FOR UPDATE SKIP LOCKED` on PostgreSQL; excludes blocked users).
* `GET /api/v1/federation/users/{handle}/prekeys?requester=<user@origin>` (signed S2S; mandatory `requester`, per-origin/per-target rate limits, block check).
* `PUT /api/v1/channels/{id}/retention` & `PUT /api/v1/dms/{id}/retention` (`{"disappearing_ttl_seconds": int | null}` — `null` or `300..2592000`; broadcasts WS `retention_updated` with `{channel_id, disappearing_ttl_seconds, actor_user_id}`).
* Channel & DM GET/LIST responses include `disappearing_ttl_seconds`. Inbound federated `dm_deliver` validates/persists `chain_index`, `ratchet_header_json`, and local `expires_at`. `edit_message()` rejects expired-but-unreaped rows (`404`).
* Periodic `reap_expired_messages()` hard-deletes expired message/dependent rows, unlinks `.enc` blobs via `safe_unlink_upload() -> bool`, and broadcasts WS `messages_expired`. Clients shred expired decrypted rows from `CampfireLocalIndex` (`PRAGMA secure_delete = ON` + FTS5 `'optimize'`) and Web `EncryptedCache` + `VirtualMessageList.nodeCache`.

---

## 20. Phase 15 — Immortal Communities, Root Quorum & Hearth Keeper

### 20.1 Capabilities, Migration `0027` & Canonical JSON

* `GET /api/v1/info` advertises `"immortal_quorum_v1"` and `"hearth_keeper_v1"`, plus `community_id`, `quorum_threshold`, and `quorum_seq` once initialized. Signed Server Cards include `community_id`.
* **Alembic Head:** `0027_phase15_immortal_hearth_keeper` (extends `server_settings` with `community_id`, `quorum_threshold`, `quorum_seq`, `quorum_stewards_json`, `latest_migration_cert_json`; extends `federated_peers` with `community_id`, `migration_seq`; adds `community_migration_certs`, `hearth_keepers` (`1 GiB..50 GiB` quota), and `replication_log_entries`).
* **Canonical JSON:** All Phase 15 digests and signature preimages use compact UTF-8 JSON with sorted keys and no whitespace (`json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")`).

### 20.2 Single-Prefix Post-Quantum Domains (`vectors/pqc_immortal_v1_vectors.json`)

All signatures use Hybrid `Ed25519 + ML-DSA-65` (1984 B pubkey, 3373 B signature) with a **single** domain prefix passed to `sig_sign` / `sig_verify` (never double-prefixed):

* `COMMUNITY_ROOT_DOMAIN = b"campfire-community-root-v1|"`
  * `community_id = hex_lower(SHA-384(COMMUNITY_ROOT_DOMAIN || canonical_json({"steward_fingerprints": sorted(unique_fps), "threshold": M})))` where `1 <= M <= N <= 16` and each fingerprint is 96 lowercase hex chars (`SHA-384(steward_sig_pub)`).
* `COMMUNITY_MIGRATION_SIG_DOMAIN = b"campfire-community-migration-v1|"`
  * Signs `canonical_json(payload)` with exact keys `{community_id, issued_at, monotonic_seq, new_api_base_url, new_domain, new_server_sig_fp, new_server_sig_pub, old_domain, reason, threshold}`. Extra keys in the outer cert (beyond `payload ∪ {quorum_sigs}`), `len(quorum_sigs) > 16`, `len(reason) > 256`, duplicate/unknown signers, stale `monotonic_seq`, and non-UTC / future-skewed `issued_at` (`> 300s` ahead of UTC wall clock) are rejected.
* `COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN = b"campfire-community-quorum-update-v1|"`
  * Signs `canonical_json({community_id, issued_at, new_stewards, new_threshold, quorum_seq})` where `new_stewards` is sorted by `steward_sig_fp`. Requires `>= old_threshold` distinct signatures from active stewards and strictly increasing `quorum_seq`. `community_id` remains immutable.
* `REPLICATION_LOG_SIG_DOMAIN = b"campfire-replication-log-v1|"`
  * `REPLICATION_GENESIS_PREV_HASH = "0" * 96`.
  * `entry_hash = hex_lower(SHA-384(f"{prev_entry_hash}|{seq}|{entry_type}|{entity_id}|{canonical_json(payload_json)}"))` where `entry_type ∈ {"channel_state", "identity_key", "cek_envelope", "message_ciphertext", "message_tombstone", "blob_manifest", "poll_ciphertext", "trace_ciphertext"}`.
  * Server signs ASCII `entry_hash` with `REPLICATION_LOG_SIG_DOMAIN`.

### 20.3 Zero-Knowledge Guarantees

* `replication_log_entries` stores strictly opaque ciphertexts, public keys, signed CEK epochs/envelopes, blob manifests (`blob_id`, `message_id`, `channel_id`, `uploader_id`, `ciphertext_byte_size`, `sha384`, `created_at` — **zero** filenames, MIME types, or disk paths), and deletion/expiration tombstones.
* Private channels (`is_private = true`) and DMs (`type = "dm"`) **always** redact `name` to `private-<first8(channel_id)>` in `channel_state` snapshots, even when `name_ciphertext` is `NULL`.
* Deleted or expired messages emit `message_tombstone` entries without ciphertext; expired Hearth Traces are omitted.
* Non-admin Hearth Keepers receive `403 Forbidden` when requesting encrypted blobs from private channels or DMs where they are not a member; `owner`/`admin` keepers retain full encrypted mirroring for disaster recovery.

### 20.4 REST Endpoints & Security Controls

* `GET /api/v1/community/root` (public): Returns `community_id`, `quorum_threshold`, `quorum_seq`, `stewards`, and `latest_migration_cert`.
* `PUT /api/v1/admin/community/quorum` (`owner`/`admin`, staff MFA): Initializes immutable `community_id` (`quorum_seq = 1`) or applies a quorum-signed steward/threshold update.
* `POST /api/v1/admin/community/migration-cert` (`owner`/`admin`, staff MFA): Verifies M-of-N `DomainMigrationCertificate`, SSRF-validates `new_api_base_url` (no query string, host matches `new_domain`), records certificate, invalidates Server Card cache, and broadcasts WS `community_migration_announced`.
* `POST /api/v1/federation/migration-notify` (public S2S, bounded `128 KiB`, `30/60s` rate limit): Verifies steward commitment to pinned `FederatedPeer.community_id`, validates strict steward schema (`400`), M-of-N cert, `cert.old_domain == peer.domain`, SSRF guard, and atomically migrates peer, `channel_federation_peers`, `portal_bindings`, `federated_guest_grants`, `federation_dm_outbox`, remote shadow `users.home_domain` (returning `409` on `uq_users_remote_identity` collision), and `friendships.{peer_handle, peer_domain}`.
* `POST /api/v1/keeper/register` (`10/60s`), `GET /api/v1/keeper/status` (`60/60s`), `DELETE /api/v1/keeper/register` (`10/60s`): Manage non-guest/non-bot Hearth Keeper registration (`quota_bytes ∈ [1 GiB, 50 GiB]`).
* `POST /api/v1/keeper/snapshot` (`2/60s`): Appends idempotent hash-chained entries for changed entities (querying only latest row per `(entry_type, entity_id)` and locking via `WeakKeyDictionary` per event loop + PostgreSQL `FOR UPDATE` on `server_settings`).
* `GET /api/v1/keeper/log?since_seq=0&limit=500` (`60/60s`): Streams paginated replication entries to registered keepers and updates `last_synced_seq`.
* `GET /api/v1/keeper/blobs/{blob_id}` (`120/60s`): Enforces private/DM membership for non-admin keepers and streams raw `.enc` bytes with `Content-Disposition: attachment; filename="<uuid>.enc"`, `X-Campfire-Blob-Sha384`, `X-Content-Type-Options: nosniff`, `Content-Security-Policy: default-src 'none'`, and `Cache-Control: private, no-store`.
* `POST /api/v1/admin/community/repitch` (`owner`, staff MFA): Enforces entry cap (`100_000`) and aggregate decoded blob cap (`512 MiB`), verifies optional migration cert + full hash chain + source server PQ signatures, requires valid 96-hex `sha384` on every `blob_manifest` and every uploaded blob, checks `UserIdentityKey.{id, device_id}` collisions, refuses overwriting existing `<uuid>.enc` files, flushes DB + PostgreSQL `setval` first, stages blobs via `O_CREAT | O_EXCL | O_NOFOLLOW` (`0o600`), and atomically commits with `os.replace()` (unlinking temps/placed files on failure).

---

## 21. Phase 16 — Merkle-Batch Envelopes, PQ-TreeKEM v2 & Multi-Worker Scale

### 21.1 Capabilities & Migration `0028`

* `GET /api/v1/info` advertises `"merkle_batch_v1"` and `"treekem_v2"`.
* **Alembic Head:** `0028_phase16_merkle_treekem_scale`
  * Extends `channels` with `key_distribution_mode` (`'pairwise' | 'treekem_v2'`, default `'pairwise'`).
  * Extends `channel_key_envelopes` with nullable `merkle_root` (`BYTEA`, 48 B), `merkle_proof_json` (`JSONB`), and `merkle_leaf_count` (`INTEGER`).
  * Adds `channel_treekem_nodes`, `channel_treekem_commits`, `distributed_room_state`, `distributed_rate_limits`, and `ws_pubsub_overflow`.

### 21.2 Single-Prefix PQ Domains (`vectors/pqc_scale_v2_vectors.json`)

All Hybrid `Ed25519 + ML-DSA-65` signatures use a **single** domain prefix passed to `sig_sign` / `sig_verify` (never double-prefixed with `MSG_SIG_DOMAIN`):

* `CEK_MERKLE_LEAF_DOMAIN = b"campfire-cek-merkle-leaf-v1|"` — `leaf_hash = SHA-384(domain || cek_envelope_sig_payload)`.
* `CEK_MERKLE_NODE_DOMAIN = b"campfire-cek-merkle-node-v1|"` — `node_hash = SHA-384(domain || left_48B || right_48B)` (odd trailing nodes are promoted as-is, never duplicated).
* `CEK_MERKLE_BATCH_SIG_DOMAIN = b"campfire-cek-merkle-batch-sig-v1|"` — signs exact 92-byte payload `channel_id_16B || epoch_be64 || sender_device_id_16B || merkle_root_48B || leaf_count_be32`.
* `TREEKEM_COMMIT_SIG_DOMAIN = b"campfire-treekem-commit-sig-v2|"` — signs canonical compact UTF-8 JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=False`) over `{channel_id, copath_ciphertexts, epoch, leaf_count, removed_leaf_indices, sender_device_id, updated_nodes}` where:
  * `updated_nodes[]` elements are strictly `{encrypted_node_priv_b64, node_idx, node_pub_b64}`, sorted by `node_idx`.
  * `copath_ciphertexts[]` elements are strictly `{kem_ciphertext_b64, node_idx, target_node_idx, wrapped_path_secret_b64}`, sorted by `(node_idx, target_node_idx)`.
  * `removed_leaf_indices` is deduplicated and sorted ascending.

### 21.3 Merkle-Batch CEK Envelope Wire Contract

* `POST /api/v1/channels/{channel_id}/keys/envelopes` (alias `POST /api/v1/channels/{channel_id}/envelopes`):
  * `mode = "merkle_batch"` requires 48-byte base64 `merkle_root`, 3373-byte base64 `batch_sig`, `leaf_count == len(envelopes)`, and per-envelope `merkle_proof: [{"hash": "<96-char lowercase hex>", "side": "L"|"R"}]` (bounded to `MAX_MERKLE_PROOF_DEPTH = 32` and `<= (leaf_count - 1).bit_length()`).
  * Each proof step must be an exact 2-key object `{"hash", "side"}`.
  * Federated 1:1 DM outbox forwarding rejects `mode = "merkle_batch"` (`400 Bad Request`) because remote delivery carries per-envelope `sender_sig`; legacy mode remains supported.
* `GET /api/v1/channels/{channel_id}/envelopes/me`: returns nullable `merkle_root` (base64 48 B), `merkle_proof`, and `merkle_leaf_count` so receivers can independently verify `batch_sig` and inclusion proofs.

### 21.4 Hybrid PQ-TreeKEM v2 Endpoints & Blanking Rules

* Suite version: `mlkem768-mldsa65-aes256gcm-treekem-v2`.
* `GET /api/v1/channels/{channel_id}/keys/tree`: returns current `key_distribution_mode`, `current_key_epoch`, `leaf_count`, and active public nodes.
* `POST /api/v1/channels/{channel_id}/keys/tree/commit`:
  * **Authorization:** Non-DM channels require `auth.role in STAFF_ROLES`, staff MFA enrollment, and not being in `room_state.is_kicked_excluded`. Guests and revoked/non-matching `sender_device_id` are rejected.
  * **Canonical Request Schema:**
    * `epoch` (must strictly equal `current_key_epoch + 1`; atomic CAS prevents fork races), `sender_device_id`, `leaf_count >= 1`, `sender_sig_b64` (3373 B base64), `rotation_reason`.
    * `updated_nodes[]`: `{node_idx, node_pub_b64 (1216 B exact), encrypted_node_priv_b64, device_id?}`. Non-null `device_id`s must belong to active, non-revoked, non-banned, non-guest, non-remote authorized channel members (with `BotChannelGrant` enforced for bots).
    * `copath_ciphertexts[]`: `{node_idx, target_node_idx, kem_ciphertext_b64 (1120 B exact), wrapped_path_secret_b64}`.
    * `removed_leaf_indices`: unique leaf indices in `[0, leaf_count - 1]`.
  * **Tree Indexing & Blanking:** For `capacity = 1 if leaf_count <= 1 else 1 << (leaf_count - 1).bit_length()`, `max_node_idx = 2 * capacity - 2`, and each removed leaf `r` maps to heap node index `(capacity - 1) + r`. Before applying `updated_nodes`, the server blanks every removed leaf node **and** its ancestor chain up to root `0`. Any commit that re-inserts a removed leaf node index in `updated_nodes`, contains duplicate/out-of-range indices, or fails `sender_sig_b64` verification is rejected (`400`/`422`).
  * Persists the full canonical commit payload (including `encrypted_node_priv_b64`) in `channel_treekem_commits.commit_json` and broadcasts WS `treekem_commit`.
* `GET /api/v1/channels/{channel_id}/keys/tree/commits?since_epoch=1&limit=200`: returns persisted canonical commits and signatures.

### 21.5 Pluggable Multi-Worker `scale_backend`

* Configured via `CAMPFIRE_SCALE_BACKEND` (`"memory" | "postgres" | "redis"`, default `"memory"`), `CAMPFIRE_REDIS_URL` (`SecretStr | None`), and `CAMPFIRE_WORKER_ID`.
* Default `"memory"` mode preserves single-process zero-overhead operation (no extra background loops or external dependencies).
* `"postgres"` mode provides `PostgresWsFanout` (`LISTEN/NOTIFY` with `ws_pubsub_overflow` fallback for payloads `> 7500 B` and `origin_worker_id` echo suppression), `PostgresRoomBackend` (`pg_advisory_xact_lock` + version CAS + `claim_seat_atomic`), and `PostgresRateLimiter` (atomic shared-window CAS), with periodic lifespan cleanup for `distributed_rate_limits` and stale `ws_pubsub_overflow` rows.
* `"redis"` mode provides optional lazy-imported `RedisWsFanout`, `RedisRoomBackend` (with atomic Lua `claim_seat_atomic`), and `RedisRateLimiter`.
* Remote `disconnect_user` fanout deliveries suppress echo amplification on `activity_updated`, and fanout publish failures are logged as warnings without aborting local socket delivery.

---

## 22. Phase 16.5 — Signal-Grade 1:1 DM Privacy

### 22.1 Capabilities & Migration `0029`

* `GET /api/v1/info` advertises `"deniable_dm_v1"`, `"cf_pad_v1"`, and `"dm_delete_on_delivery"`.
* **Alembic Head:** `0029_phase165_deniable_dm_queue`
  * `messages`: alters `sender_sig` to `nullable=True`, adds `queue_expires_at` (`TIMESTAMPTZ NULL`, indexed `ix_messages_queue_expires_at`), and adds `remote_ack_pending` (`BOOLEAN NOT NULL DEFAULT false`).
  * `dm_threads`: adds `retention_mode` (`VARCHAR(24) NOT NULL DEFAULT 'archive'`) with check constraints `retention_mode IN ('archive', 'disappearing', 'delete_on_delivery')` (`retention_mode_valid`) and `is_group = false OR retention_mode != 'delete_on_delivery'` (`group_no_delete_on_delivery`).
  * Adds `dm_delivery_receipts(message_id PK FK messages.id CASCADE, device_id PK INDEX, user_id FK users.id CASCADE INDEX, created_at)`.

### 22.2 `cf_pad_v1` — Client-Side Ciphertext Padding

Normative cross-language vectors live in `campfire-sdk/vectors/pqc_privacy_v1_vectors.json`. `campfire-server` remains completely blind to padding and stores/relays opaque ciphertext bytes without inspection.

* **Header (`CF_PAD_HEADER_LEN = 8` bytes):**
  * Bytes `0..4`: ASCII magic `CFP1` (`0x43 0x46 0x50 0x31`).
  * Bytes `4..8`: Big-endian unsigned 32-bit integer (`uint32`) unpadded plaintext byte length (`payload_len`).
  * Bytes `8..8+payload_len`: Raw plaintext bytes.
  * Bytes `8+payload_len..bucket_len`: Zero-fill (`0x00`) padding bytes.
* **Message Buckets (`MESSAGE_PAD_BUCKETS`):** `[256, 512, 1024, 2048, 4096, 8192, 16384, 32768, 65520]` bytes. Maximum unpadded message plaintext is `65520 - 8 = 65512` bytes (so ciphertext including the 16-byte AES-256-GCM tag stays `<= 65536` bytes).
* **Attachment Buckets:** Small buckets `[4096, 16384, 65536]` bytes, then exact `65536`-byte (`64 KiB`) multiples (`ceil(needed / 65536) * 65536`). **No clamping** is applied when `max_plaintext_bytes` is absent from metadata; uploaders MUST reject if the selected padded bucket exceeds `eff_max - 16` (16-byte AES-256-GCM tag).
* **Constant-Time Verification & Fail-Closed Unpadding:**
  * On decode, if the `CFP1` magic prefix is absent, legacy unpadded bytes pass through unchanged.
  * If `CFP1` is present, decoders MUST fail closed on truncated headers, unknown/non-minimal bucket sizes, `8 + payload_len > bucket_len`, or any non-zero trailing byte. Trailing padding MUST be verified as all `0x00` without short-circuiting (bitwise OR accumulator over every trailing byte).
* **Encrypted Metadata Keys:** Clients advertise padding on attachments and previews via `pad_v` and `preview_pad_v` (value `1` for `cf_pad_v1`) inside the E2EE attachment metadata envelope (never sent in plaintext to the server).

### 22.3 `deniable_dm_v1` — Deniable 1:1 Direct Messages

* `POST /api/v1/channels/{channel_id}/messages`, `PATCH /api/v1/channels/{channel_id}/messages/{message_id}`, and `POST /api/v1/federation/dm/deliver` accept `sender_sig: null` (or omitted on S2S `dm/deliver`) **strictly** when ALL hold:
  1. Channel `type == "dm"` and its `DmThread` has `is_group == false` (1:1 DM only).
  2. `message_type == "default"`.
* Non-DM channels, Group DMs (`is_group == true`), polls, system messages, and `import-batch` reject `sender_sig: null` fail-closed with `422 Unprocessable Content`.
* Whenever `sender_sig` is non-null, it MUST decode to exact `HYBRID_SIG_LEN` bytes and pass Hybrid `Ed25519 + ML-DSA-65` verification (`400 Bad Request` otherwise).
* `MessagePublic`, WS `message_created` / `message_updated`, federated `dm/deliver` outbox payloads, and Hearth Keeper `message_ciphertext` snapshots preserve `sender_sig: str | null`.
* `POST /api/v1/admin/community/repitch` accepts `sender_sig: null` strictly for restored 1:1 DM `default` messages (verified via existing `DmThread.is_group == false` or `channel_state.is_group == false`); all other null signatures fail closed with `422`.

### 22.4 `dm_delete_on_delivery` — Ephemeral Queue & Multi-Device ACK Lifecycle

* `DmThreadPublic` exposes `retention_mode` (`"archive" | "disappearing" | "delete_on_delivery"`).
* `PUT /api/v1/dms/{dm_id}/retention` accepts `{ "disappearing_ttl_seconds": int | null, "retention_mode": "archive" | "disappearing" | "delete_on_delivery" | null }`:
  * Omitting `retention_mode` preserves backwards compatibility (infers `"disappearing"` when TTL is non-null, else `"archive"`).
  * `"delete_on_delivery"` is rejected on Group DMs (`422`), clears `disappearing_ttl_seconds` on both `dm_threads` and `channels`.
  * Emits WS `retention_updated` with `{channel_id, disappearing_ttl_seconds, retention_mode, actor_user_id}`.
* When sending into a 1:1 DM with `retention_mode == "delete_on_delivery"`, the server sets `queue_expires_at = now + 7 days`, leaves `expires_at = NULL`, and inserts `dm_delivery_receipts` for every active unrevoked local non-bot device across all DM participants except `sender_device_id`.
  * For federated 1:1 DMs, the origin server sets `remote_ack_pending = true` and includes `"request_delivery_ack": true` in the S2S `dm/deliver` payload. On receipt, the remote server queues `queue_expires_at = now + 7 days` with `expires_at = NULL` and populates `dm_delivery_receipts` for the recipient's active local devices.
  * `MessagePublic` and WS `message_created` payloads expose `requires_delivery_ack: bool` (`true` iff `queue_expires_at IS NOT NULL`), ensuring remote federated recipients always know to ACK even when their local `DmThread.retention_mode == "archive"`.
  * `POST /api/v1/federation/dm/deliver` fails closed (`422`) on unknown `message_type` values instead of coercing them to `"default"`, and filters `User.is_bot == false` when inserting `dm_delivery_receipts`.
* `POST /api/v1/dms/{dm_id}/acks` (`120/min/user`, non-guest, non-bot):
  * Body: `{ "device_id": UUID, "message_ids": [UUID, ...] (1..100) }`.
  * Verifies `payload.device_id == auth.device_id` (`403` otherwise so one device cannot ACK on behalf of another device of the same user), active caller-owned `device_id` (`403`), DM membership (`403`/`404`), and block status.
  * Locks target `Message` rows in deterministic UUID order (`ORDER BY id ASC FOR UPDATE`) before deleting `dm_delivery_receipts` and checking remaining receipt counts (preventing READ COMMITTED write-skew).
  * Deletes matching `dm_delivery_receipts` scoped to `(auth.user.id, device_id, dm_id)`.
  * When remaining receipts drop to `0`:
    * If the message is remote-authored, enqueues signed S2S `POST /api/v1/federation/dm/ack` to `author.home_domain`.
    * If `remote_ack_pending` is `false`, atomically hard-deletes the `Message`, `Attachment`, `Poll`, `MessageReaction`, and receipt rows, unlinks `.enc`/`.preview.enc` blobs via `safe_unlink_upload()`, and emits WS `dm_server_purged` (`{channel_id, message_ids}`).
* `POST /api/v1/federation/dm/ack` (signed S2S):
  * Body: `{ "dm_id", "message_ids" (1..100), "from_username", "from_domain", "to_username" }`.
  * Verifies S2S origin signature, domain policy, deterministic `dm_id`, active 1:1 DM membership, locks matching `Message` rows in deterministic UUID order (`FOR UPDATE`), and clears `remote_ack_pending = false` on matching messages authored by the local sender. Messages with zero remaining local receipts are hard-deleted, blobs unlinked, and WS `dm_server_purged` emitted.
* **Device Revocation:** `POST /api/v1/keys/devices/{device_id}/revoke` and `DELETE /api/v1/keys/devices/{device_id}` invoke `clear_device_delivery_receipts()` (locking target `Message` rows with `FOR UPDATE` in deterministic UUID order), removing pending receipts for the revoked device, purging cleared messages (`dm_server_purged`), and enqueueing S2S ACKs for cleared remote-authored messages.
* **Polls:** `POST /api/v1/channels/{channel_id}/polls` rejects creating a poll inside a `delete_on_delivery` 1:1 DM (`422`).
* **Queue Expiry Reaper:** `reap_expired_messages()` runs a separate pass for `queue_expires_at <= now`, hard-deleting rows + blobs and emitting WS **`dm_server_purged`** (NEVER `messages_expired`), reported as `queue_messages_purged`.
* **Hearth Keeper Exclusion:** `POST /api/v1/keeper/snapshot` omits all messages (and tombstones) belonging to `delete_on_delivery` DMs or with `queue_expires_at IS NOT NULL`, as well as their `Attachment` `blob_manifest` and `Poll` `poll_ciphertext` entries.
* **Repitch Validation:** `POST /api/v1/admin/community/repitch` rejects non-null `sender_sig` values that are empty, non-string, invalid base64, or decode to any length other than `HYBRID_SIG_LEN` (`422`).

---

## 23. Phase 16.6 — Cutover Hardening, Indexes & Byte-Rate Limiting

### 23.1 Alembic Head `0030_phase166_indexes_and_cutover`

* Adds composite index `ix_replication_log_entry_entity_seq` on `replication_log_entries (entry_type, entity_id, seq DESC)`.
* Adds composite FIFO claim index `ix_user_one_time_prekeys_device_created_opk` on `user_one_time_prekeys (device_id, created_at, opk_id)` and drops redundant `ix_user_one_time_prekeys_device_id`.
* Adds standalone `expires_at` reaper indexes: `ix_federated_guest_grants_expires_at` and `ix_hearth_traces_expires_at`.
* Converts `ix_messages_expires_at` and `ix_messages_queue_expires_at` to partial indexes (`WHERE expires_at IS NOT NULL` / `WHERE queue_expires_at IS NOT NULL` on both PostgreSQL and SQLite).

### 23.2 Single-Roundtrip `PostgresRateLimiter`

* On PostgreSQL, `PostgresRateLimiter.acheck()` executes a single atomic `INSERT ... ON CONFLICT (bucket_key) DO UPDATE ... RETURNING hit_count, expires_at` statement (avoiding multi-roundtrip SELECT+CAS contention and capping stored `hit_count` against flood overflow). SQLite test harnesses retain the optimistic CAS fallback.

### 23.3 Per-User Message Ciphertext Byte-Rate Limit

* `POST /api/v1/channels/{channel_id}/messages` and `PATCH /api/v1/channels/{channel_id}/messages/{message_id}` enforce a weighted sliding-window budget of **`1_048_576` bytes (`1 MiB`) per minute per authenticated user** (keyed strictly by `user_id` without IP) across decoded message ciphertexts, returning `429 Too Many Requests` with `Retry-After` to deter `64 KiB` `cf_pad_v1` bucket stuffing.

### 23.4 Feature-Flag Rollout & Strict Ratchet Binding

* `CAMPFIRE_ENABLE_TREEKEM_V2` (default `true`): gates both `"treekem_v2"` advertisement in `GET /api/v1/info` and `POST /api/v1/channels/{channel_id}/keys/tree/commit` (`403` when disabled).
* `CAMPFIRE_ENABLE_DENIABLE_DM_V1` (default `true`): gates `"deniable_dm_v1"` advertisement in `GET /api/v1/info` and unsigned `sender_sig: null` acceptance on local POST/edit and federated S2S `dm/deliver` (`403` when disabled).
* `CAMPFIRE_REQUIRE_RATCHET_FOR_DENIABLE_DM` (default `true`): when enabled, accepting `sender_sig: null` on a 1:1 DM `default` message (local POST, edit, S2S `dm/deliver`, or `repitch_community`) requires a non-empty `ratchet_header` (`422` otherwise) so deniable messages are always bound to an active `PQXDH + SPQR` ratchet session rather than static CEKs.

---

## 24. Phase 18 — Enumeration-Safe Recovery Salt Lookup

### 24.1 `POST /api/v1/auth/recovery/params`

Allows clients to execute zero-SMTP password recovery using only a `username` and 24-word BIP-39 mnemonic without requiring users to manually save a base64 `recovery_salt`.

* **Rate limit:** `30` requests per `60s` per client bucket (`auth_recovery_params`).
* **Request (`extra="forbid"`):**
  ```json
  { "username": "alice" }
  ```
* **Response (`200 OK`):**
  ```json
  {
    "recovery_salt": "<base64 16 B salt>",
    "kdf_params_json": {
      "alg": "argon2id",
      "memory_kib": 65536,
      "time_cost": 3,
      "parallelism": 4
    }
  }
  ```
* **Enumeration resistance:** Always returns HTTP `200 OK` with an identical schema.
  * For active, non-remote accounts with a stored `recovery_salt`, returns the real `recovery_salt` and `UserKeyBackup.kdf_params_json`.
  * For unknown, inactive, disabled, remote, or saltless accounts, returns a deterministic 16-byte dummy salt computed as `HMAC-SHA384(derive_server_subkey(secret_key, "dummy_recovery_salt"), lower(username))[:16]` paired with `DEFAULT_KDF_PARAMS`. Because the subkey purpose `"dummy_recovery_salt"` is distinct from `"dummy_auth_salt"`, login and recovery dummy salts cannot be correlated.

---

## Phase 19 — Constellation Supernode Mesh, Auto-Failover & Ephemeral Cross-Server DMs (v0.24)

### 1. Canonical Domain-Separation Prefixes
All Phase 19 envelopes use `Ed25519 + ML-DSA-65` hybrid signatures over compact sorted-key ASCII JSON (`sort_keys=True, separators=(",", ":"), ensure_ascii=True`) verified by `campfire-sdk/vectors/pqc_constellation_v1_vectors.json`:
* `ConstellationVoucher`: `b"campfire-constellation-voucher-v1|"` (`<= 12h` TTL, `6h` default)
* `ConstellationMeshRoster`: `b"campfire-constellation-roster-v1|"` (strict 1-hop, `<= 16` peers, `<= 7d` TTL)
* `ConstellationMeshSyncPayload`: `b"campfire-constellation-mesh-sync-v1|"` (Nexus-to-Nexus replay-protected ban tombstones & minimal locators)

### 2. Nexus Mesh Endpoints (`campfire-nexus`)
* `GET /api/v1/nexus/info` — Returns `nexus_id` (SHA-384 fingerprint), `nexus_sig_public_key`, `pqc_suite_version`, `max_voucher_ttl_seconds`, and a signed 1-hop `mesh_roster`.
* `GET /api/v1/nexus/mesh/status` — Snapshot-cached public health of explicitly peered supernodes (`online | degraded | unreachable`, sync age, latency `ms`, failover badge). Zero disclosure of unlisted (`list_publicly=False`) servers.
* `POST /api/v1/nexus/checkin` — Extended with independent `list_publicly` and `allow_constellation_dms` flags; returns signed `voucher` + `mesh_roster`. Unlisted servers never enter `directory_listings`.
* `GET /api/v1/nexus/resolve/{domain_or_community_id}` — Rate-limited fallback `api_base_url` locator resolution.
* `POST /api/v1/nexus/mesh/sync` — Signed, nonce-replay-protected Nexus-to-Nexus replication of `delisted` ban tombstones and minimal locator records.

### 3. Campfire Server Cross-Nexus Trust, Failover & Contact Card Leases
* `federation_constellations` (max `5` hubs, 3 independent default-`OFF` toggles: `send_telemetry`, `list_publicly`, `enable_constellation_dms`).
* Outbound S2S calls to non-peered domains attach `X-Campfire-Constellation-Voucher` (compact base64 JSON, `<= 16 KiB`).
* Inbound verification enforces **strict 1-hop endorsement** (pinned `nexus_id` or peer directly signed in that hub's `ConstellationMeshRoster`), **dual-key verification** against direct origin `/.well-known/campfire` + `/api/v1/info`, and **fail-closed precedence** for local domain `block` / `suspended` rules. `require_peered=True` routes (channels/portals/gossip) always reject non-peered callers.
* Auto-failover triggers on transport error / timeout / `5xx` (never on `403 domain_delisted`) to an `accept_failover=True` endorsed sibling with randomized jitter, failing back automatically when the primary recovers.
* `allow_contact_card_dms` + `federated_dm_leases (local_user_id, peer_handle, peer_domain)` authorize zero-supernode pair-scoped 1:1 DMs after redeeming a valid PQ Contact Card `intro_token`, rejecting all other users on the same remote domain (`403`).
* `dm_federation_policy` accepts `local_only | peered_only | constellation | open`.
* `users.inbound_reachability` accepts `friends_only | peered_servers | constellation_servers | message_requests | contact_card_only`.
* `DmThreadPublic` exposes `peer_trust_tier` (`local | peered | constellation | lease | open`) and `is_peered_domain` (`bool`) so clients suppress `host`/`srflx` WebRTC ICE candidates on non-peered federated DMs (TURN `relay`-only or fallback to encrypted S2S attachments).




# Campfire Protocol Specification — v0.1 (Phase 0)

> **Status:** Draft v0.1 (Phase 0 De-Risk & Cross-Language Crypto Spike)  
> **Suite Version:** `mlkem768-mldsa65-aes256gcm-v1`  
> **Transport Baseline:** TLS 1.3 with Post-Quantum Hybrid Key Exchange (`X25519MLKEM768`)

This document defines the public wire contract between `campfire-server` and native clients (`campfire-client` or compatible third-party clients/bots) for Phase 0. All byte layouts, domain-separation labels, and HTTP schemas in this spec are normative and verified by cross-language test vectors in `tests/vectors/pqc_v1_vectors.json`.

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
    "green_dragon_v1"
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

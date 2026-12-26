# campfire-server

Open-source (`Apache-2.0`), zero-knowledge, post-quantum self-hosted backend for **Campfire**.

> **Current Milestone:** v1.0.0 — Production Self-Hosting, Atomic Secret Rotation & Offline PQ Backups  
> **Protocol:** `PROTOCOL.md` v0.5 · **PQC Suite:** `mlkem768-mldsa65-aes256gcm-v1`  
> **Multi-Arch:** `linux/amd64` + `linux/arm64` (single async Uvicorn worker for low-ops friend-hosting)

Campfire Server stores accounts, invite codes, encrypted key vaults, PQ public-key directories, opaque ciphertext message envelopes, channel metadata, and moderation audit logs—while delegating real-time spatial voice, audio, and transient avatar transforms to LiveKit Server running strictly as a zero-knowledge SFrame SFU.

---

## Architecture & Post-Quantum Zero-Knowledge Guarantees

```text
Client (Godot / Bot / Third-Party)
  │  TLS 1.3 (X25519MLKEM768 PQ-Hybrid)
  ▼
Caddy 2.10+  (:443/tcp, :80/tcp)
  ├── /api/v1/channels/*/attachments ─► FastAPI (55MB streaming body cap → /data/uploads/*.enc)
  ├── /api/*, /healthz ──► FastAPI / Uvicorn (api:8000, 2MB cap) ──► PostgreSQL 16 (postgres:5432)
  ├── /api/v1/webhooks/* ─► 403 Forbidden externally (internal Docker network only)
  └── /livekit/* ────────► LiveKit Server SFU (livekit:7880; media mux :7882/udp, :7881/tcp)
```

| Layer | Primitive / Guarantee |
| :--- | :--- |
| **Transport (HTTP/WS)** | Caddy 2.10+ (Go 1.24+) PQ-Hybrid **TLS 1.3 (`X25519MLKEM768`)** by default |
| **Server & Device Signatures** | Hybrid **`Ed25519 + ML-DSA-65`** (NIST FIPS 204), raw concatenation, `SHA-384` fingerprints |
| **Key Encapsulation (`CEK` Envelopes)** | Hybrid **`X25519 + ML-KEM-768`** (NIST FIPS 203) with `HKDF-SHA384` combiner |
| **Persisted E2EE Objects & Vaults** | **`AES-256-GCM`** with per-object `HKDF-SHA384` keys and canonical AAD (never 128-bit AES) |
| **Password & Recovery Key KDF** | Client-side **`Argon2id`** (64 MiB, `t=3`, `p=4`) split via `HKDF-SHA384` into `auth_secret` / `vault_key`; server re-hashes `auth_secret` with `Argon2id` |
| **Server Secrets at Rest** | `AES-256-GCM` + `HKDF-SHA384(CAMPFIRE_SECRET_KEY)` |
| **Zero-Plaintext Invariant** | Server never receives plaintext messages, `vault_key`, `CEK`, `MEK`, or user passwords; `CreateMessageRequest` rejects unknown fields (`extra="forbid"`) |

> **Honest Upstream LiveKit SFrame Disclosure:**  
> All persistent data, user vaults, and `CEK` envelopes use 256-bit `AES-256-GCM` with Hybrid Post-Quantum cryptography, and Campfire always derives and supplies a full 256-bit `MEK` to LiveKit's `KeyProvider`. However, upstream LiveKit `libwebrtc` SFrame `ENCRYPTION_GCM` currently negotiates **`AES-128-GCM`** on ephemeral live RTP media and data frames. See [`docs/adr/ADR-005-pqc-cryptography.md`](./docs/adr/ADR-005-pqc-cryptography.md) §3 for details.

---

## Requirements

* **Self-hosting (Docker):** Docker Engine + Docker Compose v2. Images ship OpenSSL 3.5+ natively (`python:3.12-slim-trixie`), Caddy `2.10.2-alpine`, PostgreSQL `16-alpine`, and LiveKit Server `v1.14.0`.
* **Local development:** Python `3.12+`, [`uv`](https://docs.astral.sh/uv/), and **OpenSSL 3.5+** (`libcrypto` with native `ML-KEM-768` and `ML-DSA-65`).

---

## Quick Start

### Production / Friend-Hosting (`docker-compose.yml`)

```bash
cp .env.example .env

# Generate strong secrets and place them in .env:
openssl rand -hex 32   # CAMPFIRE_SECRET_KEY
openssl rand -hex 24   # POSTGRES_PASSWORD
openssl rand -hex 12   # CAMPFIRE_LIVEKIT_API_KEY
openssl rand -hex 24   # CAMPFIRE_LIVEKIT_API_SECRET
```

Update `.env`:
* Run `./scripts/detect_external_ip.sh` to detect your LAN IPv4 (and optional public IPv4) and print ready-to-paste `livekit.yaml` and `.env` snippets without modifying any files.
* Set `CAMPFIRE_DOMAIN` to your domain (or Tailscale MagicDNS hostname).
* Set `CAMPFIRE_LIVEKIT_PUBLIC_URL=wss://<CAMPFIRE_DOMAIN>/livekit`.
* Replace `webhook.api_key` in [`livekit.yaml`](./livekit.yaml) with your `CAMPFIRE_LIVEKIT_API_KEY`.
* Keep `CAMPFIRE_DEV_MODE=false` (`docker-compose.yml` enforces this).

Start the stack, run database migrations, and mint the single-use Owner bootstrap invite:

```bash
docker compose up -d --build
docker compose exec api alembic upgrade head
docker compose exec api campfire-admin create-owner --username alice --display-name Alice
```

`docker-compose.yml` hardens all four services with `security_opt: [no-new-privileges:true]` and runs `api` with `read_only: true` + `tmpfs: [/tmp:noexec,nosuid,nodev]` (`HOME=/tmp`, only `/data` is writable).

Paste the printed invite code into the Campfire client to create the Owner account (password, 24-word Recovery Key, and PQ keypair are generated strictly client-side).

### Local Development Stack (`docker-compose.dev.yml`)

```bash
cp .env.example .env
# Optional: set CAMPFIRE_HTTPS_PORT=8443 in .env if port 443 is already bound.
docker compose -f docker-compose.dev.yml up -d --build
```

Verify PQ-Hybrid TLS 1.3 (`X25519MLKEM768`) negotiation and health:

```bash
openssl s_client -connect 127.0.0.1:443 -servername localhost -brief </dev/null
curl -sk https://localhost/api/v1/info | python3 -m json.tool
curl -sk https://localhost/healthz | python3 -m json.tool
```

Tear down cleanly:

```bash
docker compose -f docker-compose.dev.yml down -v
```

---

## Deployment Modes

| Mode | Recommended Use | Key Config |
| :--- | :--- | :--- |
| **Tailscale / Private VPN** *(Recommended zero-domain)* | Friend groups without public DNS or port-forwarding | Set `CAMPFIRE_DOMAIN=<node>.<tailnet>.ts.net`, `CAMPFIRE_BIND_ADDR=<tailscale-ip>`, set `rtc.use_external_ip: false` in `livekit.yaml`, and add `internal` inside the Caddyfile `tls` block (or use Tailscale TLS certs). |
| **Public VPS (ACME)** | Publicly reachable server with a domain name | Point DNS `A`/`AAAA` at the VPS, set `CAMPFIRE_DOMAIN=campfire.example.com`, `CAMPFIRE_BIND_ADDR=0.0.0.0`, keep `tls { protocols tls1.3 }` in `Caddyfile` for automatic Let's Encrypt ACME, and keep `rtc.use_external_ip: true` in `livekit.yaml`. |
| **Local LAN (TOFU Pinning)** | Home lab / LAN party | Use `docker-compose.dev.yml` + `Caddyfile.dev` (`tls internal`) and pin the server certificate's `SHA-384` fingerprint via Trust-On-First-Use (TOFU) in clients rather than disabling TLS verification. |

---

## Firewall & Port Profile

| Port / Protocol | Required | Purpose |
| :---: | :---: | :--- |
| **`443/tcp`** | Yes | HTTPS REST, App WebSocket (`WSS /api/v1/ws`), and LiveKit signaling proxy (`WSS /livekit`) over PQ-Hybrid TLS 1.3 |
| **`80/tcp`** | Public VPS | HTTP-01 ACME certificate issuance & HTTPS redirect (not needed on Tailscale/LAN) |
| **`7882/udp`** | Yes | LiveKit **single-port UDP media mux** (all WebRTC audio/video/data streams) |
| **`7881/tcp`** | Yes | LiveKit WebRTC TCP fallback for restrictive networks |
| `3478/udp` | Optional | Embedded STUN/TURN UDP when hosting behind symmetric NAT |
| `5349/tcp` | Optional | TURN-over-TLS fallback for locked-down corporate/campus firewalls |

Keep PostgreSQL (`5432/tcp`), FastAPI (`8000/tcp`), and LiveKit HTTP (`7880/tcp`) **unpublished** on the internal Docker bridge networks (`edge_net` / `internal_db_net`). Caddy blocks external access to `/api/v1/webhooks/*` with `403 Forbidden`.

---

## Administration CLI (`campfire-admin`)

Run inside the running container via `docker compose exec api campfire-admin ...` (or locally with `uv run campfire-admin ...` and `CAMPFIRE_DATABASE_URL` set):

| Command | Description |
| :--- | :--- |
| `campfire-admin create-owner [--username U] [--display-name N] [--expires-hours 24]` | Idempotently seeds `server_settings`, `#general`, and `Forest Camp`, and mints a single-use `owner` bootstrap invite code. |
| `campfire-admin create-invite [--role member\|moderator\|admin\|owner] [--max-uses 1] [--expires-hours 72]` | Mints a high-entropy invite code. |
| `campfire-admin reset-password --username <user> [--expires-hours 24]` | Issues a one-time hashed admin reset token (`POST /api/v1/auth/admin-reset`) without ever setting or seeing a plaintext password. |
| `campfire-admin list-users` | Lists non-secret user metadata (`username`, `role`, `status`, `is_banned`, `created_at`). |
| `campfire-admin rotate-secret-key --old-key-env OLD --new-key-env NEW [--dry-run]` | Atomically rotates `CAMPFIRE_SECRET_KEY` across `server_identity.key.enc`, `server_settings.encrypted_server_secrets`, server-encrypted `moderation_logs`, `totp_secret_enc`, and `email_ciphertext` + `email_lookup_hmac`. Reads hex keys strictly from env vars. |
| `campfire-admin backup-keygen --out-pub PUB --out-priv PRIV` | Generates an offline Hybrid `X25519 + ML-KEM-768` backup keypair (`PRIV` written `0600`). |
| `campfire-admin backup --pub-key PUB --out FILE.cfbak` | Creates a streaming `CFBK` v1 `X25519 + ML-KEM-768` / `AES-256-GCM` encrypted backup archive with SHA-384 `manifest.json`. |
| `campfire-admin restore --priv-key PRIV --in FILE.cfbak --target-dir DIR` | Decapsulates, verifies every chunk AEAD + `is_final` marker + SHA-384 manifest digest, rejects path traversal/symlinks, and restores safely. |

---

## Upgrades, Secret Rotation & Offline PQ Backups

### Safe Upgrades (`scripts/upgrade.sh`)

Always upgrade with [`scripts/upgrade.sh`](./scripts/upgrade.sh). It takes a mandatory pre-migration `pg_dump` snapshot into `./backups/pre-upgrade-<timestamp>.sql.gz`, verifies gzip integrity (`gzip -t`), pulls pinned multi-arch images, builds/restarts services, runs `alembic upgrade head`, and prints exact rollback instructions:

```bash
./scripts/upgrade.sh
```

### Rotating `CAMPFIRE_SECRET_KEY`

To rotate `CAMPFIRE_SECRET_KEY` without ever putting secret keys in CLI history or `ps`:

```bash
export OLD_CAMPFIRE_SECRET_KEY="<current-hex-key>"
export NEW_CAMPFIRE_SECRET_KEY="$(openssl rand -hex 32)"

# 1. Verify all decryptions and inspect affected counts (no changes committed):
docker compose exec -e OLD_CAMPFIRE_SECRET_KEY -e NEW_CAMPFIRE_SECRET_KEY api \
  campfire-admin rotate-secret-key \
    --old-key-env OLD_CAMPFIRE_SECRET_KEY \
    --new-key-env NEW_CAMPFIRE_SECRET_KEY \
    --dry-run

# 2. Stop API traffic, run atomic rotation, update .env, and restart api:
docker compose stop api
docker compose run --rm --no-deps -e OLD_CAMPFIRE_SECRET_KEY -e NEW_CAMPFIRE_SECRET_KEY api \
  campfire-admin rotate-secret-key \
    --old-key-env OLD_CAMPFIRE_SECRET_KEY \
    --new-key-env NEW_CAMPFIRE_SECRET_KEY
# Update CAMPFIRE_SECRET_KEY in .env to NEW_CAMPFIRE_SECRET_KEY, then:
docker compose up -d api
unset OLD_CAMPFIRE_SECRET_KEY NEW_CAMPFIRE_SECRET_KEY
```

> **Rotation Impact:**
> * Server identity (`server_identity.key.enc`) is re-encrypted cleanly — the server's Hybrid `Ed25519 + ML-DSA-65` fingerprint **does not change**.
> * Opaque client-E2EE blobs in `moderation_logs.notes_encrypted` are left untouched byte-for-byte.
> * Active HS384 JWT access tokens are invalidated (clients refresh seamlessly using opaque refresh tokens).
> * Existing TOTP backup codes (`user_mfa_backup_codes`) are keyed via `HMAC-SHA384(CAMPFIRE_SECRET_KEY)` and cannot be re-hashed; affected users should regenerate backup codes after rotation.

### Offline Post-Quantum Encrypted Backups (`scripts/pq_backup.sh`)

Generate an offline `X25519 + ML-KEM-768` keypair (keep the private key **off the server**, e.g., on encrypted removable storage):

```bash
./scripts/pq_backup.sh keygen ./backup_pub.key ./backup_priv.key
# Move ./backup_priv.key offline; leave only ./backup_pub.key on the host.
```

Create a `CFBK` v1 encrypted backup containing the PostgreSQL dump, `/data/uploads` (symlinks skipped), `/data/server_identity.key.enc`, and a SHA-384 `manifest.json`:

```bash
./scripts/pq_backup.sh backup ./backup_pub.key "./backups/campfire-$(date -u +%Y%m%dT%H%M%SZ).cfbak"
```

Verify and restore into a clean staging directory (rejects tampered chunks, truncation, trailing bytes, path traversal, symlinks, and manifest digest mismatches):

```bash
./scripts/pq_backup.sh restore ./backup_priv.key ./backups/campfire-YYYYMMDDTHHMMSSZ.cfbak ./restore-staging
```

*(Note: `scripts/pq_backup.sh` runs `keygen`/`restore` as your host UID:GID and streams `backup` ciphertext from container `/tmp`, producing host-owned `0600` files without requiring UID `10001` permissions on host output directories.)*

Keep `CAMPFIRE_SECRET_KEY` and `server_identity.key.enc` safe—losing them breaks decryption of server secrets at rest and rotates the server's Hybrid `Ed25519 + ML-DSA-65` identity fingerprint shown to clients.

---

## Local Development, Testing & Load Bots

### Lint & Test Suite

```bash
uv sync
uv run ruff check src tests scripts alembic
uv run python -m pytest -v
```

To run Phase 1 API & zero-plaintext tests against a real PostgreSQL 16 database (after `uv run alembic upgrade head`):

```bash
CAMPFIRE_TEST_DATABASE_URL="postgresql+psycopg://campfire:campfire@localhost:5432/campfire_test" \
  uv run python -m pytest tests/test_api_phase1.py -v
```

Regenerate normative cross-language `CampfireCrypto` v1 test vectors (`tests/vectors/pqc_v1_vectors.json`):

```bash
uv run python scripts/generate_pqc_vectors.py
```

### Phase 0 Smoke Bot (`scripts/e2ee_smoke_bot.py`)

Verifies `/api/v1/info`, PQ identity fingerprint, `MEK` derivation, dev LiveKit JWT invariants, and canonical v1 transient packet framing:

```bash
uv run python scripts/e2ee_smoke_bot.py --server-url https://localhost --insecure
```

### 16-Participant E2EE Load Bot (`scripts/e2ee_load_bot.py`)

Registers 1 Owner + 15 synthetic bots (+ 1 overflow user) with real client-side `Argon2id` splits, Hybrid PQ keys, and `AES-256-GCM` vaults; distributes a real 32-byte `CEK` via Hybrid `X25519 + ML-KEM-768` envelopes; joins `Forest Camp` to `16/16` and asserts the **17th** participant receives `409 Conflict` (`Campfire Full`); posts E2EE sentinel messages; drops back to `0/16` on `/leave`; and runs an automated zero-plaintext full-database scan.

**In-process ASGI mode (no Docker or LiveKit daemon required):**

```bash
uv run python scripts/e2ee_load_bot.py --in-process --bots 15
```

**Live Docker Compose mode (with optional real LiveKit SFrame audio + `15 Hz` transforms):**

```bash
uv sync --extra bot   # only required for --with-livekit
uv run python scripts/e2ee_load_bot.py \
  --server-url https://localhost --insecure \
  --owner-invite "<owner-code>" \
  --bot-invite "<multi-use-bot-code>" \
  --bots 15 \
  --with-livekit \
  --database-url "postgresql+psycopg://campfire:<password>@localhost:5432/campfire"
```

---

## Security & Licensing Boundary

* **Copyright:** Copyright © Varda Labs, LLC.
* **License:** [`Apache-2.0`](./LICENSE).
* **Open-source hygiene:** `campfire-server` contains **zero** proprietary client code and **zero** raw `.glb`/art assets (only compact JSON seat/anchor room manifests).
* Report security issues privately via your deployment maintainer or repository security advisory channel before public disclosure. Never paste production `CAMPFIRE_SECRET_KEY`, LiveKit API secrets, JWTs, or database dumps into bug reports.

## Rich E2EE Capabilities & Optional Environment Variables

* **Encrypted Storage (`CAMPFIRE_UPLOADS_DIR=/data/uploads`):** Stores opaque `.enc` attachment blobs, `.preview.enc` thumbnails, and `emojis/<uuid>.enc` custom server emojis outside web roots (`0600`, `nosniff`, `CSP: default-src 'none'`, `Content-Disposition: attachment`). Caddy allows `55MB` on attachment upload routes while keeping `2MB` on all other `/api/*` endpoints.
* **TOTP MFA & Provisioning:** RFC 6238 TOTP enrollment/confirmation/disable, 10 single-use backup codes, `require_mfa_for_staff` enforcement, admin-provisioned `pending_claim` onboarding links (`POST /api/v1/admin/users/provision` + `POST /api/v1/auth/claim-account`), and full 3-tier RBAC (`/api/v1/admin/*`, channel CRUD, private-channel members, invites).
* **Optional SMTP Password-Reset Fallback (`CAMPFIRE_SMTP_*`):** Configure via environment variables or the in-app Admin Panel (stored encrypted inside `encrypted_server_secrets`, write-only). TLS/STARTTLS is mandatory when `CAMPFIRE_DEV_MODE=false`.
* **Rich E2EE Chat & Polls:** PQ-verified message edits, zero-knowledge soft-deletes (scrubbing ciphertext + unlinking attachments), cursor pagination, atomic `INSERT ... ON CONFLICT` unread counts, per-channel mute, device listing/revocation, opaque `HMAC-SHA384` reactions, and PQ-signed zero-knowledge polls.

---

## Documentation

* [`PROTOCOL.md`](./PROTOCOL.md) — Normative v0.5 wire contract: REST API, WebSocket events, `CampfireCrypto` v1 layouts, AAD/signature domains, `MEK` derivation, and transient packet framing.
* [`docs/adr/ADR-005-pqc-cryptography.md`](./docs/adr/ADR-005-pqc-cryptography.md) — Post-quantum cryptographic architecture, OpenSSL 3.5+ evaluation, and LiveKit SFrame cipher-suite analysis.

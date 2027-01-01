# campfire-server

Open-source (`Apache-2.0`), zero-knowledge, post-quantum self-hosted server for **Campfire**.

- **Current Milestone:** Phase 20 Complete (PQXDH Handshake, Multi-Hub Constellation Negotiation, and Zero-IP-Disclosure Relayed Calls)
- **Protocol:** [`PROTOCOL.md`](./PROTOCOL.md) v0.25
- **PQC Suite:** `mlkem768-mldsa65-aes256gcm-v1`
- **Alembic Head:** `0031_phase19_constellation_and_leases`
- **Architectures:** `linux/amd64` and `linux/arm64` (one async Uvicorn worker by default, or multi-worker Redis scale mode with `--profile scale`)

Campfire Server stores accounts, invite codes, encrypted key vaults, PQ public-key directories, and opaque message envelopes. It also stores channel metadata, federated DM leases, and moderation audit logs. LiveKit Server handles spatial voice, video calls, and avatar transforms as a zero-knowledge SFrame SFU.

---

## Architecture and Security Guarantees

```text
Client (Desktop / Pager / Godot 3D / Web PWA / Bot)
  │  TLS 1.3 (X25519MLKEM768 PQ-Hybrid)
  ▼
Caddy 2.10+  (:443/tcp, :80/tcp)
  ├── /api/v1/channels/*/attachments (+ previews, rooms, jukebox, avatars) ─► FastAPI (55 MB cap → /data/uploads/*.enc)
  ├── /api/*, /healthz, /.well-known/campfire-server ─► FastAPI / Uvicorn (api:8000, 2 MB cap) ──► PostgreSQL 16 (postgres:5432)
  ├── /api/v1/webhooks/* ─► 403 Forbidden externally (internal Docker network only)
  ├── /livekit/* ────────► LiveKit Server SFU (livekit:7880; media mux :7882/udp, :7881/tcp)
  └── / ─────────────────► Static campfire-web PWA bundle (/srv/web, strict WASM CSP)
```

| Layer | Primitive or Guarantee |
| :--- | :--- |
| **Transport (HTTP/WS)** | Caddy 2.10+ (Go 1.24+) uses PQ-hybrid **TLS 1.3 (`X25519MLKEM768`)** by default. |
| **Server and Device Signatures** | Hybrid **`Ed25519 + ML-DSA-65`** (NIST FIPS 204), raw concatenation, and `SHA-384` fingerprints. |
| **Key Encapsulation (`CEK` Envelopes)** | Hybrid **`X25519 + ML-KEM-768`** (NIST FIPS 203) with `HKDF-SHA384`. |
| **1:1 DM Ratchet** | Two-sided **`PQXDH + SPQR`** (`ratchet_header.pqxdh_init`, `8192 B` header cap) with optional Deniable DMs and Delete-on-Delivery. |
| **Group Key Distribution** | **`PQ-TreeKEM v2`** (`O(log N)` epoch rotation) and Merkle-verified history batches. |
| **Stored E2EE Objects and Vaults** | **`AES-256-GCM`** with per-object `HKDF-SHA384` keys and canonical AAD. |
| **Password and Recovery KDF** | Client **`Argon2id`** (`64 MiB`, `t=3`, `p=4`) splits into `auth_secret` and `vault_key`. The server hashes `auth_secret` again with `Argon2id`. |
| **Recovery Endpoint Privacy** | `POST /api/v1/auth/recovery/params` uses deterministic HMAC-derived salts so attackers cannot enumerate usernames. |
| **Server Secrets at Rest** | `AES-256-GCM` with `HKDF-SHA384(CAMPFIRE_SECRET_KEY)`. |
| **Zero-Plaintext Rule** | The server never receives plaintext messages, `vault_key`, `CEK`, `MEK`, or passwords. `CreateMessageRequest` rejects unknown fields (`extra="forbid"`). |

> **Note:** All stored data, vaults, and `CEK` envelopes use 256-bit `AES-256-GCM` with Hybrid Post-Quantum cryptography. Campfire sends a 256-bit `MEK` to LiveKit `KeyProvider`. Upstream LiveKit `libwebrtc` SFrame `ENCRYPTION_GCM` currently negotiates **`AES-128-GCM`** on live RTP media and data frames. Read [`docs/adr/ADR-005-pqc-cryptography.md`](./docs/adr/ADR-005-pqc-cryptography.md) §3 for details.

---

## Key Capabilities (Phases 0–20)

- **Encrypted Storage (`CAMPFIRE_UPLOADS_DIR=/data/uploads`):** The server stores `.enc` attachments, `.preview.enc` thumbnails, custom emojis, `.cfroom` packs, `.cfcart` cartridges, and jukebox tracks outside web roots (`0600`, `nosniff`, `CSP: default-src 'none'`, `Content-Disposition: attachment`). Upload routes allow `55 MB`. Other `/api/*` routes allow `2 MB`.
- **Curated Rooms, Booths, Sparks, and Traces (Phases 5.1, 6, 10, 11, and 12):** The server seeds `#general` and **2D Woodland Campfire (`retro_forest_camp_2d_v1`)**. Admins can add **2D Medieval Tavern**, **3D Forest Camp**, or validated `.cfroom` rooms. Includes Hearth Sparks, ephemeral Traces, Booths, Postures, Archived channels, and Bridged channels.
- **Tabletop OS and Portals (Phases 13 and 14):** The server stores PQ-signed `.cfcart` WebAssembly tabletop cartridges and encrypted tabletop session state. Supports Portals, Parties, Reachability policies, and PQ Contact Cards.
- **PQXDH + SPQR, Privacy, and Immortal Hearth (Phases 14.5, 15, and 16.5):** Supports two-sided PQXDH + SPQR 1:1 DMs, bucketed payload padding, Deniable DMs, and Delete-on-Delivery. Adds Hearth Keeper quorum shares, PQ-signed `DomainMigrationCertificate` cutover, and verifiable recovery backups.
- **Scale Mode and PQ-TreeKEM v2 (Phases 9.1 and 16):** Supports `PQ-TreeKEM v2` key trees, Merkle history batches, cursor pagination (`?paginated=true&limit=200`), `ETag`/`304`, and optional multi-worker Redis fan-out (`--profile scale`). Isolates `_ARGON2_EXECUTOR` from `_PQC_SIG_EXECUTOR`.
- **Federation, Multi-Hub Constellation, and Relayed Calls (Phases 8, 9, 18, 19, and 20):** Supports `.well-known/campfire-server`, Hybrid `Ed25519 + ML-DSA-65` S2S HTTP, Guest Passports (`gch`), and 1–2 hop peer gossip. Supports up to 5 Constellation Nexus hubs with `constellation_nexus_ids` 1-RTT voucher negotiation and `federated_dm_leases`. Supports zero-IP-disclosure relayed 1:1 federated voice and video calls through `/join-proxy`, WebSocket relay, and TURN-only ICE configuration.
- **Scoped Bots, AI Rails, and MFA (Phases 5.5 and 7):** Supports `users.is_bot = true` accounts with PQ device keys, slash commands, per-channel grants, RFC 6238 TOTP MFA, 10 backup codes, `require_mfa_for_staff`, and optional encrypted SMTP resets.
- **Caddy WebAssembly PQC CSP (Phase 9.5):** `Caddyfile` and `Caddyfile.dev` allow `script-src 'self' 'wasm-unsafe-eval'; worker-src 'self';` for `campfire-web`. They block `'unsafe-inline'` and `'unsafe-eval'`.

---

## Requirements

- **Self-hosting (Docker):** Docker Engine and Docker Compose v2. Container images include OpenSSL 3.5+ (`python:3.12-slim-trixie`), Caddy `2.10.2-alpine`, PostgreSQL `16-alpine`, and LiveKit Server `v1.14.0`.
- **Local development:** Python `3.12+`, [`uv`](https://docs.astral.sh/uv/), and **OpenSSL 3.5+** with native `ML-KEM-768` and `ML-DSA-65`.

---

## Clone the Repository

1. Clone `campfire-server` (`main` for releases, or `dev` for active development):

```bash
git clone --branch main https://github.com/omegamike84/campfire-server.git
cd campfire-server
```

To use a specific release tag instead of `main`, run `git checkout <release-tag>`.

2. Optional: Clone `campfire-web` next to `campfire-server` to serve the Web/PWA client:

```bash
cd ..
git clone --branch main https://github.com/omegamike84/campfire-web.git
cd campfire-server
```

---

## Install and Compile

### Production and Friend-Hosting (`docker-compose.yml`)

1. Copy the example environment file:

```bash
cp .env.example .env
```

2. Generate four strong secret values:

```bash
openssl rand -hex 32   # CAMPFIRE_SECRET_KEY
openssl rand -hex 24   # POSTGRES_PASSWORD
openssl rand -hex 12   # CAMPFIRE_LIVEKIT_API_KEY
openssl rand -hex 24   # CAMPFIRE_LIVEKIT_API_SECRET
```

3. Paste the four secret values into `.env`.
4. Detect your LAN IPv4 address and optional public IPv4 address:

```bash
./scripts/detect_external_ip.sh
```

The script prints snippets for `livekit.yaml` and `.env`. It does not modify any files.

5. Set these values in `.env`:
   - `CAMPFIRE_DOMAIN`: Your domain name or Tailscale MagicDNS hostname.
   - `CAMPFIRE_LIVEKIT_PUBLIC_URL=wss://<CAMPFIRE_DOMAIN>/livekit`
   - `CAMPFIRE_DEV_MODE=false` (`docker-compose.yml` enforces this value.)
6. Set `webhook.api_key` in [`livekit.yaml`](./livekit.yaml) to match `CAMPFIRE_LIVEKIT_API_KEY`.
7. Build and start the stack — choose either the **standard production build** (with optional AI companion sidecar) or the **no-AI production build** (omitting the AI sidecar and disabling AI capabilities):

#### Option A: Standard Production Build (Full Stack / With AI Companion Sidecar)

Starts PostgreSQL, LiveKit, FastAPI (`api`), Caddy, and (when `--profile companion` is passed) the opt-in BYOK AI companion sidecar:

```bash
# With the BYOK AI companion sidecar:
docker compose --profile companion up -d --build
```

If you want server-side or local Ollama LLM integration, configure `CAMPFIRE_OLLAMA_ALLOWLIST` in `.env` (for example `CAMPFIRE_OLLAMA_ALLOWLIST=http://host.docker.internal:11434`) and enable AI agents in Server Admin settings.

Optional: Add `--profile scale` for Redis-backed multi-worker mode (can be combined with `--profile companion`).

#### Option B: Production Build Without AI Sidecar / AI Capabilities

Starts the core E2EE messaging, rooms, voice/video, and federation stack with **no** AI companion container, **no** companion data volume created, and **no** outbound AI/Ollama access:

```bash
# Do NOT pass --profile companion:
docker compose up -d --build
```

Ensure these settings remain disabled/empty in `.env` and Server Admin:
- Leave `CAMPFIRE_OLLAMA_ALLOWLIST=` empty in `.env` (blocks all server-side/Ollama LLM host egress).
- Keep `ai_agents_enabled` set to `false` (the default) in Server Admin settings so `/api/v1/ai-agents` endpoints reject agent creation and invocation.

Optional: Add `--profile scale` for Redis-backed multi-worker mode without AI.

8. Run database migrations:

```bash
docker compose exec api alembic upgrade head
```

9. Create the single-use Owner invite code:

```bash
docker compose exec api campfire-admin create-owner --username alice --display-name Alice
```

10. Paste the printed invite code into your Campfire client. The client creates the password, 24-word Recovery Key, and PQ keypair locally.

**Note:** `docker-compose.yml` sets `security_opt: [no-new-privileges:true]` on all services. It runs `api` with `read_only: true` and `tmpfs: [/tmp:noexec,nosuid,nodev]`. Only `/data` is writable.

### Local Development Stack (`docker-compose.dev.yml`)

Build `campfire-web/dist` first if you want Caddy to serve the Web/PWA client at `https://localhost`.

1. Copy `.env.example` to `.env` if `.env` does not exist:

```bash
cp -n .env.example .env
```

**Note:** If port `443` is busy, set `CAMPFIRE_HTTPS_PORT=8443` and `CAMPFIRE_LIVEKIT_PUBLIC_URL=wss://localhost:8443/livekit` in `.env`.

2. Build and start the development stack:

```bash
docker compose -f docker-compose.dev.yml up -d --build
```

3. Run database migrations:

```bash
docker compose -f docker-compose.dev.yml exec api alembic upgrade head
```

4. Check PQ-hybrid TLS 1.3 (`X25519MLKEM768`), API info, health, and CSP headers:

```bash
openssl s_client -connect 127.0.0.1:443 -servername localhost -brief </dev/null
curl -sk https://localhost/api/v1/info | python3 -m json.tool
curl -sk https://localhost/healthz | python3 -m json.tool
curl -skI https://localhost/ | grep -i content-security-policy
```

5. Optional: Extract Caddy's internal root CA once for local client, SDK, or companion tests:

```bash
docker compose -f docker-compose.dev.yml cp caddy:/data/caddy/pki/authorities/local/root.crt /tmp/campfire-caddy-root.crt
```

6. Stop and remove the development stack and volumes when finished:

```bash
docker compose -f docker-compose.dev.yml down -v
```

### Local Python Install (Development and Testing)

1. Install Python dependencies into `.venv`:

```bash
uv sync
```

2. Install optional LiveKit bot dependencies only if you run `--with-livekit`:

```bash
uv sync --extra bot
```

---

## Upgrade After a Release

Use [`scripts/upgrade.sh`](./scripts/upgrade.sh) for every server upgrade. The script saves a mandatory `pg_dump` backup in `./backups/pre-upgrade-<timestamp>.sql.gz` and checks it with `gzip -t`. Then it pulls pinned images, rebuilds and restarts services, runs `alembic upgrade head`, and prints rollback commands.

1. Fetch and pull the latest `main` branch (or check out a release tag):

```bash
git fetch origin
git checkout main
git pull --ff-only origin main
```

To upgrade to a tagged release instead, run `git checkout <release-tag>`.

2. Compare `.env` with `.env.example` and check [`livekit.yaml`](./livekit.yaml) for new settings.
3. Run the safe upgrade script:

```bash
./scripts/upgrade.sh
```

**Note:** Pass `--compose-file docker-compose.dev.yml` to upgrade a development stack.

4. Verify that the server responds and shows the expected version:

```bash
curl -fsS https://<CAMPFIRE_DOMAIN>/healthz
curl -fsS https://<CAMPFIRE_DOMAIN>/api/v1/info
```

5. If you serve `campfire-web`, pull and rebuild `campfire-web` as described in [`../campfire-web/README.md`](../campfire-web/README.md).

---

## Deployment Modes

| Mode | Best Use | Key Settings |
| :--- | :--- | :--- |
| **Tailscale / Private VPN** *(Recommended without a domain)* | Friend groups without public DNS or port forwarding | Set `CAMPFIRE_DOMAIN=<node>.<tailnet>.ts.net` and `CAMPFIRE_BIND_ADDR=<tailscale-ip>`. Set `rtc.use_external_ip: false` in `livekit.yaml`. Add `internal` to the Caddyfile `tls` block, or use Tailscale TLS certs. |
| **Public VPS (ACME)** | Public server with a domain name | Point DNS `A`/`AAAA` records to the VPS. Set `CAMPFIRE_DOMAIN=campfire.example.com` and `CAMPFIRE_BIND_ADDR=0.0.0.0`. Keep `tls { protocols tls1.3 }` in `Caddyfile` for Let's Encrypt ACME. Keep `rtc.use_external_ip: true` in `livekit.yaml`. |
| **Local LAN (TOFU Pinning)** | Home lab or LAN party | Use `docker-compose.dev.yml` and `Caddyfile.dev` (`tls internal`). Pin the server certificate `SHA-384` fingerprint with TOFU in clients. Do not disable TLS verification. |

---

## Firewall and Port Profile

| Port / Protocol | Required | Purpose |
| :---: | :---: | :--- |
| **`443/tcp`** | Yes | HTTPS REST, WebSocket (`WSS /api/v1/ws`), and LiveKit signaling (`WSS /livekit`) over TLS 1.3. |
| **`80/tcp`** | Public VPS | HTTP-01 ACME certificates and HTTPS redirect (not needed on Tailscale or LAN). |
| **`7882/udp`** | Yes | LiveKit single-port UDP media mux for WebRTC audio, video, and data. |
| **`7881/tcp`** | Yes | LiveKit WebRTC TCP fallback for restrictive networks. |
| `3478/udp` | Optional | Embedded STUN/TURN UDP when behind symmetric NAT or relaying federated calls. |
| `5349/tcp` | Optional | TURN-over-TLS fallback for strict firewalls. |

Do not publish PostgreSQL (`5432/tcp`), FastAPI (`8000/tcp`), or LiveKit HTTP (`7880/tcp`). Keep them on the internal Docker bridge networks (`edge_net` and `internal_db_net`). Caddy returns `403 Forbidden` for external requests to `/api/v1/webhooks/*`.

---

## Administration CLI (`campfire-admin`)

Run commands inside Docker with `docker compose exec api campfire-admin ...`. For local runs, use `uv run campfire-admin ...` with `CAMPFIRE_DATABASE_URL` set.

| Command | Purpose |
| :--- | :--- |
| `campfire-admin create-owner [--username U] [--display-name N] [--expires-hours 24]` | Seeds `server_settings`, `#general`, and the default 2D Woodland Campfire (`retro_forest_camp_2d_v1`). Creates a single-use `owner` invite code. |
| `campfire-admin create-invite [--role member\|moderator\|admin\|owner] [--max-uses 1] [--expires-hours 72]` | Creates a high-entropy invite code. |
| `campfire-admin reset-password --username <user> [--expires-hours 24]` | Creates a one-time hashed admin reset token (`POST /api/v1/auth/admin-reset`). The server never sees a plaintext password. |
| `campfire-admin list-users` | Lists non-secret user fields (`username`, `role`, `status`, `is_banned`, `created_at`). |
| `campfire-admin rotate-secret-key --old-key-env OLD --new-key-env NEW [--dry-run]` | Rotates `CAMPFIRE_SECRET_KEY` atomically across server-encrypted database fields and `server_identity.key.enc`. Reads hex keys from environment variables only. |
| `campfire-admin backup-keygen --out-pub PUB --out-priv PRIV` | Creates an offline Hybrid `X25519 + ML-KEM-768` backup keypair. Writes `PRIV` with mode `0600`. |
| `campfire-admin backup --pub-key PUB --out FILE.cfbak` | Creates a streaming `CFBK` v1 encrypted backup archive with a `SHA-384` `manifest.json`. |
| `campfire-admin restore --priv-key PRIV --in FILE.cfbak --target-dir DIR` | Decapsulates and checks every chunk AEAD, `is_final` marker, and `SHA-384` digest. Rejects path traversal and symlinks. |

---

## Secret Rotation and Offline PQ Backups

### Rotate `CAMPFIRE_SECRET_KEY`

Store secret keys in environment variables so they stay out of CLI history and `ps` output.

1. Export the current key and generate a new key:

```bash
export OLD_CAMPFIRE_SECRET_KEY="<current-hex-key>"
export NEW_CAMPFIRE_SECRET_KEY="$(openssl rand -hex 32)"
```

2. Run a dry run to check all decryptions and counts:

```bash
docker compose exec -e OLD_CAMPFIRE_SECRET_KEY -e NEW_CAMPFIRE_SECRET_KEY api \
  campfire-admin rotate-secret-key \
    --old-key-env OLD_CAMPFIRE_SECRET_KEY \
    --new-key-env NEW_CAMPFIRE_SECRET_KEY \
    --dry-run
```

3. Stop the API container:

```bash
docker compose stop api
```

4. Run the atomic rotation:

```bash
docker compose run --rm --no-deps -e OLD_CAMPFIRE_SECRET_KEY -e NEW_CAMPFIRE_SECRET_KEY api \
  campfire-admin rotate-secret-key \
    --old-key-env OLD_CAMPFIRE_SECRET_KEY \
    --new-key-env NEW_CAMPFIRE_SECRET_KEY
```

5. Set `CAMPFIRE_SECRET_KEY` in `.env` to `NEW_CAMPFIRE_SECRET_KEY`.
6. Start the API container and clear the shell variables:

```bash
docker compose up -d api
unset OLD_CAMPFIRE_SECRET_KEY NEW_CAMPFIRE_SECRET_KEY
```

**Note:** Rotation re-encrypts `server_identity.key.enc` without changing the server Hybrid `Ed25519 + ML-DSA-65` fingerprint. It leaves client-E2EE `moderation_logs.notes_encrypted` blobs unchanged. Active HS384 JWT access tokens stop working, and clients refresh them with opaque refresh tokens. Existing TOTP backup codes (`user_mfa_backup_codes`) cannot be re-hashed; affected users must create new backup codes.

### Create and Restore Offline PQ Backups (`scripts/pq_backup.sh`)

1. Generate an offline `X25519 + ML-KEM-768` keypair:

```bash
./scripts/pq_backup.sh keygen ./backup_pub.key ./backup_priv.key
```

2. Move `./backup_priv.key` off the server (for example, to encrypted removable storage). Keep only `./backup_pub.key` on the server.
3. Create an encrypted `CFBK` v1 backup (PostgreSQL dump, `/data/uploads`, `/data/server_identity.key.enc`, and `SHA-384` `manifest.json`):

```bash
./scripts/pq_backup.sh backup ./backup_pub.key "./backups/campfire-$(date -u +%Y%m%dT%H%M%SZ).cfbak"
```

4. Verify and restore a backup into a clean staging directory:

```bash
./scripts/pq_backup.sh restore ./backup_priv.key ./backups/campfire-YYYYMMDDTHHMMSSZ.cfbak ./restore-staging
```

The restore command rejects tampered chunks, truncated files, trailing bytes, path traversal, symlinks, and manifest digest mismatches.

**Note:** `scripts/pq_backup.sh` runs `keygen` and `restore` with your host UID and GID. It streams backup ciphertext from container `/tmp` and writes host-owned `0600` files.

**Caution:** Protect `CAMPFIRE_SECRET_KEY` and `server_identity.key.enc`. If you lose them, you cannot decrypt server secrets at rest, and the server identity fingerprint changes.

---

## Testing and Load Bots

### Lint and Run Tests

```bash
.venv/bin/python -m ruff check src tests scripts alembic
.venv/bin/python -m pytest -q
docker compose --env-file .env.example config -q
```

**Note:** Use `.venv/bin/python -m ...` or `uv run python -m ...` to avoid stale console-script paths after moving the repository.

Run PostgreSQL integration tests against PostgreSQL 16 (after `uv run alembic upgrade head`):

```bash
CAMPFIRE_TEST_DATABASE_URL="postgresql+psycopg://campfire:campfire@localhost:5432/campfire_test" \
  uv run python -m pytest tests/test_api_phase1.py -v
```

Regenerate cross-language `CampfireCrypto` v1 test vectors (`tests/vectors/pqc_v1_vectors.json`):

```bash
uv run python scripts/generate_pqc_vectors.py
```

### Phase 0 Smoke Bot (`scripts/e2ee_smoke_bot.py`)

Verify `/api/v1/info`, PQ identity fingerprint, `MEK` derivation, dev LiveKit JWTs, and v1 packet framing:

```bash
uv run python scripts/e2ee_smoke_bot.py --server-url https://localhost --insecure
```

### 16-Participant E2EE Load Bot (`scripts/e2ee_load_bot.py`)

This bot registers 1 Owner, 15 bots, and 1 overflow user with real `Argon2id` splits, Hybrid PQ keys, and `AES-256-GCM` vaults. It wraps a 32-byte `CEK` with Hybrid `X25519 + ML-KEM-768` envelopes, fills `Forest Camp` to `16/16`, and checks that user 17 gets `409 Conflict`. Then it posts E2EE sentinel messages, drops occupancy to `0/16`, and runs a zero-plaintext database scan.

Run in-process ASGI mode (no Docker or LiveKit needed):

```bash
uv run python scripts/e2ee_load_bot.py --in-process --bots 15
```

Run against live Docker Compose (with optional LiveKit SFrame audio and `15 Hz` transforms):

```bash
uv run python scripts/e2ee_load_bot.py \
  --server-url https://localhost --insecure \
  --owner-invite "<owner-code>" \
  --bot-invite "<multi-use-bot-code>" \
  --bots 15 \
  --with-livekit \
  --database-url "postgresql+psycopg://campfire:<password>@localhost:5432/campfire"
```

---

## Security and Licensing

- **Copyright:** Copyright © Varda Labs, LLC.
- **License:** [`Apache-2.0`](./LICENSE).
- **Open-source boundary:** `campfire-server` contains zero proprietary client code and zero `.glb` art assets. It keeps only compact JSON room manifests.
- **Vulnerability reports:** Report security issues privately to your deployment maintainer or through repository security advisories. Do not paste `CAMPFIRE_SECRET_KEY`, LiveKit secrets, JWTs, or database dumps into bug reports.

## Documentation

- [`PROTOCOL.md`](./PROTOCOL.md) — Normative v0.25 wire specification for REST, WebSocket, `CampfireCrypto` v1, PQXDH + SPQR, PQ-TreeKEM v2, Constellation, Relayed Calls, Federation, and Discovery.
- [`docs/adr/ADR-005-pqc-cryptography.md`](./docs/adr/ADR-005-pqc-cryptography.md) — Post-quantum cryptography design, OpenSSL 3.5+ notes, and LiveKit SFrame analysis.

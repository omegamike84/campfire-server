# campfire-server

Open-source (`Apache-2.0`), zero-knowledge, post-quantum self-hosted backend for **Campfire**.

> **Current Milestone:** Phase 0 — Technical & Post-Quantum Crypto De-Risk Spike  
> **PQC Suite:** `mlkem768-mldsa65-aes256gcm-v1` (NIST FIPS 203 `ML-KEM-768` + `X25519`, NIST FIPS 204 `ML-DSA-65` + `Ed25519`, `AES-256-GCM`, `HKDF-SHA384`, `Argon2id`, over Caddy 2.10+ PQ-Hybrid TLS 1.3 `X25519MLKEM768`)

## Requirements

* **Local development:** Python 3.12+, [`uv`](https://docs.astral.sh/uv/), and **OpenSSL 3.5+** (`libcrypto` with native `ML-KEM-768` and `ML-DSA-65`).
* **Docker dev stack:** Docker Engine + Docker Compose v2 (ships OpenSSL 3.5+ inside `python:3.12-slim-trixie`, Caddy `2.10.2`, and LiveKit Server `v1.14.0`).

## Quick Start (Local Tests & Lint)

```bash
uv sync
uv run ruff check src tests scripts
uv run pytest -v
```

Regenerate cross-language `CampfireCrypto` v1 test vectors (`tests/vectors/pqc_v1_vectors.json`):

```bash
uv run python scripts/generate_pqc_vectors.py
```

## Quick Start (Phase 0 Docker Dev Stack)

```bash
cp .env.example .env
# Optional: set CAMPFIRE_HTTPS_PORT=8443 in .env if host port 443 is already in use.
docker compose -f docker-compose.dev.yml up -d --build
```

Verify PQ-Hybrid TLS 1.3 (`X25519MLKEM768`) negotiation and endpoints:

```bash
openssl s_client -connect 127.0.0.1:443 -servername localhost -brief </dev/null
curl -sk https://localhost/api/v1/info | python3 -m json.tool
curl -sk https://localhost/healthz | python3 -m json.tool
uv run python scripts/e2ee_smoke_bot.py --server-url https://localhost --insecure
```

Tear down cleanly:

```bash
docker compose -f docker-compose.dev.yml down -v
```

## Documentation

* [`PROTOCOL.md`](./PROTOCOL.md) — Phase 0 v0.1 REST, `CampfireCrypto` v1 wire format, `MEK` derivation, and transient data packet framing.
* [`docs/adr/ADR-005-pqc-cryptography.md`](./docs/adr/ADR-005-pqc-cryptography.md) — Post-quantum cryptographic architecture, OpenSSL 3.5+ vs `liboqs` evaluation, and LiveKit SFrame cipher-suite analysis.

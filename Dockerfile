# syntax=docker/dockerfile:1.7
# Multi-arch (linux/amd64, linux/arm64) Campfire Server image
# Debian Trixie ships OpenSSL 3.5+ natively with FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65).

FROM ghcr.io/astral-sh/uv:0.13 AS uv_bin

FROM python:3.12-slim-trixie AS runtime

COPY --from=uv_bin /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    FORWARDED_ALLOW_IPS="127.0.0.1" \
    PATH="/app/.venv/bin:${PATH}"

WORKDIR /app

# Create unprivileged runtime user and persistent encrypted-data directory.
# Keep /app owned by root:root (0755/0644); only /data is owned by campfire:campfire.
RUN groupadd --system --gid 10001 campfire \
    && useradd --system --uid 10001 --gid campfire --home-dir /app --shell /usr/sbin/nologin campfire \
    && mkdir -p /data \
    && chown campfire:campfire /data

COPY --chown=root:root pyproject.toml uv.lock* README.md LICENSE alembic.ini ./
COPY --chown=root:root alembic ./alembic
COPY --chown=root:root src ./src

RUN uv sync --frozen --no-dev --no-editable --no-cache \
    && chown -R root:root /app \
    && chmod -R u=rwX,go=rX /app

USER campfire

EXPOSE 8000

# Single async Uvicorn worker per BLUEPRINT.md V1 architecture
CMD ["sh", "-c", "exec uvicorn campfire_server.main:app --host 0.0.0.0 --port 8000 --workers 1 --ws-max-size 16384 --timeout-graceful-shutdown 10 --timeout-keep-alive 30 --proxy-headers --forwarded-allow-ips \"${FORWARDED_ALLOW_IPS:-127.0.0.1}\""]

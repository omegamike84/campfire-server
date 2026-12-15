# syntax=docker/dockerfile:1.7
# Multi-arch (linux/amd64, linux/arm64) Tavern Server image
# Debian Trixie ships OpenSSL 3.5+ natively with FIPS 203 (ML-KEM-768) & FIPS 204 (ML-DSA-65).

FROM ghcr.io/astral-sh/uv:0.13 AS uv_bin

FROM python:3.12-slim-trixie AS runtime

COPY --from=uv_bin /uv /usr/local/bin/uv

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    UV_COMPILE_BYTECODE=1 \
    UV_LINK_MODE=copy \
    PATH="/app/.venv/bin:${PATH}"

WORKDIR /app

# Create unprivileged runtime user and persistent encrypted-data directory.
# Keep /app owned by root:root (0755/0644); only /data is owned by tavern:tavern.
RUN groupadd --system --gid 10001 tavern \
    && useradd --system --uid 10001 --gid tavern --home-dir /app --shell /usr/sbin/nologin tavern \
    && mkdir -p /data \
    && chown tavern:tavern /data

COPY --chown=root:root pyproject.toml uv.lock* README.md LICENSE ./
COPY --chown=root:root src ./src

RUN uv sync --frozen --no-dev --no-editable \
    && chown -R root:root /app \
    && chmod -R u=rwX,go=rX /app

USER tavern

EXPOSE 8000

# Single async Uvicorn worker per BLUEPRINT.md V1 architecture
CMD ["uvicorn", "tavern_server.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "1", "--proxy-headers"]

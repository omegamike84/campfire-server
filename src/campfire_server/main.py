"""Phase 0 Minimal FastAPI Spike for campfire-server.

Exposes:
- ``GET /api/v1/info`` — pre-auth server discovery & Hybrid Ed25519+ML-DSA-65 identity key
- ``GET /healthz`` — service & LiveKit reachability probe (zero secret leakage)
- ``POST /api/v1/dev/livekit-token`` — Phase 0 dev-only 10-minute LiveKit JWT minter
  (registered ONLY when ``CAMPFIRE_DEV_MODE=true``)
"""

from __future__ import annotations

import base64
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Literal
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Response, status
from livekit import api as livekit_api
from pydantic import BaseModel, Field

from campfire_server.config import Settings
from campfire_server.logging_config import configure_logging
from campfire_server.pqc import (
    HYBRID_SIG_PRIV_LEN,
    PQC_SUITE_VERSION,
    HybridSigKeypair,
    decrypt_server_secret,
    encrypt_server_secret,
    get_pqc_backend,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_public_from_private,
)

logger = logging.getLogger("campfire_server")

_SERVER_IDENTITY_PURPOSE = "server_sig_private_key"
_LIVEKIT_TOKEN_TTL_SECONDS = 600
_HEX_SHA384_RE = re.compile(r"^[0-9a-fA-F]{96}$")
_ROLE_TYPE = Literal["owner", "admin", "moderator", "member"]


class ServerInfoResponse(BaseModel):
    server_version: str
    api_version: str
    min_client_version: str
    pqc_suite_version: str
    server_sig_public_key: str
    server_sig_fingerprint_sha384: str
    community_name: str
    require_invite: bool
    capabilities: list[str]
    scene_ids: list[str]


class HealthChecks(BaseModel):
    app: Literal["ok"]
    livekit: Literal["ok", "unreachable", "unconfigured"]


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    checks: HealthChecks


class DevLiveKitTokenRequest(BaseModel):
    channel_id: UUID
    user_id: UUID
    device_id: UUID
    display_name: Annotated[str, Field(min_length=1, max_length=64)]
    ik_fingerprint: Annotated[str, Field(min_length=96, max_length=96)]
    role: _ROLE_TYPE = "member"
    current_key_epoch: Annotated[int, Field(ge=1)] = 1


class DevLiveKitTokenResponse(BaseModel):
    livekit_url: str
    token: str
    room_name: str
    expires_in_seconds: int
    current_key_epoch: int


def _load_or_create_server_identity(settings: Settings) -> HybridSigKeypair:
    """Load persistent encrypted Hybrid Ed25519+ML-DSA-65 server identity key, or generate one."""
    key_path: Path | None = settings.server_key_path
    if key_path is None:
        return sig_keygen()

    if key_path.exists():
        encrypted = key_path.read_bytes()
        priv_bytes = decrypt_server_secret(
            settings.secret_key_bytes,
            _SERVER_IDENTITY_PURPOSE,
            encrypted,
        )
        if len(priv_bytes) != HYBRID_SIG_PRIV_LEN:
            raise RuntimeError("Corrupted server identity key length")
        pub_bytes = sig_public_from_private(priv_bytes)
        return HybridSigKeypair(public_key=pub_bytes, private_key=priv_bytes)

    keypair = sig_keygen()
    encrypted = encrypt_server_secret(
        settings.secret_key_bytes,
        _SERVER_IDENTITY_PURPOSE,
        keypair.private_key,
    )
    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = key_path.with_suffix(key_path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encrypted)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, key_path)
    return keypair


async def _probe_livekit_health(
    client: httpx.AsyncClient,
    internal_url: str | None,
    timeout_s: float,
) -> Literal["ok", "unreachable", "unconfigured"]:
    if not internal_url:
        return "unconfigured"
    probe_url = internal_url.rstrip("/") + "/"
    try:
        resp = await client.get(probe_url, timeout=timeout_s)
        if resp.status_code < 500:
            return "ok"
        return "unreachable"
    except httpx.HTTPError:
        return "unreachable"


def create_app(settings: Settings | None = None) -> FastAPI:
    """Construct the Phase 0 FastAPI application."""
    cfg = settings or Settings()
    configure_logging(cfg.log_level)

    # Eagerly verify OpenSSL 3.5+ PQC support at startup.
    backend = get_pqc_backend()
    server_identity = _load_or_create_server_identity(cfg)
    server_pub_b64 = base64.b64encode(server_identity.public_key).decode("ascii")
    server_fp_hex = sig_fingerprint_sha384(server_identity.public_key).hex()

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        async with httpx.AsyncClient() as http_client:
            app.state.http_client = http_client
            logger.info(
                "campfire-server Phase 0 started",
                extra={
                    "server_version": cfg.server_version,
                    "pqc_suite_version": PQC_SUITE_VERSION,
                    "openssl_version": backend.version,
                    "server_sig_fingerprint_sha384": server_fp_hex,
                    "dev_mode": cfg.dev_mode,
                },
            )
            yield

    app = FastAPI(
        title="Campfire Server",
        version=cfg.server_version,
        docs_url="/api/docs" if cfg.dev_mode else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if cfg.dev_mode else None,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.server_identity = server_identity
    app.state.server_sig_public_key_b64 = server_pub_b64
    app.state.server_sig_fingerprint_sha384 = server_fp_hex

    @app.get("/api/v1/info", response_model=ServerInfoResponse, tags=["discovery"])
    async def get_server_info() -> ServerInfoResponse:
        return ServerInfoResponse(
            server_version=cfg.server_version,
            api_version=cfg.api_version,
            min_client_version=cfg.min_client_version,
            pqc_suite_version=PQC_SUITE_VERSION,
            server_sig_public_key=server_pub_b64,
            server_sig_fingerprint_sha384=server_fp_hex,
            community_name=cfg.community_name,
            require_invite=cfg.require_invite,
            capabilities=list(cfg.capabilities),
            scene_ids=list(cfg.scene_ids),
        )

    @app.get("/healthz", response_model=HealthResponse, tags=["health"])
    async def get_healthz(response: Response) -> HealthResponse:
        http_client: httpx.AsyncClient | None = getattr(app.state, "http_client", None)
        if http_client is None:
            async with httpx.AsyncClient() as ephemeral_client:
                lk_status = await _probe_livekit_health(
                    ephemeral_client,
                    cfg.livekit_internal_url,
                    cfg.livekit_health_timeout_s,
                )
        else:
            lk_status = await _probe_livekit_health(
                http_client,
                cfg.livekit_internal_url,
                cfg.livekit_health_timeout_s,
            )

        overall: Literal["ok", "degraded"] = (
            "ok" if lk_status in ("ok", "unconfigured") else "degraded"
        )
        if overall != "ok":
            response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthResponse(
            status=overall,
            checks=HealthChecks(app="ok", livekit=lk_status),
        )

    if cfg.dev_mode:

        @app.post(
            "/api/v1/dev/livekit-token",
            response_model=DevLiveKitTokenResponse,
            tags=["dev"],
        )
        async def mint_dev_livekit_token(
            payload: DevLiveKitTokenRequest,
        ) -> DevLiveKitTokenResponse:
            if not _HEX_SHA384_RE.fullmatch(payload.ik_fingerprint):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="ik_fingerprint must be a 96-character hex SHA-384 digest",
                )
            api_secret = cfg.livekit_api_secret.get_secret_value()
            if not cfg.livekit_api_key or not api_secret:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="LiveKit credentials are not configured",
                )

            room_name = f"channel:{payload.channel_id}"
            # Compact Participant Attributes only — never embed multi-KB PQ keys in JWTs.
            attributes = {
                "user_id": str(payload.user_id),
                "device_id": str(payload.device_id),
                "ik_fingerprint": payload.ik_fingerprint.lower(),
                "display_name": payload.display_name,
                "role": payload.role,
                "seat_id": "",
                "toast_active": "false",
            }
            grants = livekit_api.VideoGrants(
                room_join=True,
                room=room_name,
                can_publish=True,
                can_subscribe=True,
                can_publish_data=True,
                can_update_own_metadata=False,
            )
            token = (
                livekit_api.AccessToken(cfg.livekit_api_key, api_secret)
                .with_identity(str(payload.user_id))
                .with_name(payload.display_name)
                .with_ttl(timedelta(seconds=_LIVEKIT_TOKEN_TTL_SECONDS))
                .with_attributes(attributes)
                .with_grants(grants)
                .to_jwt()
            )
            return DevLiveKitTokenResponse(
                livekit_url=cfg.livekit_public_url,
                token=token,
                room_name=room_name,
                expires_in_seconds=_LIVEKIT_TOKEN_TTL_SECONDS,
                current_key_epoch=payload.current_key_epoch,
            )

    return app


app = create_app()

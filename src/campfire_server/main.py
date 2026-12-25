"""FastAPI application factory for campfire-server (Phase 0 + Phase 1).

Core endpoints:
- ``GET /api/v1/info`` — pre-auth server discovery & Hybrid Ed25519+ML-DSA-65 identity key
- ``GET /healthz`` — service & LiveKit reachability probe (zero secret leakage)
- ``POST /api/v1/dev/livekit-token`` — Phase 0 dev-only 10-minute LiveKit JWT minter
  (registered ONLY when ``CAMPFIRE_DEV_MODE=true``)
- ``/api/v1/auth/*`` — registration, login-challenge, login, refresh rotation, recovery, admin-reset
- ``/api/v1/keys/*``, ``/api/v1/users/{id}/keys``, ``/api/v1/channels/{id}/keys`` — PQ key directory
- ``/api/v1/channels/*`` — channels, monotonic epochs, and PQ-wrapped CEK envelopes
- ``/api/v1/channels/{id}/messages`` — zero-plaintext ciphertext-only messages
- ``/api/v1/avatars/presets`` — strict allowlisted modular avatar recipes
- ``/api/v1/invites`` — owner/admin invite management
"""

from __future__ import annotations

import base64
import logging
import os
import re
from contextlib import asynccontextmanager
from datetime import timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Request, Response, status
from livekit import api as livekit_api
from pydantic import BaseModel, Field
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from campfire_server.config import Settings
from campfire_server.db.bootstrap import ensure_server_initialized
from campfire_server.db.models import ServerSettings
from campfire_server.db.session import create_engine_and_sessionmaker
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
from campfire_server.rooms import (
    LiveKitService,
    LiveKitServiceProtocol,
    RoomManifestRegistry,
    RoomStateManager,
)
from campfire_server.routers import (
    admin,
    attachments,
    auth,
    avatars,
    channels,
    emojis,
    invites,
    keys,
    messages,
    polls,
    reactions,
    read_states,
    rooms,
    webhooks,
    ws,
)
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.smtp import is_smtp_configured
from campfire_server.ws_hub import AppWsHub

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
    max_stream_bitrate_kbps: int = 6000
    max_concurrent_streams: int = 4
    capabilities: list[str]
    scene_ids: list[str]
    has_server_icon: bool = False
    icon_sha256: str | None = None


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


def create_app(
    settings: Settings | None = None,
    *,
    session_factory: Any = None,
    livekit_service: LiveKitServiceProtocol | None = None,
    room_manifests: RoomManifestRegistry | None = None,
    room_state: RoomStateManager | None = None,
    ws_hub: AppWsHub | None = None,
) -> FastAPI:
    """Construct the FastAPI application with optional injected services."""
    cfg = settings or Settings()
    configure_logging(cfg.log_level)

    # Eagerly verify OpenSSL 3.5+ PQC support at startup.
    backend = get_pqc_backend()
    server_identity = _load_or_create_server_identity(cfg)
    server_pub_b64 = base64.b64encode(server_identity.public_key).decode("ascii")
    server_fp_hex = sig_fingerprint_sha384(server_identity.public_key).hex()

    db_engine: AsyncEngine | None = None
    active_session_factory = session_factory
    if active_session_factory is None and "database_url" in cfg.model_fields_set:
        db_engine, active_session_factory = create_engine_and_sessionmaker(cfg.database_url)

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        if active_session_factory is not None:
            try:
                async with active_session_factory() as db_session:
                    await ensure_server_initialized(
                        db_session, cfg, server_identity.public_key
                    )
            except (SQLAlchemyError, OSError) as exc:
                logger.warning(
                    "database bootstrap skipped at startup; run migrations if pending",
                    extra={"error": type(exc).__name__},
                )

        async with httpx.AsyncClient() as http_client:
            app.state.http_client = http_client
            logger.info(
                "campfire-server started",
                extra={
                    "server_version": cfg.server_version,
                    "pqc_suite_version": PQC_SUITE_VERSION,
                    "openssl_version": backend.version,
                    "server_sig_fingerprint_sha384": server_fp_hex,
                    "dev_mode": cfg.dev_mode,
                    "db_configured": active_session_factory is not None,
                },
            )
            yield

        lk_aclose = getattr(app.state.livekit_service, "aclose", None)
        if callable(lk_aclose):
            await lk_aclose()

        if db_engine is not None:
            await db_engine.dispose()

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
    app.state.db_engine = db_engine
    app.state.db_session_factory = active_session_factory
    app.state.rate_limiter = SlidingWindowRateLimiter()
    app.state.room_manifests = room_manifests or RoomManifestRegistry(cfg.room_manifests_dir)
    app.state.room_state = room_state or RoomStateManager()
    app.state.ws_hub = ws_hub or AppWsHub()
    app.state.livekit_service = livekit_service or LiveKitService(cfg)

    @app.get("/api/v1/info", response_model=ServerInfoResponse, tags=["discovery"])
    async def get_server_info() -> ServerInfoResponse:
        server_cfg: ServerSettings | None = None
        db_factory = getattr(app.state, "db_session_factory", None)
        if db_factory is not None:
            try:
                async with db_factory() as db_session:
                    server_cfg = await db_session.get(ServerSettings, 1)
            except (SQLAlchemyError, OSError):
                server_cfg = None

        caps = list(cfg.capabilities)
        if "mfa_totp" not in caps:
            caps.append("mfa_totp")
        if is_smtp_configured(cfg, server_cfg) and "smtp_reset" not in caps:
            caps.append("smtp_reset")

        has_icon = bool(server_cfg and server_cfg.icon_bytes and server_cfg.icon_sha256)
        return ServerInfoResponse(
            server_version=cfg.server_version,
            api_version=cfg.api_version,
            min_client_version=cfg.min_client_version,
            pqc_suite_version=PQC_SUITE_VERSION,
            server_sig_public_key=server_pub_b64,
            server_sig_fingerprint_sha384=server_fp_hex,
            community_name=server_cfg.community_name if server_cfg else cfg.community_name,
            require_invite=server_cfg.require_invite if server_cfg else cfg.require_invite,
            max_stream_bitrate_kbps=server_cfg.max_stream_bitrate_kbps if server_cfg else 6000,
            max_concurrent_streams=server_cfg.max_concurrent_streams if server_cfg else 4,
            capabilities=caps,
            scene_ids=list(cfg.scene_ids),
            has_server_icon=has_icon,
            icon_sha256=server_cfg.icon_sha256 if (server_cfg and has_icon) else None,
        )

    @app.get("/api/v1/server-icon", tags=["discovery"])
    async def get_server_icon(request: Request) -> Response:
        server_cfg: ServerSettings | None = None
        db_factory = getattr(app.state, "db_session_factory", None)
        if db_factory is not None:
            try:
                async with db_factory() as db_session:
                    server_cfg = await db_session.get(ServerSettings, 1)
            except (SQLAlchemyError, OSError):
                server_cfg = None
        if server_cfg is None or not server_cfg.icon_bytes or not server_cfg.icon_sha256:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No server icon configured",
            )
        etag = f'"{server_cfg.icon_sha256}"'
        headers = {
            "ETag": etag,
            "Cache-Control": "public, max-age=300",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        }
        if request.headers.get("if-none-match", "").strip() == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
        return Response(
            content=server_cfg.icon_bytes,
            media_type=server_cfg.icon_mime or "image/png",
            headers=headers,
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

    # Register Phase 1 REST & WebSocket routers.
    app.include_router(auth.router)
    app.include_router(keys.router)
    app.include_router(channels.router)
    app.include_router(messages.router)
    app.include_router(attachments.router)
    app.include_router(reactions.router)
    app.include_router(polls.router)
    app.include_router(emojis.router)
    app.include_router(read_states.router)
    app.include_router(rooms.router)
    app.include_router(webhooks.router)
    app.include_router(ws.router)
    app.include_router(avatars.router)
    app.include_router(invites.router)
    app.include_router(admin.router)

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

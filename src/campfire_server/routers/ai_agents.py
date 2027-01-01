"""Phase 7 Wave 1: opt-in AI agent rails, encrypted BYOK secrets, runtime & privacy APIs."""

from __future__ import annotations

import asyncio
import json
import os
import re
import ssl
import time
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal
from urllib.parse import quote, urlsplit, urlunsplit
from uuid import UUID, uuid4

import httpcore
import httpx
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    AiAgentConfig,
    AiMemoryRequest,
    BotChannelGrant,
    BotCommand,
    BotToken,
    Channel,
    ChannelMember,
    ModerationLog,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.pqc import (
    ARGON2_SALT_LEN,
    decrypt_server_secret,
    encrypt_server_secret,
)
from campfire_server.routers.bots import BotUserPublic, _bot_user_to_public
from campfire_server.routers.channels import (
    _channel_to_public,
    _load_channel_ai_agents_map,
    _load_channel_bots_map,
    _load_channel_bridges_map,
)
from campfire_server.routers.schemas import AiAgentBadgePublic, BridgeBadgePublic
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_current_auth_allow_unregistered_bot,
    get_db,
    invalidate_auth_cache,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.server_secrets import (
    AI_AGENT_API_KEY_PURPOSE,
    AI_AGENT_SOUL_MD_PURPOSE,
    encrypt_mod_log_note,
)
from campfire_server.security.ssrf import (
    SsrfValidationError,
    is_host_in_ollama_allowlist,
    validate_and_resolve_provider_endpoint,
)
from campfire_server.security.tokens import generate_bot_token
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1", tags=["ai_agents"])

AiProviderKind = Literal[
    "gemini",
    "anthropic",
    "xai",
    "openai",
    "ollama",
    "openrouter",
    "openai_compat",
]
AiProviderType = Literal["cloud", "local"]
AiInvocationMode = Literal["explicit", "passive"]

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$|^[a-z0-9]{2}$")
_ALLOWED_ACTIONS: frozenset[str] = frozenset(
    {"remind", "create_poll", "summarize_thread", "toy_event"}
)
_DEFAULT_PROVIDER_LABELS: dict[str, str] = {
    "gemini": "Gemini",
    "anthropic": "Anthropic",
    "xai": "xAI",
    "openai": "OpenAI",
    "ollama": "Ollama",
    "openrouter": "OpenRouter",
    "openai_compat": "OpenAI-Compatible",
}
_DEFAULT_PROBE_URLS: dict[str, str] = {
    "gemini": "https://generativelanguage.googleapis.com/v1beta/models",
    "anthropic": "https://api.anthropic.com/v1/models",
    "xai": "https://api.x.ai/v1/models",
    "openai": "https://api.openai.com/v1/models",
    "openrouter": "https://openrouter.ai/api/v1/models",
}
_MAX_API_KEY_CHARS = 4096
_MAX_SOUL_MD_BYTES = 65_536
_MAX_MEMORY_RESPONSE_BYTES = 16_384
_MAX_MODELS_RESPONSE_BYTES = 4 * 1024 * 1024
_MAX_RETURNED_MODELS = 500
_COMPANION_SEEN_TTL_SECONDS = 120.0
_HANDSHAKE_TIMEOUT_SECONDS = 8.0
_BEARER_RE = re.compile(r"(Bearer\s+)[A-Za-z0-9._\-+/=]+", re.IGNORECASE)
_API_KEY_HEADER_RE = re.compile(
    r"((?:x-api-key|x-goog-api-key)\s*[:=]\s*['\"]?)[A-Za-z0-9._\-+/=]+",
    re.IGNORECASE,
)


# ---------------------------------------------------------------------------
# Wire Schemas
# ---------------------------------------------------------------------------


class AiAgentAdminPublic(BaseModel):
    """Admin view of an AI agent (NEVER includes plaintext api_key or soul_md)."""

    bot_user_id: UUID
    username: str
    display_name: str
    handle: str
    enabled: bool
    provider_kind: AiProviderKind
    provider_type: AiProviderType
    provider_label: str
    model_name: str
    endpoint_url: str | None = None
    allow_local_endpoint: bool = False
    has_api_key: bool = False
    has_soul_md: bool = False
    invocation_mode: AiInvocationMode = "explicit"
    daily_token_cap: int
    monthly_token_cap: int
    user_cooldown_seconds: int
    allowed_actions: list[str]
    memory_enabled: bool
    tokens_used_today: int
    tokens_used_month: int
    usage_day: str | None = None
    usage_month: str | None = None
    granted_channel_ids: list[UUID] = Field(default_factory=list)
    companion_connected: bool = False
    updated_at: datetime


class CreateAiAgentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=2, max_length=64)]
    display_name: Annotated[str, Field(min_length=1, max_length=64)]
    token_label: Annotated[str, Field(min_length=1, max_length=64)] = "companion"  # noqa: S105
    expires_in_days: int | None = Field(default=None, ge=1, le=3650)
    enabled: bool = False
    provider_kind: AiProviderKind
    provider_type: AiProviderType | None = None
    provider_label: str | None = Field(default=None, min_length=1, max_length=48)
    model_name: Annotated[str, Field(min_length=1, max_length=128)]
    endpoint_url: str | None = Field(default=None, max_length=512)
    allow_local_endpoint: bool = False
    api_key: str | None = Field(default=None, max_length=_MAX_API_KEY_CHARS)
    soul_md: str | None = Field(default=None, max_length=_MAX_SOUL_MD_BYTES)
    invocation_mode: AiInvocationMode = "explicit"
    daily_token_cap: int = Field(default=50000, ge=1000, le=10_000_000)
    monthly_token_cap: int = Field(default=1000000, ge=1000, le=100_000_000)
    user_cooldown_seconds: int = Field(default=10, ge=0, le=3600)
    allowed_actions: list[str] = Field(default_factory=lambda: ["summarize_thread", "remind"])
    memory_enabled: bool = True

    @field_validator("username")
    @classmethod
    def _validate_username(cls, value: str) -> str:
        cleaned = value.strip().lower()
        if not _USERNAME_RE.fullmatch(cleaned):
            raise ValueError(
                "username must be 2-64 lowercase characters (a-z, 0-9, '.', '_', '-')"
            )
        return cleaned

    @field_validator("display_name", "model_name")
    @classmethod
    def _validate_non_empty(cls, value: str) -> str:
        cleaned = value.strip()
        if not cleaned:
            raise ValueError("field cannot be empty")
        return cleaned

    @field_validator("allowed_actions")
    @classmethod
    def _validate_actions(cls, value: list[str]) -> list[str]:
        return _normalize_allowed_actions(value)

    @field_validator("soul_md")
    @classmethod
    def _validate_soul_md(cls, value: str | None) -> str | None:
        if value is not None and len(value.encode("utf-8")) > _MAX_SOUL_MD_BYTES:
            raise ValueError(f"soul_md exceeds {_MAX_SOUL_MD_BYTES} UTF-8 bytes")
        return value


class CreateAiAgentResponse(BaseModel):
    agent: AiAgentAdminPublic
    bot: BotUserPublic
    token_id: UUID
    token_prefix: str
    token: str
    device_id: UUID


class UpdateAiAgentRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool | None = None
    provider_kind: AiProviderKind | None = None
    provider_type: AiProviderType | None = None
    provider_label: str | None = Field(default=None, min_length=1, max_length=48)
    model_name: str | None = Field(default=None, min_length=1, max_length=128)
    endpoint_url: str | None = Field(default=None, max_length=512)
    allow_local_endpoint: bool | None = None
    api_key: str | None = Field(default=None, max_length=_MAX_API_KEY_CHARS)
    clear_api_key: bool = False
    soul_md: str | None = Field(default=None, max_length=_MAX_SOUL_MD_BYTES)
    clear_soul_md: bool = False
    invocation_mode: AiInvocationMode | None = None
    daily_token_cap: int | None = Field(default=None, ge=1000, le=10_000_000)
    monthly_token_cap: int | None = Field(default=None, ge=1000, le=100_000_000)
    user_cooldown_seconds: int | None = Field(default=None, ge=0, le=3600)
    allowed_actions: list[str] | None = None
    memory_enabled: bool | None = None

    @field_validator("allowed_actions")
    @classmethod
    def _validate_actions(cls, value: list[str] | None) -> list[str] | None:
        if value is None:
            return None
        return _normalize_allowed_actions(value)

    @field_validator("soul_md")
    @classmethod
    def _validate_soul_md(cls, value: str | None) -> str | None:
        if value is not None and len(value.encode("utf-8")) > _MAX_SOUL_MD_BYTES:
            raise ValueError(f"soul_md exceeds {_MAX_SOUL_MD_BYTES} UTF-8 bytes")
        return value


class AiHandshakeResponse(BaseModel):
    ok: bool
    provider_kind: AiProviderKind
    provider_type: AiProviderType
    model_name: str
    latency_ms: float
    error: str | None = None


class AiCompanionStatusResponse(BaseModel):
    ai_agents_enabled: bool
    configured_agent_count: int
    connected_companion_count: int
    companion_detected: bool
    connected_bot_ids: list[UUID] = Field(default_factory=list)


class ListAiProviderModelsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    provider_kind: AiProviderKind
    endpoint_url: str | None = Field(default=None, max_length=512)
    allow_local_endpoint: bool = False
    api_key: str | None = Field(default=None, max_length=_MAX_API_KEY_CHARS)


class ListAiProviderModelsResponse(BaseModel):
    ok: bool
    provider_kind: AiProviderKind
    models: list[str] = Field(default_factory=list)
    latency_ms: float
    error: str | None = None


class BotAiConfigResponse(BaseModel):
    """Runtime configuration delivered strictly to the owning companion bot over PQ TLS."""

    bot_user_id: UUID
    enabled: bool
    provider_kind: AiProviderKind
    provider_type: AiProviderType
    provider_label: str
    model_name: str
    endpoint_url: str | None = None
    allow_local_endpoint: bool
    api_key: str | None = None
    soul_md: str | None = None
    invocation_mode: AiInvocationMode
    daily_token_cap: int
    monthly_token_cap: int
    user_cooldown_seconds: int
    allowed_actions: list[str]
    memory_enabled: bool
    tokens_used_today: int
    tokens_used_month: int
    usage_day: str | None = None
    usage_month: str | None = None
    budget_exceeded: bool
    updated_at: datetime


class RecordAiUsageRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tokens_delta: int = Field(ge=1, le=1_000_000)


class RecordAiUsageResponse(BaseModel):
    tokens_used_today: int
    tokens_used_month: int
    daily_token_cap: int
    monthly_token_cap: int
    budget_exceeded: bool


class AiMemoryRequestPublic(BaseModel):
    id: UUID
    bot_user_id: UUID
    user_id: UUID
    action: Literal["view", "forget", "ban_purge"]
    status: Literal["pending", "fulfilled"]
    response_json: dict[str, Any] | None = None
    created_at: datetime
    fulfilled_at: datetime | None = None


class FulfillAiMemoryRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    response_json: dict[str, Any] | None = None

    @field_validator("response_json")
    @classmethod
    def _validate_response_json(cls, value: dict[str, Any] | None) -> dict[str, Any] | None:
        if value is None:
            return None
        try:
            encoded = json.dumps(
                value, separators=(",", ":"), ensure_ascii=False, allow_nan=False
            ).encode("utf-8")
        except (TypeError, ValueError) as exc:
            raise ValueError("response_json must contain valid JSON values") from exc
        if len(encoded) > _MAX_MEMORY_RESPONSE_BYTES:
            raise ValueError(
                f"response_json exceeds {_MAX_MEMORY_RESPONSE_BYTES} UTF-8 bytes"
            )
        return value


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _normalize_allowed_actions(actions: list[str]) -> list[str]:
    result: list[str] = []
    seen: set[str] = set()
    for action in actions:
        cleaned = str(action).strip()
        if cleaned not in _ALLOWED_ACTIONS:
            allowed_list = ", ".join(sorted(_ALLOWED_ACTIONS))
            raise ValueError(
                f"Invalid action '{cleaned}'; allowed actions are: {allowed_list}"
            )
        if cleaned not in seen:
            seen.add(cleaned)
            result.append(cleaned)
    return result


def _derive_provider_type(
    provider_kind: str,
    *,
    allow_local_endpoint: bool = False,
    endpoint_url: str | None = None,
    ollama_allowlist: tuple[str, ...] | set[str] | frozenset[str] = (),
) -> str:
    """Derive ``provider_type`` strictly server-side (never trusting client input)."""
    if (
        provider_kind == "ollama"
        and allow_local_endpoint is True
        and is_host_in_ollama_allowlist(endpoint_url, ollama_allowlist)
    ):
        return "local"
    return "cloud"


def _derive_provider_label(provider_kind: str, explicit: str | None) -> str:
    if explicit is not None and explicit.strip():
        return explicit.strip()
    return _DEFAULT_PROVIDER_LABELS.get(provider_kind, provider_kind)


def _normalize_probe_url(url: str, provider_kind: str) -> str:
    """Normalize a provider endpoint URL into its lightweight GET probe URL.

    Mirrors ``campfire-companion/src/campfire_companion/providers.py`` so e.g.
    ``http://ollama:11434/v1`` becomes ``http://ollama:11434/api/tags`` instead of
    ``/v1/api/tags``, and OpenAI-compat/Anthropic/Gemini base paths append ``/models``.
    """
    parsed = urlsplit(url.strip())
    path = parsed.path.rstrip("/")

    if provider_kind == "ollama":
        if not path.endswith("/api/tags"):
            for suffix in ("/v1/chat/completions", "/v1/models", "/v1"):
                if path.endswith(suffix):
                    path = path[: -len(suffix)]
                    break
            path = f"{path}/api/tags"
    elif provider_kind == "anthropic":
        if path.endswith("/messages"):
            path = path[: -len("/messages")] + "/models"
        elif path.endswith("/models"):
            pass
        elif path.endswith("/v1"):
            path = f"{path}/models"
        else:
            path = f"{path}/v1/models"
    elif provider_kind == "gemini":
        if path.endswith("/models"):
            pass
        elif path.endswith("/v1beta") or path.endswith("/v1"):
            path = f"{path}/models"
        else:
            path = f"{path}/v1beta/models"
    else:
        if path.endswith("/chat/completions"):
            path = path[: -len("/chat/completions")] + "/models"
        elif not path.endswith("/models"):
            path = f"{path}/models"

    return urlunsplit((parsed.scheme, parsed.netloc, path, parsed.query, ""))


def _utc_day_month(now: datetime | None = None) -> tuple[str, str]:
    ts = (now or datetime.now(UTC)).astimezone(UTC)
    return ts.strftime("%Y-%m-%d"), ts.strftime("%Y-%m")


def _effective_usage(row: AiAgentConfig, now: datetime | None = None) -> tuple[int, int, str, str]:
    today, month = _utc_day_month(now)
    used_today = row.tokens_used_today if row.usage_day == today else 0
    used_month = row.tokens_used_month if row.usage_month == month else 0
    return used_today, used_month, today, month


def _scrub_secret(text: str, secret: str | None) -> str:
    """Scrub raw/URL-encoded API keys and sensitive auth header values from diagnostics."""
    scrubbed = text
    if secret and len(secret) >= 4:
        scrubbed = scrubbed.replace(secret, "[REDACTED]")
        encoded = quote(secret, safe="")
        if encoded != secret:
            scrubbed = scrubbed.replace(encoded, "[REDACTED]")
    scrubbed = _BEARER_RE.sub(r"\1[REDACTED]", scrubbed)
    scrubbed = _API_KEY_HEADER_RE.sub(r"\1[REDACTED]", scrubbed)
    return scrubbed


class _HttpCoreAsyncByteStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connects TCP strictly to pre-validated IPs to prevent DNS-rebinding TOCTOU."""

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._expected_host = expected_host.strip().lower().strip("[]").rstrip(".")
        self._pinned_ips = pinned_ips
        self._delegate = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        norm_host = host.strip().lower().strip("[]").rstrip(".")
        if norm_host != self._expected_host:
            raise httpcore.ConnectError(
                f"DNS-pinning guard refused unexpected host {host!r}"
            )
        if not self._pinned_ips:
            raise httpcore.ConnectError(
                f"DNS-pinning guard has no validated IP addresses for {host!r}"
            )
        last_exc: Exception | None = None
        for ip in self._pinned_ips:
            try:
                return await self._delegate.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix sockets are forbidden by SSRF policy")

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)


_SHARED_SSL_CONTEXT: ssl.SSLContext | None = None


def _get_shared_ssl_context() -> ssl.SSLContext:
    global _SHARED_SSL_CONTEXT
    if _SHARED_SSL_CONTEXT is None:
        _SHARED_SSL_CONTEXT = httpx.create_ssl_context(verify=True)
    return _SHARED_SSL_CONTEXT


class _PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """httpx transport using ``_PinnedAsyncNetworkBackend`` while preserving Host/TLS SNI."""

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=_get_shared_ssl_context(),
            network_backend=_PinnedAsyncNetworkBackend(expected_host, pinned_ips),
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,  # type: ignore[arg-type]
            extensions=request.extensions,
        )
        try:
            resp = await self._pool.handle_async_request(req)
        except httpcore.TimeoutException as exc:
            raise httpx.TimeoutException(str(exc), request=request) from exc
        except httpcore.NetworkError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc
        except httpcore.ProtocolError as exc:
            raise httpx.RemoteProtocolError(str(exc), request=request) from exc
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_HttpCoreAsyncByteStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


def _encrypt_opt_text(secret_key_bytes: bytes, purpose: str, value: str | None) -> bytes | None:
    if value is None or value == "":
        return None
    return encrypt_server_secret(secret_key_bytes, purpose, value.encode("utf-8"))


def _decrypt_opt_text(secret_key_bytes: bytes, purpose: str, blob: bytes | None) -> str | None:
    if blob is None:
        return None
    return decrypt_server_secret(secret_key_bytes, purpose, blob).decode("utf-8")


async def _require_ai_agents_enabled(db: AsyncSession) -> ServerSettings:
    row = await db.get(ServerSettings, 1)
    if row is None or not row.ai_agents_enabled:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="AI agents are disabled on this server",
        )
    return row


async def _validate_endpoint_and_resolve_or_400(
    endpoint_url: str | None,
    *,
    provider_kind: str,
    allow_local_endpoint: bool,
    cfg: Settings,
) -> tuple[str | None, tuple[str, ...]]:
    if endpoint_url is None:
        return None, ()
    stripped = endpoint_url.strip()
    if not stripped:
        return None, ()
    try:
        return await asyncio.to_thread(
            validate_and_resolve_provider_endpoint,
            stripped,
            provider_kind=provider_kind,
            allow_local_endpoint=allow_local_endpoint,
            ollama_allowlist=cfg.ollama_allowlist_hosts,
            resolve_dns=True,
        )
    except SsrfValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Endpoint URL rejected by SSRF guard: {exc}",
        ) from exc


def _record_companion_seen(app: object, bot_user_id: UUID) -> None:
    state = getattr(app, "state", None)
    if state is None:
        return
    last_seen: dict[str, float] | None = getattr(state, "ai_companion_last_seen", None)
    now_mono = time.monotonic()
    if last_seen is None:
        last_seen = {}
        state.ai_companion_last_seen = last_seen
    elif len(last_seen) > 1024:
        cutoff = now_mono - _COMPANION_SEEN_TTL_SECONDS
        for key, ts in list(last_seen.items()):
            if ts < cutoff:
                last_seen.pop(key, None)
    last_seen[str(bot_user_id).lower()] = now_mono


def _clear_companion_seen(app: object, bot_user_id: UUID) -> None:
    state = getattr(app, "state", None)
    if state is None:
        return
    last_seen: dict[str, float] | None = getattr(state, "ai_companion_last_seen", None)
    if last_seen is not None:
        last_seen.pop(str(bot_user_id).lower(), None)


def _is_companion_bot_connected(
    app: object,
    bot_user_id: UUID,
    *,
    ai_agents_enabled: bool,
) -> bool:
    if not ai_agents_enabled:
        return False
    state = getattr(app, "state", None)
    if state is None:
        return False
    ws_hub: AppWsHub | None = getattr(state, "ws_hub", None)
    if ws_hub is not None and ws_hub.connection_count(bot_user_id) > 0:
        return True
    last_seen: dict[str, float] | None = getattr(state, "ai_companion_last_seen", None)
    if last_seen is not None:
        ts = last_seen.get(str(bot_user_id).lower())
        if ts is not None and (time.monotonic() - ts) <= _COMPANION_SEEN_TTL_SECONDS:
            return True
    return False


def _extract_provider_models(data: Any, provider_kind: str) -> list[str]:
    """Extract normalized model identifiers from OpenAI/OpenRouter/Anthropic/Ollama/Gemini."""
    items: list[Any]
    if isinstance(data, dict):
        if isinstance(data.get("data"), list):
            items = data["data"]
        elif isinstance(data.get("models"), list):
            items = data["models"]
        else:
            items = []
    elif isinstance(data, list):
        items = data
    else:
        items = []

    found: set[str] = set()
    for item in items:
        raw_id: Any = None
        if isinstance(item, str):
            raw_id = item
        elif isinstance(item, dict):
            if "data" in data if isinstance(data, dict) else False:
                raw_id = item.get("id") or item.get("name") or item.get("model")
            else:
                raw_id = item.get("name") or item.get("model") or item.get("id")
        if not isinstance(raw_id, str):
            continue
        cleaned = raw_id.strip()
        if provider_kind == "gemini" and cleaned.startswith("models/"):
            cleaned = cleaned[len("models/") :].strip()
        if not cleaned or len(cleaned) > 128:
            continue
        found.add(cleaned)
    return sorted(found)[:_MAX_RETURNED_MODELS]


def _agent_to_admin_public(
    user: User,
    ai_cfg: AiAgentConfig,
    granted_channel_ids: list[UUID],
    *,
    companion_connected: bool = False,
) -> AiAgentAdminPublic:
    used_today, used_month, today, month = _effective_usage(ai_cfg)
    return AiAgentAdminPublic(
        bot_user_id=user.id,
        username=user.username,
        display_name=user.display_name,
        handle=f"{user.username}@{user.home_domain}",
        enabled=ai_cfg.enabled,
        provider_kind=ai_cfg.provider_kind,  # type: ignore[arg-type]
        provider_type=ai_cfg.provider_type,  # type: ignore[arg-type]
        provider_label=ai_cfg.provider_label,
        model_name=ai_cfg.model_name,
        endpoint_url=ai_cfg.endpoint_url,
        allow_local_endpoint=ai_cfg.allow_local_endpoint,
        has_api_key=ai_cfg.api_key_enc is not None,
        has_soul_md=ai_cfg.soul_md_enc is not None,
        invocation_mode=ai_cfg.invocation_mode,  # type: ignore[arg-type]
        daily_token_cap=ai_cfg.daily_token_cap,
        monthly_token_cap=ai_cfg.monthly_token_cap,
        user_cooldown_seconds=ai_cfg.user_cooldown_seconds,
        allowed_actions=list(ai_cfg.allowed_actions_json or []),
        memory_enabled=ai_cfg.memory_enabled,
        tokens_used_today=used_today,
        tokens_used_month=used_month,
        usage_day=ai_cfg.usage_day or today,
        usage_month=ai_cfg.usage_month or month,
        granted_channel_ids=granted_channel_ids,
        companion_connected=companion_connected,
        updated_at=ai_cfg.updated_at,
    )


def _mem_req_to_public(row: AiMemoryRequest) -> AiMemoryRequestPublic:
    return AiMemoryRequestPublic(
        id=row.id,
        bot_user_id=row.bot_user_id,
        user_id=row.user_id,
        action=row.action,  # type: ignore[arg-type]
        status=row.status,  # type: ignore[arg-type]
        response_json=row.response_json,
        created_at=row.created_at,
        fulfilled_at=row.fulfilled_at,
    )


async def _channel_target_members(db: AsyncSession, channel: Channel) -> set[str] | None:
    if not channel.is_private:
        return None
    m_rows = (
        await db.execute(
            select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
        )
    ).scalars().all()
    return {str(uid).lower() for uid in m_rows}


def _require_bot_caller(auth: AuthContext) -> None:
    if not auth.user.is_bot or not auth.is_bot_token:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only authenticated bot tokens may access this endpoint",
        )


# ---------------------------------------------------------------------------
# Admin AI Agent Management
# ---------------------------------------------------------------------------


@router.get("/admin/ai-agents", response_model=list[AiAgentAdminPublic])
async def list_ai_agents(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[AiAgentAdminPublic]:
    """List configured AI agents without ever returning plaintext API keys or SOUL.md."""
    settings_row = await db.get(ServerSettings, 1)
    ai_enabled = bool(settings_row is not None and settings_row.ai_agents_enabled)
    rows = (
        await db.execute(
            select(User, AiAgentConfig)
            .join(AiAgentConfig, AiAgentConfig.bot_user_id == User.id)
            .where(User.is_bot.is_(True), User.status != "deleted")
            .order_by(User.created_at.asc())
        )
    ).all()
    if not rows:
        return []

    bot_ids = [user.id for user, _ in rows]
    grants = (
        await db.execute(
            select(BotChannelGrant.bot_user_id, BotChannelGrant.channel_id).where(
                BotChannelGrant.bot_user_id.in_(bot_ids)
            )
        )
    ).all()
    grants_by_bot: dict[UUID, list[UUID]] = {}
    for buid, cid in grants:
        grants_by_bot.setdefault(buid, []).append(cid)

    return [
        _agent_to_admin_public(
            user,
            ai_cfg,
            grants_by_bot.get(user.id, []),
            companion_connected=_is_companion_bot_connected(
                request.app,
                user.id,
                ai_agents_enabled=ai_enabled,
            ),
        )
        for user, ai_cfg in rows
    ]


@router.get("/admin/ai-agents/status", response_model=AiCompanionStatusResponse)
async def get_ai_companion_status(
    request: Request,
    _auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AiCompanionStatusResponse:
    """Report whether AI agents are enabled and whether any companion sidecar is connected."""
    settings_row = await db.get(ServerSettings, 1)
    ai_enabled = bool(settings_row is not None and settings_row.ai_agents_enabled)
    bot_ids = list(
        (
            await db.execute(
                select(User.id)
                .join(AiAgentConfig, AiAgentConfig.bot_user_id == User.id)
                .where(User.is_bot.is_(True), User.status != "deleted")
                .order_by(User.created_at.asc())
            )
        ).scalars().all()
    )
    connected = [
        buid
        for buid in bot_ids
        if _is_companion_bot_connected(
            request.app,
            buid,
            ai_agents_enabled=ai_enabled,
        )
    ]
    return AiCompanionStatusResponse(
        ai_agents_enabled=ai_enabled,
        configured_agent_count=len(bot_ids),
        connected_companion_count=len(connected),
        companion_detected=len(connected) > 0,
        connected_bot_ids=connected,
    )


@router.post("/admin/ai-agents/models", response_model=ListAiProviderModelsResponse)
async def list_ai_provider_models(
    payload: ListAiProviderModelsRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ListAiProviderModelsResponse:
    """Fetch available model IDs from a provider endpoint using SSRF-pinned async HTTP."""
    await _require_ai_agents_enabled(db)
    await acheck_rate_limit(
        request,
        "admin_ai_agent_models",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    cfg: Settings = request.app.state.settings
    explicit_url = (
        payload.endpoint_url.strip()
        if payload.endpoint_url is not None and payload.endpoint_url.strip()
        else None
    )
    raw_target_url = explicit_url or _DEFAULT_PROBE_URLS.get(payload.provider_kind)
    validated_url: str | None = None
    resolved_ips: tuple[str, ...] = ()
    if raw_target_url is not None:
        validated_url, resolved_ips = await _validate_endpoint_and_resolve_or_400(
            raw_target_url,
            provider_kind=payload.provider_kind,
            allow_local_endpoint=payload.allow_local_endpoint,
            cfg=cfg,
        )

    probe_url = (
        _normalize_probe_url(validated_url, payload.provider_kind)
        if validated_url is not None
        else None
    )
    api_key = (
        payload.api_key.strip()
        if payload.api_key is not None and payload.api_key.strip()
        else None
    )
    provider_kind = payload.provider_kind
    await db.close()

    started = time.monotonic()
    probe_hook = getattr(request.app.state, "ai_models_probe", None)
    if probe_hook is not None:
        try:
            result = await probe_hook(
                provider_kind=provider_kind,
                endpoint_url=probe_url,
                api_key=api_key,
                allow_local_endpoint=payload.allow_local_endpoint,
            )
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
            ok = bool(result.get("ok")) if isinstance(result, dict) else bool(result)
            raw_models = result.get("models") if isinstance(result, dict) else []
            models = (
                _extract_provider_models(raw_models, provider_kind)
                if ok and isinstance(raw_models, list)
                else []
            )
            raw_error = result.get("error") if isinstance(result, dict) else None
            error = _scrub_secret(str(raw_error), api_key) if raw_error else None
            latency = (
                float(result["latency_ms"])
                if isinstance(result, dict) and result.get("latency_ms") is not None
                else elapsed_ms
            )
            return ListAiProviderModelsResponse(
                ok=ok,
                provider_kind=provider_kind,
                models=models,
                latency_ms=latency,
                error=error,
            )
        except Exception as exc:
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
            return ListAiProviderModelsResponse(
                ok=False,
                provider_kind=provider_kind,
                latency_ms=elapsed_ms,
                error=_scrub_secret(f"{type(exc).__name__}: {exc}", api_key),
            )

    if probe_url is None:
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return ListAiProviderModelsResponse(
            ok=False,
            provider_kind=provider_kind,
            latency_ms=elapsed_ms,
            error="Enter an endpoint URL for this provider",
        )

    headers: dict[str, str] = {}
    if api_key:
        if provider_kind == "anthropic":
            headers["x-api-key"] = api_key
            headers["anthropic-version"] = "2023-06-01"
        elif provider_kind == "gemini":
            headers["x-goog-api-key"] = api_key
        else:
            headers["Authorization"] = f"Bearer {api_key}"

    expected_host = urlsplit(probe_url).hostname or ""
    transport = _PinnedAsyncTransport(expected_host, resolved_ips)
    try:
        async with (
            asyncio.timeout(_HANDSHAKE_TIMEOUT_SECONDS),
            httpx.AsyncClient(
                timeout=_HANDSHAKE_TIMEOUT_SECONDS,
                follow_redirects=False,
                transport=transport,
                trust_env=False,
            ) as client,
            client.stream("GET", probe_url, headers=headers) as resp,
        ):
            status_code = resp.status_code
            raw_bytes = bytearray()
            async for chunk in resp.aiter_bytes(chunk_size=16 * 1024):
                remaining = _MAX_MODELS_RESPONSE_BYTES - len(raw_bytes)
                if remaining <= 0:
                    break
                raw_bytes.extend(chunk[:remaining])
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        if not (200 <= status_code < 300):
            return ListAiProviderModelsResponse(
                ok=False,
                provider_kind=provider_kind,
                latency_ms=elapsed_ms,
                error=f"Provider returned HTTP {status_code}",
            )
        try:
            parsed = json.loads(raw_bytes.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return ListAiProviderModelsResponse(
                ok=False,
                provider_kind=provider_kind,
                latency_ms=elapsed_ms,
                error="Provider returned invalid JSON for model list",
            )
        return ListAiProviderModelsResponse(
            ok=True,
            provider_kind=provider_kind,
            models=_extract_provider_models(parsed, provider_kind),
            latency_ms=elapsed_ms,
        )
    except (httpx.HTTPError, TimeoutError) as exc:
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return ListAiProviderModelsResponse(
            ok=False,
            provider_kind=provider_kind,
            latency_ms=elapsed_ms,
            error=_scrub_secret(f"Model lookup failed: {type(exc).__name__}", api_key),
        )


@router.post(
    "/admin/ai-agents",
    response_model=CreateAiAgentResponse,
    status_code=status.HTTP_201_CREATED,
)
async def create_ai_agent(
    payload: CreateAiAgentRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> CreateAiAgentResponse:
    """Create an opt-in AI agent bot, its one-time ``cfb_`` token, and encrypted BYOK config."""
    await _require_ai_agents_enabled(db)
    await acheck_rate_limit(
        request,
        "admin_ai_agent_create",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    cfg: Settings = request.app.state.settings
    normalized_endpoint, _ = await _validate_endpoint_and_resolve_or_400(
        payload.endpoint_url,
        provider_kind=payload.provider_kind,
        allow_local_endpoint=payload.allow_local_endpoint,
        cfg=cfg,
    )
    provider_type = _derive_provider_type(
        payload.provider_kind,
        allow_local_endpoint=payload.allow_local_endpoint,
        endpoint_url=normalized_endpoint,
        ollama_allowlist=cfg.ollama_allowlist_hosts,
    )
    provider_label = _derive_provider_label(payload.provider_kind, payload.provider_label)

    now = datetime.now(UTC)
    today, month = _utc_day_month(now)
    expires_at = (
        now + timedelta(days=payload.expires_in_days)
        if payload.expires_in_days is not None
        else None
    )

    bot_user = User(
        id=uuid4(),
        username=payload.username,
        home_domain=cfg.home_domain.strip().lower(),
        auth_salt=os.urandom(ARGON2_SALT_LEN),
        password_hash=None,
        recovery_salt=None,
        recovery_auth_hash=None,
        display_name=payload.display_name,
        role="member",
        status="active",
        is_bot=True,
        is_banned=False,
    )
    device_id = uuid4()
    raw_token, token_prefix, token_hash = generate_bot_token()
    bot_token = BotToken(
        id=uuid4(),
        bot_user_id=bot_user.id,
        created_by_user_id=auth.user.id,
        device_id=device_id,
        token_prefix=token_prefix,
        token_hash=token_hash,
        label=payload.token_label.strip() or "companion",
        scopes_json=["bot", "ai_agent"],
        expires_at=expires_at,
        created_at=now,
    )
    ai_cfg = AiAgentConfig(
        bot_user_id=bot_user.id,
        enabled=payload.enabled,
        provider_kind=payload.provider_kind,
        provider_type=provider_type,
        provider_label=provider_label,
        model_name=payload.model_name,
        endpoint_url=normalized_endpoint,
        allow_local_endpoint=payload.allow_local_endpoint,
        api_key_enc=_encrypt_opt_text(
            cfg.secret_key_bytes, AI_AGENT_API_KEY_PURPOSE, payload.api_key
        ),
        soul_md_enc=_encrypt_opt_text(
            cfg.secret_key_bytes, AI_AGENT_SOUL_MD_PURPOSE, payload.soul_md
        ),
        invocation_mode=payload.invocation_mode,
        daily_token_cap=payload.daily_token_cap,
        monthly_token_cap=payload.monthly_token_cap,
        user_cooldown_seconds=payload.user_cooldown_seconds,
        allowed_actions_json=list(payload.allowed_actions),
        memory_enabled=payload.memory_enabled,
        tokens_used_today=0,
        tokens_used_month=0,
        usage_day=today,
        usage_month=month,
        updated_at=now,
    )

    db.add(bot_user)
    try:
        await db.flush()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="A user or bot with that username already exists",
        ) from exc

    db.add(bot_token)
    db.add(ai_cfg)
    db.add(
        ModerationLog(
            id=uuid4(),
            action="ai_agent_created",
            actor_id=auth.user.id,
            target_user_id=bot_user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {
                    "bot_username": bot_user.username,
                    "provider_kind": ai_cfg.provider_kind,
                    "provider_type": ai_cfg.provider_type,
                    "model_name": ai_cfg.model_name,
                    "enabled": ai_cfg.enabled,
                },
            ),
        )
    )
    await db.commit()
    await db.refresh(bot_user)
    await db.refresh(ai_cfg)

    return CreateAiAgentResponse(
        agent=_agent_to_admin_public(bot_user, ai_cfg, []),
        bot=_bot_user_to_public(bot_user),
        token_id=bot_token.id,
        token_prefix=token_prefix,
        token=raw_token,
        device_id=device_id,
    )


@router.patch("/admin/ai-agents/{bot_id}", response_model=AiAgentAdminPublic)
async def update_ai_agent(
    bot_id: UUID,
    payload: UpdateAiAgentRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AiAgentAdminPublic:
    """Update an AI agent's configuration and broadcast ``channel_updated`` to granted channels."""
    await _require_ai_agents_enabled(db)
    bot = await db.get(User, bot_id)
    ai_cfg = await db.get(AiAgentConfig, bot_id)
    if bot is None or not bot.is_bot or bot.status == "deleted" or ai_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI agent not found",
        )

    cfg: Settings = request.app.state.settings
    fields = payload.model_fields_set
    changed_fields: list[str] = []

    new_provider_kind = (
        payload.provider_kind
        if "provider_kind" in fields and payload.provider_kind is not None
        else ai_cfg.provider_kind
    )
    new_allow_local = (
        payload.allow_local_endpoint
        if "allow_local_endpoint" in fields and payload.allow_local_endpoint is not None
        else ai_cfg.allow_local_endpoint
    )
    new_endpoint = payload.endpoint_url if "endpoint_url" in fields else ai_cfg.endpoint_url

    if any(k in fields for k in ("provider_kind", "allow_local_endpoint", "endpoint_url")):
        new_endpoint, _ = await _validate_endpoint_and_resolve_or_400(
            new_endpoint,
            provider_kind=new_provider_kind,
            allow_local_endpoint=new_allow_local,
            cfg=cfg,
        )

    provider_kind_changed = (
        "provider_kind" in fields
        and payload.provider_kind is not None
        and payload.provider_kind != ai_cfg.provider_kind
    )
    if provider_kind_changed and payload.provider_kind is not None:
        ai_cfg.provider_kind = payload.provider_kind
        changed_fields.append("provider_kind")

    derived_provider_type = _derive_provider_type(
        new_provider_kind,
        allow_local_endpoint=new_allow_local,
        endpoint_url=new_endpoint,
        ollama_allowlist=cfg.ollama_allowlist_hosts,
    )
    if derived_provider_type != ai_cfg.provider_type:
        ai_cfg.provider_type = derived_provider_type
        changed_fields.append("provider_type")

    if "provider_label" in fields and payload.provider_label is not None:
        cleaned_label = payload.provider_label.strip()
        if not cleaned_label:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="provider_label cannot be empty",
            )
        ai_cfg.provider_label = cleaned_label
        changed_fields.append("provider_label")
    elif provider_kind_changed:
        ai_cfg.provider_label = _derive_provider_label(new_provider_kind, None)
        changed_fields.append("provider_label")
    if "model_name" in fields and payload.model_name is not None:
        cleaned_model = payload.model_name.strip()
        if not cleaned_model:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="model_name cannot be empty",
            )
        ai_cfg.model_name = cleaned_model
        changed_fields.append("model_name")
    if "allow_local_endpoint" in fields and payload.allow_local_endpoint is not None:
        ai_cfg.allow_local_endpoint = new_allow_local
        changed_fields.append("allow_local_endpoint")
    if any(k in fields for k in ("provider_kind", "allow_local_endpoint", "endpoint_url")):
        ai_cfg.endpoint_url = new_endpoint
        if "endpoint_url" in fields:
            changed_fields.append("endpoint_url")
    if "enabled" in fields and payload.enabled is not None:
        ai_cfg.enabled = payload.enabled
        changed_fields.append("enabled")
    if payload.clear_api_key:
        ai_cfg.api_key_enc = None
        changed_fields.append("api_key_cleared")
    elif "api_key" in fields and payload.api_key is not None:
        ai_cfg.api_key_enc = _encrypt_opt_text(
            cfg.secret_key_bytes, AI_AGENT_API_KEY_PURPOSE, payload.api_key
        )
        changed_fields.append("api_key")
    if payload.clear_soul_md:
        ai_cfg.soul_md_enc = None
        changed_fields.append("soul_md_cleared")
    elif "soul_md" in fields and payload.soul_md is not None:
        ai_cfg.soul_md_enc = _encrypt_opt_text(
            cfg.secret_key_bytes, AI_AGENT_SOUL_MD_PURPOSE, payload.soul_md
        )
        changed_fields.append("soul_md")
    if "invocation_mode" in fields and payload.invocation_mode is not None:
        ai_cfg.invocation_mode = payload.invocation_mode
        changed_fields.append("invocation_mode")
    if "daily_token_cap" in fields and payload.daily_token_cap is not None:
        ai_cfg.daily_token_cap = payload.daily_token_cap
        changed_fields.append("daily_token_cap")
    if "monthly_token_cap" in fields and payload.monthly_token_cap is not None:
        ai_cfg.monthly_token_cap = payload.monthly_token_cap
        changed_fields.append("monthly_token_cap")
    if "user_cooldown_seconds" in fields and payload.user_cooldown_seconds is not None:
        ai_cfg.user_cooldown_seconds = payload.user_cooldown_seconds
        changed_fields.append("user_cooldown_seconds")
    if "allowed_actions" in fields and payload.allowed_actions is not None:
        ai_cfg.allowed_actions_json = list(payload.allowed_actions)
        changed_fields.append("allowed_actions")
    if "memory_enabled" in fields and payload.memory_enabled is not None:
        ai_cfg.memory_enabled = payload.memory_enabled
        changed_fields.append("memory_enabled")

    ai_cfg.updated_at = datetime.now(UTC)
    if changed_fields:
        db.add(
            ModerationLog(
                id=uuid4(),
                action="ai_agent_updated",
                actor_id=auth.user.id,
                target_user_id=bot.id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    {"changed_fields": changed_fields},
                ),
            )
        )
    await db.commit()
    await db.refresh(ai_cfg)

    granted_channel_ids = list(
        (
            await db.execute(
                select(BotChannelGrant.channel_id).where(BotChannelGrant.bot_user_id == bot.id)
            )
        ).scalars().all()
    )
    agent_public = _agent_to_admin_public(bot, ai_cfg, granted_channel_ids)

    channel_broadcasts: list[
        tuple[
            Channel,
            set[str] | None,
            list[str],
            list[AiAgentBadgePublic],
            list[BridgeBadgePublic],
        ]
    ] = []
    if granted_channel_ids:
        channels = list(
            (
                await db.execute(select(Channel).where(Channel.id.in_(granted_channel_ids)))
            ).scalars().all()
        )
        bots_map = await _load_channel_bots_map(db, granted_channel_ids)
        ai_map = await _load_channel_ai_agents_map(db, granted_channel_ids)
        bridges_map = await _load_channel_bridges_map(db, granted_channel_ids)
        for ch in channels:
            members = await _channel_target_members(db, ch)
            channel_broadcasts.append(
                (
                    ch,
                    members,
                    bots_map.get(ch.id, []),
                    ai_map.get(ch.id, []),
                    bridges_map.get(ch.id, []),
                )
            )
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and "enabled" in fields and not ai_cfg.enabled:
        invalidate_auth_cache(request, user_id=bot.id)
        await ws_hub.disconnect_user(bot.id, code=4403, reason="ai_agent_disabled")
    room_state = getattr(request.app.state, "room_state", None)
    if ws_hub is not None and channel_broadcasts:
        for ch, target_members, bot_names, ai_badges, bridges in channel_broadcasts:
            ch_public = _channel_to_public(
                ch,
                occupant_count=(
                    await room_state.aoccupancy_count(ch.id) if room_state is not None else 0
                ),
                bot_names=bot_names,
                ai_agents=ai_badges,
                active_bridges=bridges,
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "channel_updated",
                {"channel": ch_public.model_dump(mode="json")},
            )
    return agent_public


@router.delete("/admin/ai-agents/{bot_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_ai_agent(
    bot_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Delete an AI agent: revoke tokens/keys, clear grants/commands/config, rotate CEKs."""
    bot = await db.get(User, bot_id)
    ai_cfg = await db.get(AiAgentConfig, bot_id)
    if bot is None or not bot.is_bot or bot.status == "deleted" or ai_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI agent not found",
        )

    now = datetime.now(UTC)
    granted_channel_ids = list(
        (
            await db.execute(
                select(BotChannelGrant.channel_id).where(BotChannelGrant.bot_user_id == bot.id)
            )
        ).scalars().all()
    )
    active_dev_id = (
        await db.execute(
            select(UserIdentityKey.device_id)
            .where(UserIdentityKey.user_id == bot.id)
            .order_by(UserIdentityKey.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    affected_channels: list[Channel] = []
    if granted_channel_ids:
        affected_channels = list(
            (
                await db.execute(select(Channel).where(Channel.id.in_(granted_channel_ids)))
            ).scalars().all()
        )
        await db.execute(
            update(Channel)
            .where(Channel.id.in_(granted_channel_ids))
            .values(cek_rotation_pending=True)
        )

    await db.execute(
        update(BotToken)
        .where(BotToken.bot_user_id == bot.id, BotToken.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await db.execute(
        update(UserIdentityKey)
        .where(UserIdentityKey.user_id == bot.id, UserIdentityKey.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await db.execute(delete(BotChannelGrant).where(BotChannelGrant.bot_user_id == bot.id))
    await db.execute(delete(BotCommand).where(BotCommand.bot_user_id == bot.id))
    await db.execute(
        update(AiMemoryRequest)
        .where(AiMemoryRequest.bot_user_id == bot.id)
        .values(response_json=None)
    )
    await db.delete(ai_cfg)

    bot.status = "deleted"
    bot.is_banned = False
    bot.avatar_bytes = None
    bot.avatar_mime = None
    bot.avatar_sha256 = None

    cfg: Settings = request.app.state.settings
    db.add(
        ModerationLog(
            id=uuid4(),
            action="ai_agent_deleted",
            actor_id=auth.user.id,
            target_user_id=bot.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                {
                    "bot_username": bot.username,
                    "affected_channels": [str(cid) for cid in granted_channel_ids],
                },
            ),
        )
    )
    await db.commit()
    invalidate_auth_cache(request, user_id=bot.id)

    channel_broadcasts: list[
        tuple[
            Channel,
            set[str] | None,
            list[str],
            list[AiAgentBadgePublic],
            list[BridgeBadgePublic],
        ]
    ] = []
    affected_ids = [ch.id for ch in affected_channels]
    bots_map = await _load_channel_bots_map(db, affected_ids)
    ai_map = await _load_channel_ai_agents_map(db, affected_ids)
    bridges_map = await _load_channel_bridges_map(db, affected_ids)
    for ch in affected_channels:
        ch.cek_rotation_pending = True
        members = await _channel_target_members(db, ch)
        channel_broadcasts.append(
            (
                ch,
                members,
                bots_map.get(ch.id, []),
                ai_map.get(ch.id, []),
                bridges_map.get(ch.id, []),
            )
        )
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    room_state = getattr(request.app.state, "room_state", None)
    if ws_hub is not None:
        if hasattr(ws_hub, "aclear_bot_channels"):
            await ws_hub.aclear_bot_channels(bot_id)
        else:
            ws_hub.clear_bot_channels(bot_id)
        await ws_hub.disconnect_user(bot_id, code=4401, reason="ai_agent_deleted")
        for ch, target_members, bot_names, ai_badges, bridges in channel_broadcasts:
            ch_public = _channel_to_public(
                ch,
                occupant_count=(
                    await room_state.aoccupancy_count(ch.id) if room_state is not None else 0
                ),
                bot_names=bot_names,
                ai_agents=ai_badges,
                active_bridges=bridges,
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "cek_rotation_required",
                {
                    "channel_id": str(ch.id),
                    "current_epoch": ch.current_key_epoch,
                    "next_epoch": ch.current_key_epoch + 1,
                    "reason": "bot_removed",
                    "excluded_user_id": str(bot_id),
                    "excluded_device_id": str(active_dev_id) if active_dev_id is not None else None,
                },
            )
            await ws_hub.broadcast_channel(
                ch.id,
                target_members,
                "channel_updated",
                {"channel": ch_public.model_dump(mode="json")},
            )
    _clear_companion_seen(request.app, bot_id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/admin/ai-agents/{bot_id}/test-handshake", response_model=AiHandshakeResponse)
async def test_ai_agent_handshake(
    bot_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AiHandshakeResponse:
    """Run an SSRF-validated async HTTP handshake probe without ever leaking the API key."""
    await _require_ai_agents_enabled(db)
    await acheck_rate_limit(
        request,
        "admin_ai_agent_handshake",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    bot = await db.get(User, bot_id)
    ai_cfg = await db.get(AiAgentConfig, bot_id)
    if bot is None or not bot.is_bot or bot.status == "deleted" or ai_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI agent not found",
        )

    cfg: Settings = request.app.state.settings
    raw_target_url = ai_cfg.endpoint_url or _DEFAULT_PROBE_URLS.get(ai_cfg.provider_kind)
    validated_url: str | None = None
    resolved_ips: tuple[str, ...] = ()
    if raw_target_url is not None:
        validated_url, resolved_ips = await _validate_endpoint_and_resolve_or_400(
            raw_target_url,
            provider_kind=ai_cfg.provider_kind,
            allow_local_endpoint=ai_cfg.allow_local_endpoint,
            cfg=cfg,
        )

    probe_url = (
        _normalize_probe_url(validated_url, ai_cfg.provider_kind)
        if validated_url is not None
        else None
    )

    api_key = _decrypt_opt_text(
        cfg.secret_key_bytes, AI_AGENT_API_KEY_PURPOSE, ai_cfg.api_key_enc
    )
    provider_kind = ai_cfg.provider_kind
    provider_type = _derive_provider_type(
        ai_cfg.provider_kind,
        allow_local_endpoint=ai_cfg.allow_local_endpoint,
        endpoint_url=ai_cfg.endpoint_url,
        ollama_allowlist=cfg.ollama_allowlist_hosts,
    )
    model_name = ai_cfg.model_name
    await db.close()

    started = time.monotonic()
    probe_hook = getattr(request.app.state, "ai_handshake_probe", None)
    if probe_hook is not None:
        try:
            result = await probe_hook(
                provider_kind=provider_kind,
                provider_type=provider_type,
                model_name=model_name,
                endpoint_url=probe_url,
                api_key=api_key,
            )
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
            ok = bool(result.get("ok")) if isinstance(result, dict) else bool(result)
            raw_error = result.get("error") if isinstance(result, dict) else None
            error = _scrub_secret(str(raw_error), api_key) if raw_error else None
            latency = (
                float(result["latency_ms"])
                if isinstance(result, dict) and result.get("latency_ms") is not None
                else elapsed_ms
            )
            return AiHandshakeResponse(
                ok=ok,
                provider_kind=provider_kind,  # type: ignore[arg-type]
                provider_type=provider_type,  # type: ignore[arg-type]
                model_name=model_name,
                latency_ms=latency,
                error=error,
            )
        except Exception as exc:
            elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
            return AiHandshakeResponse(
                ok=False,
                provider_kind=provider_kind,  # type: ignore[arg-type]
                provider_type=provider_type,  # type: ignore[arg-type]
                model_name=model_name,
                latency_ms=elapsed_ms,
                error=_scrub_secret(f"{type(exc).__name__}: {exc}", api_key),
            )

    if probe_url is None:
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return AiHandshakeResponse(
            ok=False,
            provider_kind=provider_kind,  # type: ignore[arg-type]
            provider_type=provider_type,  # type: ignore[arg-type]
            model_name=model_name,
            latency_ms=elapsed_ms,
            error="No endpoint_url configured for this provider",
        )

    headers: dict[str, str] = {}
    if api_key:
        if provider_kind == "anthropic":
            headers["x-api-key"] = api_key
            headers["anthropic-version"] = "2023-06-01"
        elif provider_kind == "gemini":
            headers["x-goog-api-key"] = api_key
        else:
            headers["Authorization"] = f"Bearer {api_key}"

    expected_host = urlsplit(probe_url).hostname or ""
    transport = _PinnedAsyncTransport(expected_host, resolved_ips)
    try:
        async with (
            asyncio.timeout(_HANDSHAKE_TIMEOUT_SECONDS),
            httpx.AsyncClient(
                timeout=_HANDSHAKE_TIMEOUT_SECONDS,
                follow_redirects=False,
                transport=transport,
                trust_env=False,
            ) as client,
            client.stream("GET", probe_url, headers=headers) as resp,
        ):
            status_code = resp.status_code
            raw_bytes = bytearray()
            async for chunk in resp.aiter_bytes(chunk_size=16 * 1024):
                raw_bytes.extend(chunk)
                if len(raw_bytes) >= 64 * 1024:
                    break
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        if 200 <= status_code < 300:
            return AiHandshakeResponse(
                ok=True,
                provider_kind=provider_kind,  # type: ignore[arg-type]
                provider_type=provider_type,  # type: ignore[arg-type]
                model_name=model_name,
                latency_ms=elapsed_ms,
            )
        return AiHandshakeResponse(
            ok=False,
            provider_kind=provider_kind,  # type: ignore[arg-type]
            provider_type=provider_type,  # type: ignore[arg-type]
            model_name=model_name,
            latency_ms=elapsed_ms,
            error=f"Provider returned HTTP {status_code}",
        )
    except (httpx.HTTPError, TimeoutError) as exc:
        elapsed_ms = round((time.monotonic() - started) * 1000.0, 2)
        return AiHandshakeResponse(
            ok=False,
            provider_kind=provider_kind,  # type: ignore[arg-type]
            provider_type=provider_type,  # type: ignore[arg-type]
            model_name=model_name,
            latency_ms=elapsed_ms,
            error=_scrub_secret(f"Handshake failed: {type(exc).__name__}", api_key),
        )


# ---------------------------------------------------------------------------
# Companion Bot Runtime Routes (bot-token scoped to auth.user.id)
# ---------------------------------------------------------------------------


@router.get("/bots/me/ai-config", response_model=BotAiConfigResponse)
async def get_my_ai_config(
    request: Request,
    auth: AuthContext = Depends(get_current_auth_allow_unregistered_bot),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> BotAiConfigResponse:
    """Return runtime config and decrypted BYOK secret strictly for the owning bot."""
    _require_bot_caller(auth)
    await _require_ai_agents_enabled(db)
    ai_cfg = await db.get(AiAgentConfig, auth.user.id)
    if ai_cfg is None or not ai_cfg.enabled:
        err_code = (
            status.HTTP_403_FORBIDDEN if ai_cfg is not None else status.HTTP_404_NOT_FOUND
        )
        raise HTTPException(
            status_code=err_code,
            detail="AI agent is disabled"
            if ai_cfg is not None
            else "AI agent configuration not found for this bot",
        )
    cfg: Settings = request.app.state.settings
    if ai_cfg.endpoint_url:
        try:
            validate_and_resolve_provider_endpoint(
                ai_cfg.endpoint_url,
                provider_kind=ai_cfg.provider_kind,
                allow_local_endpoint=ai_cfg.allow_local_endpoint,
                ollama_allowlist=cfg.ollama_allowlist_hosts,
                resolve_dns=False,
            )
        except SsrfValidationError as exc:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Configured AI endpoint no longer permitted: {exc}",
            ) from exc
    used_today, used_month, today, month = _effective_usage(ai_cfg)
    _record_companion_seen(request.app, auth.user.id)
    budget_exceeded = (
        used_today >= ai_cfg.daily_token_cap or used_month >= ai_cfg.monthly_token_cap
    )
    return BotAiConfigResponse(
        bot_user_id=ai_cfg.bot_user_id,
        enabled=ai_cfg.enabled,
        provider_kind=ai_cfg.provider_kind,  # type: ignore[arg-type]
        provider_type=ai_cfg.provider_type,  # type: ignore[arg-type]
        provider_label=ai_cfg.provider_label,
        model_name=ai_cfg.model_name,
        endpoint_url=ai_cfg.endpoint_url,
        allow_local_endpoint=ai_cfg.allow_local_endpoint,
        api_key=_decrypt_opt_text(
            cfg.secret_key_bytes, AI_AGENT_API_KEY_PURPOSE, ai_cfg.api_key_enc
        ),
        soul_md=_decrypt_opt_text(
            cfg.secret_key_bytes, AI_AGENT_SOUL_MD_PURPOSE, ai_cfg.soul_md_enc
        ),
        invocation_mode=ai_cfg.invocation_mode,  # type: ignore[arg-type]
        daily_token_cap=ai_cfg.daily_token_cap,
        monthly_token_cap=ai_cfg.monthly_token_cap,
        user_cooldown_seconds=ai_cfg.user_cooldown_seconds,
        allowed_actions=list(ai_cfg.allowed_actions_json or []),
        memory_enabled=ai_cfg.memory_enabled,
        tokens_used_today=used_today,
        tokens_used_month=used_month,
        usage_day=today,
        usage_month=month,
        budget_exceeded=budget_exceeded,
        updated_at=ai_cfg.updated_at,
    )


@router.post("/bots/me/ai-usage", response_model=RecordAiUsageResponse)
async def record_my_ai_usage(
    payload: RecordAiUsageRequest,
    auth: AuthContext = Depends(get_current_auth_allow_unregistered_bot),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RecordAiUsageResponse:
    """Increment token usage counters with UTC day/month rollover and report budget state."""
    _require_bot_caller(auth)
    await _require_ai_agents_enabled(db)
    ai_cfg = (
        await db.execute(
            select(AiAgentConfig)
            .where(AiAgentConfig.bot_user_id == auth.user.id)
            .with_for_update()
        )
    ).scalar_one_or_none()
    if ai_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI agent configuration not found for this bot",
        )

    now = datetime.now(UTC)
    used_today, used_month, today, month = _effective_usage(ai_cfg, now)
    ai_cfg.usage_day = today
    ai_cfg.usage_month = month
    ai_cfg.tokens_used_today = used_today + payload.tokens_delta
    ai_cfg.tokens_used_month = used_month + payload.tokens_delta
    ai_cfg.updated_at = now
    await db.commit()

    budget_exceeded = (
        ai_cfg.tokens_used_today >= ai_cfg.daily_token_cap
        or ai_cfg.tokens_used_month >= ai_cfg.monthly_token_cap
    )
    return RecordAiUsageResponse(
        tokens_used_today=ai_cfg.tokens_used_today,
        tokens_used_month=ai_cfg.tokens_used_month,
        daily_token_cap=ai_cfg.daily_token_cap,
        monthly_token_cap=ai_cfg.monthly_token_cap,
        budget_exceeded=budget_exceeded,
    )


@router.get("/bots/me/memory-requests", response_model=list[AiMemoryRequestPublic])
async def list_my_memory_requests(
    request: Request,
    auth: AuthContext = Depends(get_current_auth_allow_unregistered_bot),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[AiMemoryRequestPublic]:
    """List pending memory view/forget/ban_purge requests addressed to this bot."""
    _require_bot_caller(auth)
    await acheck_rate_limit(
        request,
        "bot_memory_requests_list",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    await _require_ai_agents_enabled(db)
    rows = (
        await db.execute(
            select(AiMemoryRequest)
            .where(
                AiMemoryRequest.bot_user_id == auth.user.id,
                AiMemoryRequest.status == "pending",
            )
            .order_by(AiMemoryRequest.created_at.asc())
            .limit(100)
        )
    ).scalars().all()
    return [_mem_req_to_public(row) for row in rows]


@router.post(
    "/bots/me/memory-requests/{req_id}/fulfill",
    response_model=AiMemoryRequestPublic,
)
async def fulfill_my_memory_request(
    req_id: UUID,
    payload: FulfillAiMemoryRequest | None = None,
    auth: AuthContext = Depends(get_current_auth_allow_unregistered_bot),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AiMemoryRequestPublic:
    """Mark a memory request as fulfilled with optional scrubbed JSON payload (<= 16 KiB)."""
    _require_bot_caller(auth)
    await _require_ai_agents_enabled(db)
    row = (
        await db.execute(
            select(AiMemoryRequest)
            .where(
                AiMemoryRequest.id == req_id,
                AiMemoryRequest.bot_user_id == auth.user.id,
            )
            .with_for_update()
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Memory request not found",
        )
    if row.status == "fulfilled":
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Memory request has already been fulfilled",
        )
    row.status = "fulfilled"
    row.fulfilled_at = datetime.now(UTC)
    if payload is not None and payload.response_json is not None:
        row.response_json = payload.response_json
    await db.commit()
    await db.refresh(row)
    return _mem_req_to_public(row)


# ---------------------------------------------------------------------------
# User Privacy Controls
# ---------------------------------------------------------------------------


@router.get("/ai-agents/{bot_id}/memories/me", response_model=AiMemoryRequestPublic)
async def get_my_ai_memories(
    bot_id: UUID,
    request: Request,
    refresh: bool = Query(default=False),
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AiMemoryRequestPublic:
    """Return latest ``view`` memory request for caller, or enqueue one and notify the bot."""
    ensure_not_bot(auth, "Bots cannot request AI agent memories")
    ensure_not_guest(auth, "Guests cannot access AI agent memory controls")
    await acheck_rate_limit(
        request,
        "ai_agent_memories_view",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    ai_cfg = await db.get(AiAgentConfig, bot_id)
    if ai_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI agent not found",
        )

    pending = (
        await db.execute(
            select(AiMemoryRequest)
            .where(
                AiMemoryRequest.bot_user_id == bot_id,
                AiMemoryRequest.user_id == auth.user.id,
                AiMemoryRequest.action == "view",
                AiMemoryRequest.status == "pending",
            )
            .order_by(AiMemoryRequest.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()

    emit_ws = False
    if pending is not None:
        row = pending
        emit_ws = True
    else:
        latest_fulfilled = (
            None
            if refresh
            else (
                await db.execute(
                    select(AiMemoryRequest)
                    .where(
                        AiMemoryRequest.bot_user_id == bot_id,
                        AiMemoryRequest.user_id == auth.user.id,
                        AiMemoryRequest.action == "view",
                        AiMemoryRequest.status == "fulfilled",
                    )
                    .order_by(
                        AiMemoryRequest.fulfilled_at.desc(),
                        AiMemoryRequest.created_at.desc(),
                    )
                    .limit(1)
                )
            ).scalar_one_or_none()
        )
        if latest_fulfilled is not None:
            row = latest_fulfilled
        else:
            now = datetime.now(UTC)
            row = AiMemoryRequest(
                id=uuid4(),
                bot_user_id=bot_id,
                user_id=auth.user.id,
                action="view",
                status="pending",
                created_at=now,
            )
            db.add(row)
            await db.commit()
            await db.refresh(row)
            emit_ws = True

    result = _mem_req_to_public(row)
    user_id = auth.user.id
    await db.close()

    if emit_ws:
        ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
        if ws_hub is not None:
            await ws_hub.send_to_user(
                bot_id,
                "ai_memory_request",
                {
                    "request_id": str(result.id),
                    "bot_user_id": str(bot_id),
                    "user_id": str(user_id),
                    "action": "view",
                    "created_at": result.created_at.isoformat(),
                },
            )
    return result


@router.delete("/ai-agents/{bot_id}/memories/me", response_model=AiMemoryRequestPublic)
async def forget_my_ai_memories(
    bot_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AiMemoryRequestPublic:
    """Create a ``forget`` memory purge request and emit ``ai_memory_forget`` to the bot."""
    ensure_not_bot(auth, "Bots cannot request AI agent memory deletion")
    ensure_not_guest(auth, "Guests cannot access AI agent memory controls")
    await acheck_rate_limit(
        request,
        "ai_agent_memories_forget",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    await _require_ai_agents_enabled(db)
    ai_cfg = await db.get(AiAgentConfig, bot_id)
    if ai_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="AI agent not found",
        )

    existing_pending = (
        await db.execute(
            select(AiMemoryRequest)
            .where(
                AiMemoryRequest.bot_user_id == bot_id,
                AiMemoryRequest.user_id == auth.user.id,
                AiMemoryRequest.action == "forget",
                AiMemoryRequest.status == "pending",
            )
            .order_by(AiMemoryRequest.created_at.desc())
            .limit(1)
        )
    ).scalar_one_or_none()
    if existing_pending is not None:
        return _mem_req_to_public(existing_pending)

    now = datetime.now(UTC)
    row = AiMemoryRequest(
        id=uuid4(),
        bot_user_id=bot_id,
        user_id=auth.user.id,
        action="forget",
        status="pending",
        created_at=now,
    )
    db.add(row)
    await db.commit()
    await db.refresh(row)
    result = _mem_req_to_public(row)
    user_id = auth.user.id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.send_to_user(
            bot_id,
            "ai_memory_forget",
            {
                "request_id": str(result.id),
                "bot_user_id": str(bot_id),
                "user_id": str(user_id),
                "action": "forget",
                "created_at": result.created_at.isoformat(),
            },
        )
    return result

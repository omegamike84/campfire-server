"""Application configuration loaded from environment / .env."""

from __future__ import annotations

import re
import secrets
from pathlib import Path
from typing import Final, Literal

from pydantic import Field, SecretStr, field_validator, model_validator
from pydantic_settings import BaseSettings, SettingsConfigDict

from campfire_server import __version__

_SCENE_ID_RE = re.compile(r"^[a-z0-9_]{1,64}$")

API_VERSION: Final[str] = "v1"
MIN_CLIENT_VERSION: Final[str] = "0.1.0"
DEFAULT_SCENE_IDS: Final[list[str]] = [
    "retro_forest_camp_2d_v1",
    "medieval_tavern_2d_v1",
    "forest_camp_v1",
]
DEFAULT_CAPABILITIES: Final[list[str]] = [
    "e2ee_pqc_v1",
    "livekit_sframe_e2ee",
    "campfire_3d",
    "campfire_2d",
    "polls",
    "reactions",
    "custom_emojis",
    "encrypted_attachments",
    "federation_v1",
    "discovery_v1",
    "dm_calling_v1",
    "federated_dm_attachments_v1",
    "p2p_file_transfer_v1",
    "hearth_rituals",
    "webpush_wakeup",
    "hearth_traces",
    "immortal_quorum_v1",
    "hearth_keeper_v1",
    "merkle_batch_v1",
    "treekem_v2",
]

# Known .env.example / development placeholders rejected when CAMPFIRE_DEV_MODE=false
_PLACEHOLDER_SECRET_KEYS: Final[frozenset[str]] = frozenset(
    {
        "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff",
        "0" * 64,
    }
)
_PLACEHOLDER_SECRET_PREFIX: Final[str] = "00112233445566778899aabbccddeeff"  # noqa: S105
_PLACEHOLDER_LIVEKIT_API_KEYS: Final[frozenset[str]] = frozenset({"devkey"})
_PLACEHOLDER_LIVEKIT_SECRET_PREFIX: Final[str] = "devsecret-"  # noqa: S105


class Settings(BaseSettings):
    """Runtime settings for campfire-server."""

    model_config = SettingsConfigDict(
        env_prefix="CAMPFIRE_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
    )

    server_version: str = Field(default=__version__)
    api_version: str = Field(default=API_VERSION)
    min_client_version: str = Field(default=MIN_CLIENT_VERSION)

    community_name: str = Field(default="Campfire Community", min_length=1, max_length=120)
    home_domain: str = Field(default="campfire.local", min_length=1, max_length=255)
    require_invite: bool = Field(default=True)
    default_campfire_scene_id: str = Field(
        default="retro_forest_camp_2d_v1", min_length=1, max_length=64
    )
    scene_ids: list[str] = Field(default_factory=lambda: list(DEFAULT_SCENE_IDS))
    capabilities: list[str] = Field(default_factory=lambda: list(DEFAULT_CAPABILITIES))

    # 256-bit hex secret used to derive HKDF-SHA384 subkeys for server-side secret encryption.
    secret_key: SecretStr = Field(default_factory=lambda: SecretStr(secrets.token_hex(32)))

    # Optional path to store/load encrypted Hybrid Ed25519+ML-DSA-65 server identity keypair.
    # When None, an ephemeral in-memory keypair is generated (useful in unit tests).
    server_key_path: Path | None = Field(default=None)

    # Phase 0 development-only LiveKit token endpoint; MUST stay False in production.
    dev_mode: bool = Field(default=False)

    # Database & Auth Token TTLs (Phase 1)
    database_url: str = Field(
        default="postgresql+psycopg://campfire:campfire@postgres:5432/campfire"
    )
    db_pool_size: int = Field(default=10, ge=1, le=200)
    db_max_overflow: int = Field(default=20, ge=0, le=200)
    jwt_access_ttl_seconds: int = Field(default=900, ge=60, le=3600)
    jwt_refresh_ttl_days: int = Field(default=30, ge=1, le=365)
    recovery_challenge_ttl_seconds: int = Field(default=600, ge=60, le=3600)
    room_manifests_dir: Path | None = Field(default=None)
    uploads_dir: Path = Field(default=Path("/data/uploads"))

    # LiveKit SFU settings
    livekit_internal_url: str | None = Field(default=None)
    livekit_public_url: str = Field(default="wss://localhost/livekit")
    livekit_api_key: str = Field(default="")
    livekit_api_secret: SecretStr = Field(default_factory=lambda: SecretStr(""))
    livekit_health_timeout_s: float = Field(default=2.0, gt=0.0, le=15.0)

    # Optional SMTP password-reset fallback (disabled by default; DB encrypted_server_secrets
    # takes precedence over env vars when configured via PATCH /api/v1/admin/settings).
    smtp_host: str | None = Field(default=None)
    smtp_port: int = Field(default=587, ge=1, le=65535)
    smtp_user: str | None = Field(default=None)
    smtp_password: SecretStr = Field(default_factory=lambda: SecretStr(""))
    smtp_from: str | None = Field(default=None)
    smtp_starttls: bool = Field(default=True)
    smtp_tls: bool = Field(default=False)

    # Optional comma-separated hostnames permitted for local Ollama HTTP endpoints.
    # Empty by default so all non-allowlisted HTTP / private-IP endpoints stay blocked.
    ollama_allowlist: str = Field(default="")

    # Phase 8 federation settings: optional canonical public base URL for .well-known
    # discovery, and optional comma-separated host allowlist permitting http:// or
    # private/loopback addresses for local/LAN/test federation peers.
    public_base_url: str | None = Field(default=None)
    federation_allowlist: str = Field(default="")

    # Phase 9.8 optional P2P ICE (STUN/TURN) configuration — empty by default
    # so zero third-party STUN leaks occur unless explicitly configured by operator.
    p2p_stun_urls: str = Field(default="")
    p2p_turn_urls: str = Field(default="")
    p2p_turn_secret: SecretStr = Field(default_factory=lambda: SecretStr(""))
    p2p_turn_ttl_seconds: int = Field(default=3600, ge=60, le=86400)

    log_level: str = Field(default="INFO")

    # Phase 16: pluggable multi-worker horizontal scale backend
    scale_backend: Literal["memory", "postgres", "redis"] = Field(default="memory")
    experimental_scale: bool = Field(default=False)
    redis_url: SecretStr | None = Field(default=None)
    worker_id: str = Field(default_factory=lambda: f"w-{secrets.token_hex(6)}")

    # Phase 16.6 cutover defaults (live client sync & SPQR ratchet binding verified)
    enable_treekem_v2: bool = Field(default=True)
    enable_deniable_dm_v1: bool = Field(default=True)
    require_ratchet_for_deniable_dm: bool = Field(default=True)

    @field_validator("default_campfire_scene_id")
    @classmethod
    def _validate_default_campfire_scene_id(cls, value: str) -> str:
        if not _SCENE_ID_RE.fullmatch(value):
            raise ValueError(
                "CAMPFIRE_DEFAULT_CAMPFIRE_SCENE_ID must match ^[a-z0-9_]{1,64}$"
            )
        return value

    @field_validator("scene_ids")
    @classmethod
    def _validate_scene_ids(cls, value: list[str]) -> list[str]:
        for sid in value:
            if not _SCENE_ID_RE.fullmatch(sid):
                raise ValueError(f"Invalid scene_id {sid!r}; must match ^[a-z0-9_]{{1,64}}$")
        return value

    @field_validator("secret_key")
    @classmethod
    def _validate_secret_key(cls, value: SecretStr) -> SecretStr:
        raw = value.get_secret_value().strip()
        try:
            decoded = bytes.fromhex(raw)
        except ValueError as exc:
            raise ValueError("CAMPFIRE_SECRET_KEY must be valid hex (>= 32 bytes)") from exc
        if len(decoded) < 32:
            raise ValueError("CAMPFIRE_SECRET_KEY must decode to at least 32 bytes (64 hex chars)")
        return SecretStr(raw)

    @model_validator(mode="after")
    def _validate_production_guardrails(self) -> Settings:
        if self.server_key_path is not None and "secret_key" not in self.model_fields_set:
            raise ValueError(
                "CAMPFIRE_SECRET_KEY must be explicitly set when "
                "CAMPFIRE_SERVER_KEY_PATH is configured"
            )

        if not self.dev_mode:
            secret_hex = self.secret_key.get_secret_value().strip().lower()
            if (
                secret_hex in _PLACEHOLDER_SECRET_KEYS
                or secret_hex.startswith(_PLACEHOLDER_SECRET_PREFIX)
            ):
                raise ValueError(
                    "Refusing to start with placeholder CAMPFIRE_SECRET_KEY when "
                    "CAMPFIRE_DEV_MODE=false"
                )

            lk_key = self.livekit_api_key.strip().lower()
            if lk_key in _PLACEHOLDER_LIVEKIT_API_KEYS:
                raise ValueError(
                    "Refusing to start with placeholder CAMPFIRE_LIVEKIT_API_KEY when "
                    "CAMPFIRE_DEV_MODE=false"
                )

            lk_secret = self.livekit_api_secret.get_secret_value().strip().lower()
            if (
                lk_secret.startswith(_PLACEHOLDER_LIVEKIT_SECRET_PREFIX)
                or "change-me" in lk_secret
            ):
                raise ValueError(
                    "Refusing to start with placeholder CAMPFIRE_LIVEKIT_API_SECRET when "
                    "CAMPFIRE_DEV_MODE=false"
                )

        return self

    @property
    def secret_key_bytes(self) -> bytes:
        return bytes.fromhex(self.secret_key.get_secret_value().strip())

    @property
    def ollama_allowlist_hosts(self) -> tuple[str, ...]:
        from campfire_server.security.ssrf import parse_ollama_allowlist

        return parse_ollama_allowlist(self.ollama_allowlist)

    @property
    def federation_allowlist_hosts(self) -> tuple[str, ...]:
        from campfire_server.security.ssrf import parse_ollama_allowlist

        return parse_ollama_allowlist(self.federation_allowlist)

"""Shared Pydantic wire schemas for Phase 1 REST routers."""

from __future__ import annotations

from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

RoleType = Literal["owner", "admin", "moderator", "member", "guest"]
ChannelType = Literal["text", "video", "campfire"]
FederationAccessType = Literal[
    "local_only",
    "federated_public",
    "federated_allowlist",
    "peered_only",
    "open_guests",
]
MessageType = Literal["default", "poll", "system"]


class AiAgentBadgePublic(BaseModel):
    """Non-secret badge metadata identifying an opt-in AI agent in UI surfaces."""

    bot_user_id: UUID
    username: str
    display_name: str
    provider_type: Literal["cloud", "local"]
    provider_label: str


BridgeNetworkType = Literal["matrix", "xmpp", "discord", "irc"]


class BridgeBadgePublic(BaseModel):
    """Non-secret badge metadata identifying a sidecar bridge bot in UI surfaces."""

    bot_user_id: UUID
    username: str
    display_name: str
    network: BridgeNetworkType
    network_label: str


class UserPublic(BaseModel):
    """Non-secret user profile returned on auth endpoints."""

    id: UUID
    username: str
    display_name: str
    home_domain: str
    handle: str
    role: RoleType
    is_bot: bool = False
    is_remote: bool = False
    has_avatar: bool = False
    avatar_sha256: str | None = None
    mfa_enabled: bool
    default_avatar_preset_id: UUID | None = None


class KeyBackupInput(BaseModel):
    """Opaque client-encrypted key vault blobs uploaded at registration or admin reset."""

    model_config = ConfigDict(extra="forbid")

    kdf_params_json: dict[str, Any]
    password_wrapped_vault: str = Field(min_length=1, max_length=262_144)
    recovery_wrapped_vault: str = Field(min_length=1, max_length=262_144)


class KeyBackupPublic(BaseModel):
    """Opaque client-encrypted key vault blobs returned on login/registration."""

    kdf_params_json: dict[str, Any]
    password_wrapped_vault: str
    recovery_wrapped_vault: str
    vault_version: int


class DeviceKeyPublic(BaseModel):
    """Public PQ key directory entry for one user device."""

    device_id: UUID
    device_label_ciphertext: str
    ik_sig_pub: str
    dk_kem_pub: str
    device_self_sig: str
    fingerprint_sha384: str
    created_at: datetime
    revoked_at: datetime | None = None


class ChannelDeviceKeyPublic(BaseModel):
    """Active PQ device public key scoped with its owning user for CEK wrapping."""

    user_id: UUID
    username: str
    device_id: UUID
    ik_sig_pub: str
    dk_kem_pub: str
    device_self_sig: str
    fingerprint_sha384: str
    is_bot: bool = False
    home_domain: str | None = None
    is_guest: bool = False


class ReactionSummary(BaseModel):
    """Aggregated encrypted reaction slot summary (never exposes plaintext emoji)."""

    reaction_slot_id: str
    count: int
    me_reacted: bool
    ciphertext_emoji_b64: str
    nonce_b64: str
    epoch: int
    sample_user_id: UUID | None = None


class PollOptionSummary(BaseModel):
    """Encrypted poll option summary with aggregate count."""

    id: UUID
    position: int
    label_ciphertext: str
    label_nonce: str
    vote_count: int


class PollSummary(BaseModel):
    """Zero-plaintext encrypted poll summary attached to poll messages and vote responses."""

    id: UUID
    message_id: UUID
    channel_id: UUID
    epoch: int
    question_ciphertext: str
    question_nonce: str
    sender_device_id: UUID
    sender_sig: str
    allows_multi_select: bool
    closes_at: datetime | None = None
    closed_by: UUID | None = None
    closed_at: datetime | None = None
    created_at: datetime
    options: list[PollOptionSummary]
    total_voters: int
    my_votes: list[UUID]


class AttachmentSummary(BaseModel):
    """Opaque encrypted attachment summary hydrated on messages (zero filename/MIME)."""

    attachment_id: UUID
    ciphertext_byte_size: int
    has_preview: bool
    origin_domain: str | None = None


class AccountDeleteRequest(BaseModel):
    """Zero-knowledge self-service account deletion request."""

    model_config = ConfigDict(extra="forbid")

    auth_secret_b64: str
    confirm_username: Annotated[str, Field(min_length=1, max_length=64)]
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)


class AccountDeleteResponse(BaseModel):
    """Confirmation payload returned by ``DELETE /api/v1/auth/me``."""

    ok: bool = True
    deleted_user_id: UUID
    affected_channels: list[UUID]


class AdminHealthDatabase(BaseModel):
    ok: bool
    latency_ms: float
    alembic_revision: str | None = None


class AdminHealthLiveKit(BaseModel):
    ok: bool
    configured: bool
    detail: Literal["reachable", "unreachable", "not_configured"]


class AdminHealthRealtime(BaseModel):
    active_ws_connections: int
    active_rooms: int
    active_occupants: int
    active_streams: int


class AdminHealthStorage(BaseModel):
    uploads_bytes: int
    uploads_file_count: int
    disk_free_bytes: int
    disk_total_bytes: int


class AdminHealthCounts(BaseModel):
    users_active: int
    channels: int
    active_devices: int


class AdminHealthResponse(BaseModel):
    """Zero-secret operational health diagnostics for ``GET /api/v1/admin/health``."""

    status: Literal["healthy", "degraded"]
    server_version: str
    pqc_suite_version: str
    uptime_seconds: int
    database: AdminHealthDatabase
    livekit: AdminHealthLiveKit
    realtime: AdminHealthRealtime
    storage: AdminHealthStorage
    counts: AdminHealthCounts


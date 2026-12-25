"""Shared Pydantic wire schemas for Phase 1 REST routers."""

from __future__ import annotations

from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

RoleType = Literal["owner", "admin", "moderator", "member"]
ChannelType = Literal["text", "video", "campfire"]
FederationAccessType = Literal["local_only", "federated_public", "federated_allowlist"]
MessageType = Literal["default", "poll", "system"]


class UserPublic(BaseModel):
    """Non-secret user profile returned on auth endpoints."""

    id: UUID
    username: str
    display_name: str
    home_domain: str
    role: RoleType
    is_bot: bool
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


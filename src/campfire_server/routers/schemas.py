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

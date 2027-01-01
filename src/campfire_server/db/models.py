"""SQLAlchemy 2.x zero-knowledge schema models (Phase 1 + Day-1 seams).

ZERO-PLAINTEXT INVARIANT:
- ``messages`` contains NO plaintext body column — only ``nonce``, ``ciphertext``,
  and ``sender_sig``.
- ``user_key_backups`` stores only opaque client-encrypted vault blobs.
- ``user_identity_keys.device_label_ciphertext`` stores only ciphertext labels.
- ``users.email_ciphertext`` and ``moderation_logs.notes_encrypted`` store only ciphertext.
"""

from __future__ import annotations

from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from sqlalchemy import (
    JSON,
    BigInteger,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    ForeignKeyConstraint,
    Index,
    Integer,
    LargeBinary,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import JSONB
from sqlalchemy.dialects.postgresql import UUID as PG_UUID
from sqlalchemy.orm import Mapped, mapped_column

from campfire_server.db.base import Base

_UUID = PG_UUID(as_uuid=True)
_JSONB = JSONB().with_variant(JSON(), "sqlite")


def _utcnow() -> datetime:
    return datetime.now(UTC)


def default_discoverability_for_policy(policy: str | None) -> str:
    """Map server ``dm_federation_policy`` to its aligned discoverability ceiling."""
    norm = (policy or "peered_only").strip().lower()
    if norm == "open":
        return "anyone"
    if norm == "constellation":
        return "constellation"
    return "leases_only"


def derive_discoverability_from_reachability(inbound_reachability: str | None) -> str:
    """Derive default ``federation_discoverability`` from ``inbound_reachability``."""
    mode = (inbound_reachability or "peered_servers").strip().lower()
    if mode == "message_requests":
        return "anyone"
    if mode == "constellation_servers":
        return "constellation"
    return "leases_only"


def effective_user_discoverability(user: Any) -> str:
    """Return effective unpeered discoverability respecting override vs. auto coupling."""
    if bool(getattr(user, "federation_discoverability_override", False)):
        return str(getattr(user, "federation_discoverability", None) or "leases_only")
    return derive_discoverability_from_reachability(
        getattr(user, "inbound_reachability", "peered_servers")
    )


def _server_default_discoverability(ctx: Any) -> str:
    params = ctx.get_current_parameters() if ctx is not None else {}
    return default_discoverability_for_policy(params.get("dm_federation_policy"))


def _user_default_discoverability(ctx: Any) -> str:
    params = ctx.get_current_parameters() if ctx is not None else {}
    return derive_discoverability_from_reachability(params.get("inbound_reachability"))


class ServerSettings(Base):
    """Singleton server configuration row (``id = 1``)."""

    __tablename__ = "server_settings"
    __table_args__ = (
        CheckConstraint("id = 1", name="singleton_id"),
        CheckConstraint(
            "dm_federation_policy IN ('local_only','peered_only','constellation','open')",
            name="dm_federation_policy_valid",
        ),
        CheckConstraint(
            "default_federation_discoverability IN ('leases_only','constellation','anyone')",
            name="default_federation_discoverability_valid",
        ),
        CheckConstraint(
            "min_constellation_domain_age_hours BETWEEN 0 AND 720",
            name="min_constellation_domain_age_hours_bounds",
        ),
        CheckConstraint(
            "s2s_intro_pow_difficulty_bits = 0 "
            "OR s2s_intro_pow_difficulty_bits BETWEEN 16 AND 24",
            name="s2s_intro_pow_difficulty_bits_bounds",
        ),
        CheckConstraint(
            "s2s_intro_pow_mode IN ('fixed','auto')",
            name="s2s_intro_pow_mode_valid",
        ),
        CheckConstraint(
            "s2s_cold_intro_origin_limit_per_hour BETWEEN 1 AND 1000",
            name="s2s_cold_intro_origin_limit_bounds",
        ),
        CheckConstraint(
            "s2s_cold_intro_sender_limit_per_hour BETWEEN 1 AND 200",
            name="s2s_cold_intro_sender_limit_bounds",
        ),
        CheckConstraint(
            "max_pending_inbound_requests_per_origin BETWEEN 1 AND 1000",
            name="max_pending_inbound_requests_bounds",
        ),
        CheckConstraint(
            "spam_circuit_breaker_unique_users BETWEEN 0 AND 100",
            name="spam_circuit_breaker_users_bounds",
        ),
        CheckConstraint(
            "spam_circuit_breaker_cooldown_days BETWEEN 1 AND 365",
            name="spam_circuit_breaker_cooldown_bounds",
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, default=1)
    community_name: Mapped[str] = mapped_column(String(120), nullable=False)
    max_upload_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=50 * 1024 * 1024
    )
    user_quota_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=2 * 1024 * 1024 * 1024
    )
    max_stream_bitrate_kbps: Mapped[int] = mapped_column(Integer, nullable=False, default=6000)
    max_concurrent_streams: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    require_invite: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    require_mfa_for_staff: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    default_campfire_scene_id: Mapped[str] = mapped_column(
        String(64),
        nullable=False,
        default="retro_forest_camp_2d_v1",
        server_default=text("'retro_forest_camp_2d_v1'"),
    )
    server_password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    server_sig_public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    encrypted_server_secrets: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    icon_bytes: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    icon_mime: Mapped[str | None] = mapped_column(String(32), nullable=True)
    icon_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)

    # Day-1 default-off Phase 9 seams
    nexus_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    nexus_list_publicly: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    telemetry_opt_in: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Phase 9 discovery card & gossip fields (strict double opt-in, default-off)
    discovery_description: Mapped[str] = mapped_column(
        String(500), nullable=False, default="", server_default=text("''")
    )
    discovery_tags_json: Mapped[list[str]] = mapped_column(
        _JSONB, nullable=False, default=list, server_default=text("'[]'")
    )
    discovery_public_link: Mapped[str | None] = mapped_column(String(512), nullable=True)
    discovery_gossip_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    nexus_admin_contact_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    # Phase 7 opt-in AI agents kill-switch (default-off)
    ai_agents_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Phase 8 federation kill-switch (safe default-deny: zero peers, peered_only DMs,
    # and all channels local_only until explicitly opened by an admin)
    federation_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    dm_federation_policy: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="peered_only",
        server_default=text("'peered_only'"),
    )
    # Phase 19: zero-supernode PQ Contact Card pair-scoped DM lease opt-in (default-off)
    allow_contact_card_dms: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Phase 22 / Phase 28: server-wide ceiling for per-user federation_discoverability
    default_federation_discoverability: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=_server_default_discoverability,
        server_default=text("'leases_only'"),
    )
    # Phase 28: opt-in Nexus /resolve fallback when origin .well-known fails for DNS domains
    allow_nexus_domain_fallback: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    # Phase 29 (CF-7, CF-8): Multi-layer cross-server anti-spam shields
    min_constellation_domain_age_hours: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    s2s_intro_pow_difficulty_bits: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    s2s_intro_pow_mode: Mapped[str] = mapped_column(
        String(16), nullable=False, default="fixed", server_default=text("'fixed'")
    )
    s2s_cold_intro_origin_limit_per_hour: Mapped[int] = mapped_column(
        Integer, nullable=False, default=15, server_default=text("15")
    )
    s2s_cold_intro_sender_limit_per_hour: Mapped[int] = mapped_column(
        Integer, nullable=False, default=4, server_default=text("4")
    )
    max_pending_inbound_requests_per_origin: Mapped[int] = mapped_column(
        Integer, nullable=False, default=25, server_default=text("25")
    )
    spam_circuit_breaker_unique_users: Mapped[int] = mapped_column(
        Integer, nullable=False, default=3, server_default=text("3")
    )
    spam_circuit_breaker_cooldown_days: Mapped[int] = mapped_column(
        Integer, nullable=False, default=7, server_default=text("7")
    )
    # Phase 15: Immortal Communities M-of-N quorum root metadata
    community_id: Mapped[str | None] = mapped_column(String(96), nullable=True, index=True)
    quorum_threshold: Mapped[int | None] = mapped_column(Integer, nullable=True)
    quorum_seq: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    quorum_stewards_json: Mapped[list[dict[str, Any]]] = mapped_column(
        _JSONB, nullable=False, default=list, server_default=text("'[]'")
    )
    latest_migration_cert_json: Mapped[dict[str, Any] | None] = mapped_column(
        _JSONB, nullable=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class User(Base):
    """User account table preserving ``home_domain`` and ``is_bot`` from Day 1."""

    __tablename__ = "users"
    __table_args__ = (
        CheckConstraint(
            "role IN ('owner','admin','moderator','member','guest')",
            name="role_valid",
        ),
        CheckConstraint(
            "status IN ('pending_claim','active','banned','deleted')",
            name="status_valid",
        ),
        CheckConstraint(
            "status IN ('pending_claim','deleted') OR is_bot = true OR is_remote = true "
            "OR password_hash IS NOT NULL",
            name="password_hash_required_when_active",
        ),
        CheckConstraint(
            "status IN ('pending_claim','deleted') OR is_bot = true OR is_remote = true "
            "OR recovery_salt IS NOT NULL",
            name="recovery_salt_required_when_active",
        ),
        CheckConstraint(
            "status IN ('pending_claim','deleted') OR is_bot = true OR is_remote = true "
            "OR recovery_auth_hash IS NOT NULL",
            name="recovery_auth_hash_required_when_active",
        ),
        CheckConstraint("username = lower(username)", name="username_lowercase"),
        CheckConstraint(
            "inbound_reachability IN "
            "('friends_only','peered_servers','constellation_servers','message_requests',"
            "'contact_card_only')",
            name="inbound_reachability_valid",
        ),
        CheckConstraint(
            "federation_discoverability IN ('leases_only','constellation','anyone')",
            name="federation_discoverability_valid",
        ),
        Index(
            "uq_users_remote_identity",
            "remote_username",
            "home_domain",
            unique=True,
            postgresql_where=text("is_remote IS TRUE"),
            sqlite_where=text("is_remote = 1"),
        ),
        Index(
            "ix_users_email_lookup_hmac",
            "email_lookup_hmac",
            unique=True,
            postgresql_where=text("email_lookup_hmac IS NOT NULL"),
            sqlite_where=text("email_lookup_hmac IS NOT NULL"),
        ),
        Index("ix_users_active_status", "status", "is_banned"),
        Index(
            "ix_users_remote_home_domain",
            "home_domain",
            postgresql_where=text("is_remote IS TRUE"),
        ),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    username: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    home_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    auth_salt: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    recovery_salt: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    recovery_auth_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)
    display_name: Mapped[str] = mapped_column(String(64), nullable=False)
    role: Mapped[str] = mapped_column(
        String(16), nullable=False, default="member", server_default=text("'member'")
    )
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="active", server_default=text("'active'")
    )
    is_bot: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_remote: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    remote_username: Mapped[str | None] = mapped_column(String(64), nullable=True)
    mfa_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    totp_secret_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    mfa_last_used_step: Mapped[int | None] = mapped_column(BigInteger, nullable=True)
    email_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    email_lookup_hmac: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    default_avatar_preset_id: Mapped[UUID | None] = mapped_column(_UUID, nullable=True)
    avatar_bytes: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True, deferred=True)
    avatar_mime: Mapped[str | None] = mapped_column(String(32), nullable=True)
    avatar_sha256: Mapped[str | None] = mapped_column(String(64), nullable=True)
    is_banned: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    inbound_reachability: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="peered_servers",
        server_default=text("'peered_servers'"),
    )
    federation_discoverability: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default=_user_default_discoverability,
        server_default=text("'leases_only'"),
    )
    federation_discoverability_override: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    quarantine_unpeered_requests: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


def effective_username(user: User) -> str:
    """Return canonical display username (``remote_username`` for federated shadow users)."""
    return user.remote_username or user.username


def format_user_handle(user: User) -> str:
    """Return canonical lowercase ``<username>@<home_domain>`` handle for ``user``."""
    return f"{effective_username(user).lower()}@{user.home_domain.lower()}"


class UserMfaBackupCode(Base):
    """Single-use hashed TOTP MFA recovery codes."""

    __tablename__ = "user_mfa_backup_codes"

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    code_hash: Mapped[str] = mapped_column(String(255), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class UserIdentityKey(Base):
    """Per-device Hybrid Post-Quantum public key directory entries."""

    __tablename__ = "user_identity_keys"

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False, unique=True, index=True)
    device_label_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    ik_sig_pub: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    dk_kem_pub: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    device_self_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    fingerprint_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UserKeyBackup(Base):
    """Opaque client-encrypted password- and recovery-wrapped PQ key vaults."""

    __tablename__ = "user_key_backups"

    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    kdf_params_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    password_wrapped_vault: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    recovery_wrapped_vault: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    vault_version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class Session(Base):
    """Active/rotated refresh-token sessions with family-level reuse detection."""

    __tablename__ = "sessions"
    __table_args__ = (Index("ix_sessions_expires_at", "expires_at"),)

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False, index=True)
    refresh_token_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    token_family_id: Mapped[UUID] = mapped_column(_UUID, nullable=False, index=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_seen_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class AccountClaimToken(Base):
    """One-time onboarding claim tokens for admin-provisioned ``pending_claim`` accounts."""

    __tablename__ = "account_claim_tokens"
    __table_args__ = (Index("ix_account_claim_tokens_expires_at", "expires_at"),)

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    token_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    created_by_admin_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class PasswordResetToken(Base):
    """Single-use password reset tokens issued via CLI/admin or optional SMTP."""

    __tablename__ = "password_reset_tokens"
    __table_args__ = (
        CheckConstraint("source IN ('admin','smtp')", name="source_valid"),
        Index("ix_password_reset_tokens_expires_at", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    source: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    created_by_admin_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class RecoveryResetChallenge(Base):
    """Short-lived single-use challenges for zero-SMTP Recovery-Key self-resets."""

    __tablename__ = "recovery_reset_challenges"
    __table_args__ = (Index("ix_recovery_reset_challenges_expires_at", "expires_at"),)

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    challenge_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class Invite(Base):
    """High-entropy server invite codes stored strictly as SHA-384 hashes."""

    __tablename__ = "invites"
    __table_args__ = (
        CheckConstraint(
            "grants_role IN ('owner','admin','moderator','member')",
            name="grants_role_valid",
        ),
        CheckConstraint("use_count >= 0", name="use_count_non_negative"),
        CheckConstraint("max_uses IS NULL OR max_uses >= 1", name="max_uses_positive"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    code_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True, index=True)
    code_prefix: Mapped[str] = mapped_column(String(12), nullable=False)
    created_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    grants_role: Mapped[str] = mapped_column(
        String(16), nullable=False, default="member", server_default=text("'member'")
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_uses: Mapped[int | None] = mapped_column(Integer, nullable=True)
    use_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    revoked: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class Channel(Base):
    """Text, video, and 3D Campfire channels with Day-1 federation access seam."""

    __tablename__ = "channels"
    __table_args__ = (
        CheckConstraint("type IN ('text','video','campfire','dm')", name="type_valid"),
        CheckConstraint(
            "federation_access IN "
            "('local_only','federated_public','federated_allowlist','peered_only','open_guests')",
            name="federation_access_valid",
        ),
        CheckConstraint("current_key_epoch >= 1", name="current_key_epoch_positive"),
        CheckConstraint("max_occupants BETWEEN 2 AND 16", name="max_occupants_bounds"),
        CheckConstraint(
            "scene_source IN ('builtin','server_e2ee','workshop')",
            name="scene_source_valid",
        ),
        CheckConstraint(
            "NOT is_listed OR (is_private = false AND type != 'dm' "
            "AND federation_access != 'local_only')",
            name="is_listed_requires_public_federated",
        ),
        CheckConstraint("last_message_seq >= 0", name="last_message_seq_non_negative"),
        CheckConstraint(
            "disappearing_ttl_seconds IS NULL "
            "OR disappearing_ttl_seconds BETWEEN 300 AND 2592000",
            name="disappearing_ttl_seconds_bounds",
        ),
        CheckConstraint(
            "key_distribution_mode IN ('pairwise','treekem_v2')",
            name="key_distribution_mode_valid",
        ),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    name: Mapped[str] = mapped_column(String(100), nullable=False)
    name_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    type: Mapped[str] = mapped_column(String(16), nullable=False)
    position: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    is_private: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_archived: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    is_listed: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    federation_access: Mapped[str] = mapped_column(
        String(32),
        nullable=False,
        default="local_only",
        server_default=text("'local_only'"),
    )
    current_key_epoch: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    last_message_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    ember_score: Mapped[float] = mapped_column(
        Float, nullable=False, default=0.0, server_default=text("0.0")
    )
    ember_updated_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    cek_rotation_pending: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    theme_tag: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scene_id: Mapped[str | None] = mapped_column(String(64), nullable=True)
    scene_source: Mapped[str] = mapped_column(
        String(24),
        nullable=False,
        default="builtin",
        server_default=text("'builtin'"),
    )
    scene_sha384: Mapped[str | None] = mapped_column(String(96), nullable=True)
    workshop_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    max_occupants: Mapped[int] = mapped_column(
        Integer, nullable=False, default=16, server_default=text("16")
    )
    disappearing_ttl_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    key_distribution_mode: Mapped[str] = mapped_column(
        String(16),
        nullable=False,
        default="pairwise",
        server_default=text("'pairwise'"),
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class ChannelMember(Base):
    """Allowlist membership for ``is_private = true`` channels."""

    __tablename__ = "channel_members"
    __table_args__ = (Index("ix_channel_members_user_id", "user_id"),)

    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    added_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class ChannelKeyEpoch(Base):
    """Per-channel cryptographic epoch history."""

    __tablename__ = "channel_key_epochs"
    __table_args__ = (CheckConstraint("epoch >= 1", name="epoch_positive"),)

    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    epoch: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_by_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    rotation_reason: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class ChannelKeyEnvelope(Base):
    """Hybrid KEM (`X25519 + ML-KEM-768`) wrapped `CEK` envelopes per device & epoch."""

    __tablename__ = "channel_key_envelopes"
    __table_args__ = (
        ForeignKeyConstraint(
            ["channel_id", "epoch"],
            ["channel_key_epochs.channel_id", "channel_key_epochs.epoch"],
            ondelete="CASCADE",
            name="fk_channel_key_envelopes_epoch",
        ),
    )

    channel_id: Mapped[UUID] = mapped_column(_UUID, primary_key=True)
    epoch: Mapped[int] = mapped_column(Integer, primary_key=True)
    recipient_device_id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, index=True)
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    kem_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    wrapped_cek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sender_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    merkle_root: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    merkle_proof_json: Mapped[list[dict[str, Any]] | None] = mapped_column(_JSONB, nullable=True)
    merkle_leaf_count: Mapped[int | None] = mapped_column(Integer, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class Message(Base):
    """Zero-plaintext encrypted message envelopes (NO plaintext column)."""

    __tablename__ = "messages"
    __table_args__ = (
        CheckConstraint("epoch >= 1", name="epoch_positive"),
        CheckConstraint("message_type IN ('default','poll','system')", name="message_type_valid"),
        Index("ix_messages_channel_created_desc", "channel_id", text("created_at DESC")),
        Index(
            "ix_messages_channel_active_created_id_desc",
            "channel_id",
            text("created_at DESC"),
            text("id DESC"),
            postgresql_where=text("deleted_at IS NULL"),
            sqlite_where=text("deleted_at IS NULL"),
        ),
        Index(
            "ix_messages_expires_at",
            "expires_at",
            postgresql_where=text("expires_at IS NOT NULL"),
            sqlite_where=text("expires_at IS NOT NULL"),
        ),
        Index(
            "ix_messages_queue_expires_at",
            "queue_expires_at",
            postgresql_where=text("queue_expires_at IS NOT NULL"),
            sqlite_where=text("queue_expires_at IS NOT NULL"),
        ),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=False
    )
    author_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="RESTRICT"), nullable=False, index=True
    )
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    reply_to_id: Mapped[UUID | None] = mapped_column(_UUID, nullable=True)
    message_type: Mapped[str] = mapped_column(
        String(16), nullable=False, default="default", server_default=text("'default'")
    )
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sender_sig: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    chain_index: Mapped[int | None] = mapped_column(Integer, nullable=True)
    ratchet_header_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    queue_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    remote_ack_pending: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    edited_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    deleted_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class AvatarPreset(Base):
    """Saved modular avatar recipe presets per user."""

    __tablename__ = "avatar_presets"
    __table_args__ = (
        Index(
            "uq_avatar_presets_user_default",
            "user_id",
            unique=True,
            postgresql_where=text("is_default IS TRUE"),
            sqlite_where=text("is_default = 1"),
        ),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    name: Mapped[str] = mapped_column(String(64), nullable=False)
    theme_tag: Mapped[str | None] = mapped_column(String(64), nullable=True)
    recipe_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    is_default: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class UserCampfireAvatar(Base):
    """Per-user, per-channel avatar preset override."""

    __tablename__ = "user_campfire_avatars"

    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True, index=True
    )
    preset_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("avatar_presets.id", ondelete="CASCADE"), nullable=False, index=True
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class ModerationLog(Base):
    """Append-only moderation and security audit log (notes encrypted at rest)."""

    __tablename__ = "moderation_logs"
    __table_args__ = (Index("ix_moderation_logs_created_at_desc", "created_at"),)

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    actor_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    target_user_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True
    )
    channel_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="SET NULL"), nullable=True
    )
    notes_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class ChannelReadState(Base):
    """Per-user, per-channel read marker, unread counter, and mute preference."""

    __tablename__ = "channel_read_states"
    __table_args__ = (
        CheckConstraint("unread_count >= 0", name="unread_count_non_negative"),
        CheckConstraint("last_read_seq >= 0", name="last_read_seq_non_negative"),
        Index("ix_channel_read_states_channel_id", "channel_id"),
    )

    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    last_read_message_id: Mapped[UUID | None] = mapped_column(_UUID, nullable=True)
    unread_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    last_read_seq: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    muted: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class Attachment(Base):
    """Opaque encrypted attachment blob metadata (NO filename or MIME type columns)."""

    __tablename__ = "attachments"
    __table_args__ = (
        CheckConstraint("ciphertext_byte_size >= 0", name="ciphertext_byte_size_non_negative"),
        Index("ix_attachments_channel_id", "channel_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    message_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("messages.id", ondelete="SET NULL"), nullable=True, index=True
    )
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=False
    )
    uploader_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    storage_uuid_path: Mapped[str] = mapped_column(String(255), nullable=False)
    preview_uuid_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin_domain: Mapped[str | None] = mapped_column(String(255), nullable=True)
    origin_has_preview: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    ciphertext_byte_size: Mapped[int] = mapped_column(BigInteger, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class CustomEmoji(Base):
    """Server custom emoji backed by an encrypted blob and wrapped FEK."""

    __tablename__ = "custom_emojis"
    __table_args__ = (
        CheckConstraint("epoch >= 1", name="epoch_positive"),
        CheckConstraint("shortcode = lower(shortcode)", name="shortcode_lowercase"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    shortcode: Mapped[str] = mapped_column(String(32), nullable=False, unique=True)
    epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    storage_uuid_path: Mapped[str] = mapped_column(String(255), nullable=False)
    wrapped_fek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    sender_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class MessageReaction(Base):
    """Encrypted message reaction keyed by opaque HMAC-SHA384 ``reaction_slot_id``."""

    __tablename__ = "message_reactions"
    __table_args__ = (
        CheckConstraint("epoch >= 1", name="epoch_positive"),
        Index("ix_message_reactions_message_id", "message_id"),
        Index("ix_message_reactions_user_id", "user_id"),
    )

    message_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("messages.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    reaction_slot_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    ciphertext_emoji: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class Poll(Base):
    """Zero-plaintext encrypted poll header (NO plaintext question column)."""

    __tablename__ = "polls"
    __table_args__ = (
        CheckConstraint("epoch >= 1", name="epoch_positive"),
        Index("ix_polls_channel_id", "channel_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    message_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("messages.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=False
    )
    epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    question_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    question_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    sender_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    allows_multi_select: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    closes_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    closed_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    closed_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class PollOption(Base):
    """Zero-plaintext encrypted poll option label (NO plaintext label column)."""

    __tablename__ = "poll_options"
    __table_args__ = (CheckConstraint("position >= 0", name="position_non_negative"),)

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    poll_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("polls.id", ondelete="CASCADE"), nullable=False, index=True
    )
    label_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    label_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    position: Mapped[int] = mapped_column(Integer, nullable=False)


class PollVote(Base):
    """Atomic uniqueness on opaque UUID poll option votes."""

    __tablename__ = "poll_votes"
    __table_args__ = (
        Index("ix_poll_votes_poll_id_user_id", "poll_id", "user_id"),
        Index("ix_poll_votes_user_id", "user_id"),
    )

    poll_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("polls.id", ondelete="CASCADE"), primary_key=True
    )
    option_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("poll_options.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class Friendship(Base):
    """Per-user directed friendship/block edge preserving canonical ``user@domain`` handles."""

    __tablename__ = "friendships"
    __table_args__ = (
        CheckConstraint(
            "status IN ('pending_in','pending_out','accepted','blocked')",
            name="status_valid",
        ),
        CheckConstraint(
            "intro_trust_tier IN ('local','peered','contact_card','constellation','open')",
            name="intro_trust_tier_valid",
        ),
        UniqueConstraint("user_id", "peer_handle", name="uq_friendships_user_peer_handle"),
        Index("ix_friendships_user_id_status", "user_id", "status"),
        Index("ix_friendships_peer_user_id", "peer_user_id"),
        Index("ix_friendships_peer_domain_status", "peer_domain", "status"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    peer_user_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    peer_handle: Mapped[str] = mapped_column(String(320), nullable=False)
    peer_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    status: Mapped[str] = mapped_column(String(16), nullable=False)
    intro_trust_tier: Mapped[str] = mapped_column(
        String(24), nullable=False, default="local", server_default=text("'local'")
    )
    is_quarantined: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    issuer_nexus_id: Mapped[str | None] = mapped_column(String(96), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class DmThread(Base):
    """Zero-plaintext 1:1 or Group DM thread backed by a private ``channels`` row."""

    __tablename__ = "dm_threads"
    __table_args__ = (
        CheckConstraint(
            "((is_group = false AND pair_key IS NOT NULL) "
            "OR (is_group = true AND pair_key IS NULL))",
            name="group_pair_key_valid",
        ),
        CheckConstraint(
            "disappearing_ttl_seconds IS NULL "
            "OR disappearing_ttl_seconds BETWEEN 300 AND 2592000",
            name="disappearing_ttl_seconds_bounds",
        ),
        CheckConstraint(
            "retention_mode IN ('archive', 'disappearing', 'delete_on_delivery')",
            name="retention_mode_valid",
        ),
        CheckConstraint(
            "is_group = false OR retention_mode != 'delete_on_delivery'",
            name="group_no_delete_on_delivery",
        ),
    )

    id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    pair_key: Mapped[str | None] = mapped_column(String(160), nullable=True, unique=True)
    is_group: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    owner_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    name_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    name_nonce: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    disappearing_ttl_seconds: Mapped[int | None] = mapped_column(Integer, nullable=True)
    retention_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="archive", server_default=text("'archive'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class DmParticipant(Base):
    """Participant binding for a 1:1 or Group DM thread."""

    __tablename__ = "dm_participants"
    __table_args__ = (Index("ix_dm_participants_user_id", "user_id"),)

    dm_thread_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("dm_threads.id", ondelete="CASCADE"), primary_key=True
    )
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    peer_handle: Mapped[str | None] = mapped_column(String(320), nullable=True)
    joined_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class DmDeliveryReceipt(Base):
    """Per-device delivery tracking row for ``delete_on_delivery`` 1:1 DMs (Phase 16.5)."""

    __tablename__ = "dm_delivery_receipts"
    __table_args__ = (
        Index("ix_dm_delivery_receipts_device_id", "device_id"),
        Index("ix_dm_delivery_receipts_user_id", "user_id"),
    )

    message_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("messages.id", ondelete="CASCADE"), primary_key=True
    )
    device_id: Mapped[UUID] = mapped_column(_UUID, primary_key=True)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class CustomRoom(Base):
    """Custom Campfire room manifest and E2EE ``.cfroom.enc`` or Workshop reference."""

    __tablename__ = "custom_rooms"
    __table_args__ = (
        CheckConstraint("scene_id = lower(scene_id)", name="scene_id_lowercase"),
        CheckConstraint("source IN ('server_e2ee','workshop')", name="source_valid"),
        CheckConstraint("renderer IN ('3d','2d')", name="renderer_valid"),
        CheckConstraint("tile_size IS NULL OR tile_size IN (16, 32)", name="tile_size_valid"),
        CheckConstraint("max_occupants BETWEEN 2 AND 16", name="max_occupants_bounds"),
        CheckConstraint("ciphertext_byte_size >= 0", name="ciphertext_byte_size_non_negative"),
        CheckConstraint("epoch >= 1", name="epoch_positive"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    scene_id: Mapped[str] = mapped_column(String(64), nullable=False, unique=True)
    source: Mapped[str] = mapped_column(String(24), nullable=False)
    renderer: Mapped[str] = mapped_column(String(8), nullable=False)
    display_name: Mapped[str] = mapped_column(String(80), nullable=False)
    theme_tag: Mapped[str] = mapped_column(String(64), nullable=False)
    tile_size: Mapped[int | None] = mapped_column(Integer, nullable=True)
    mood_preset: Mapped[str | None] = mapped_column(String(32), nullable=True)
    max_occupants: Mapped[int] = mapped_column(Integer, nullable=False)
    manifest_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    workshop_id: Mapped[str | None] = mapped_column(String(128), nullable=True)
    scene_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    storage_uuid_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ciphertext_byte_size: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    epoch: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    wrapped_fek: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    nonce: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    sender_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class CustomJukeboxTrack(Base):
    """Zero-plaintext encrypted jukebox audio track (``.ogg.enc`` + encrypted title)."""

    __tablename__ = "custom_jukebox_tracks"
    __table_args__ = (
        CheckConstraint("duration_ms BETWEEN 1000 AND 1800000", name="duration_ms_bounds"),
        CheckConstraint("ciphertext_byte_size >= 0", name="ciphertext_byte_size_non_negative"),
        CheckConstraint("epoch >= 1", name="epoch_positive"),
        Index("ix_custom_jukebox_tracks_channel_id", "channel_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    channel_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=True
    )
    title_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    title_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    duration_ms: Mapped[int] = mapped_column(Integer, nullable=False)
    storage_uuid_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ciphertext_byte_size: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    wrapped_fek: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    blob_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    sender_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class CustomAvatarAsset(Base):
    """User-owned encrypted custom avatar asset (VRM/GLB/2D spritesheet)."""

    __tablename__ = "custom_avatar_assets"
    __table_args__ = (
        CheckConstraint("asset_kind IN ('vrm_3d','glb_3d','sheet_2d')", name="asset_kind_valid"),
        CheckConstraint("ciphertext_byte_size >= 0", name="ciphertext_byte_size_non_negative"),
        Index("ix_custom_avatar_assets_owner_id", "owner_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    owner_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    asset_kind: Mapped[str] = mapped_column(String(16), nullable=False)
    storage_uuid_path: Mapped[str | None] = mapped_column(String(255), nullable=True)
    ciphertext_byte_size: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    blob_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    wrapped_key_meta_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    sender_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class BotToken(Base):
    """Scoped high-entropy authentication token for ``users(is_bot=true)`` accounts."""

    __tablename__ = "bot_tokens"
    __table_args__ = (
        Index("ix_bot_tokens_bot_user_id", "bot_user_id"),
        Index("ix_bot_tokens_device_id", "device_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    bot_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    created_by_user_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    token_prefix: Mapped[str] = mapped_column(String(16), nullable=False)
    token_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    label: Mapped[str] = mapped_column(String(64), nullable=False)
    scopes_json: Mapped[list[str]] = mapped_column(_JSONB, nullable=False, default=list)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class BotChannelGrant(Base):
    """Explicit per-channel access grant for bots (default-deny even on public channels)."""

    __tablename__ = "bot_channel_grants"
    __table_args__ = (Index("ix_bot_channel_grants_channel_id", "channel_id"),)

    bot_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    granted_by_user_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class BotCommand(Base):
    """Registered ``/command`` manifest for a bot (global or channel-scoped)."""

    __tablename__ = "bot_commands"
    __table_args__ = (
        Index(
            "uq_bot_commands_global_name",
            "bot_user_id",
            "name",
            unique=True,
            sqlite_where=text("channel_id IS NULL"),
            postgresql_where=text("channel_id IS NULL"),
        ),
        Index(
            "uq_bot_commands_channel_name",
            "bot_user_id",
            "channel_id",
            "name",
            unique=True,
            sqlite_where=text("channel_id IS NOT NULL"),
            postgresql_where=text("channel_id IS NOT NULL"),
        ),
        Index("ix_bot_commands_bot_user_id", "bot_user_id"),
        Index("ix_bot_commands_channel_id", "channel_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    bot_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    channel_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=True
    )
    name: Mapped[str] = mapped_column(String(32), nullable=False)
    description: Mapped[str] = mapped_column(String(200), nullable=False)
    args_schema_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False, default=dict)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class AiAgentConfig(Base):
    """Opt-in AI companion configuration bound 1:1 to a ``users(is_bot=true)`` row."""

    __tablename__ = "ai_agent_configs"
    __table_args__ = (
        CheckConstraint(
            "provider_kind IN "
            "('gemini','anthropic','xai','openai','ollama','openrouter','openai_compat')",
            name="provider_kind_valid",
        ),
        CheckConstraint("provider_type IN ('cloud','local')", name="provider_type_valid"),
        CheckConstraint("invocation_mode IN ('explicit','passive')", name="invocation_mode_valid"),
        CheckConstraint(
            "daily_token_cap BETWEEN 1000 AND 10000000",
            name="daily_token_cap_bounds",
        ),
        CheckConstraint(
            "monthly_token_cap BETWEEN 1000 AND 100000000",
            name="monthly_token_cap_bounds",
        ),
        CheckConstraint(
            "user_cooldown_seconds BETWEEN 0 AND 3600",
            name="user_cooldown_bounds",
        ),
    )

    bot_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    provider_kind: Mapped[str] = mapped_column(String(32), nullable=False)
    provider_type: Mapped[str] = mapped_column(String(16), nullable=False)
    provider_label: Mapped[str] = mapped_column(String(48), nullable=False)
    model_name: Mapped[str] = mapped_column(String(128), nullable=False)
    endpoint_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    allow_local_endpoint: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    api_key_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    soul_md_enc: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    invocation_mode: Mapped[str] = mapped_column(
        String(24), nullable=False, default="explicit", server_default=text("'explicit'")
    )
    daily_token_cap: Mapped[int] = mapped_column(
        Integer, nullable=False, default=50000, server_default=text("50000")
    )
    monthly_token_cap: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1000000, server_default=text("1000000")
    )
    user_cooldown_seconds: Mapped[int] = mapped_column(
        Integer, nullable=False, default=10, server_default=text("10")
    )
    allowed_actions_json: Mapped[list[str]] = mapped_column(_JSONB, nullable=False, default=list)
    memory_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    tokens_used_today: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    tokens_used_month: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    usage_day: Mapped[str | None] = mapped_column(String(10), nullable=True)
    usage_month: Mapped[str | None] = mapped_column(String(7), nullable=True)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class BridgeBotConfig(Base):
    """Opt-in external bridge metadata bound 1:1 to a ``users(is_bot=true)`` row."""

    __tablename__ = "bridge_bot_configs"
    __table_args__ = (
        CheckConstraint(
            "network IN ('matrix','xmpp','discord','irc')",
            name="bridge_network_valid",
        ),
    )

    bot_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    network: Mapped[str] = mapped_column(String(24), nullable=False)
    network_label: Mapped[str] = mapped_column(String(48), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        server_default=func.now(),
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class AiMemoryRequest(Base):
    """Per-user AI memory view/forget requests and automated ban-purge queue."""

    __tablename__ = "ai_memory_requests"
    __table_args__ = (
        CheckConstraint("action IN ('view','forget','ban_purge')", name="action_valid"),
        CheckConstraint("status IN ('pending','fulfilled')", name="status_valid"),
        Index("ix_ai_memory_requests_bot_user_id_status", "bot_user_id", "status"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    bot_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    action: Mapped[str] = mapped_column(String(16), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default=text("'pending'")
    )
    response_json: Mapped[dict[str, Any] | None] = mapped_column(_JSONB, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    fulfilled_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


# ---------------------------------------------------------------------------
# Phase 8: Post-Quantum Trusted-Server Federation ("Campfire Portals" & DMs)
# ---------------------------------------------------------------------------


class FederatedPeer(Base):
    """Explicitly pinned remote Campfire server peer and its guest capabilities."""

    __tablename__ = "federated_peers"
    __table_args__ = (
        CheckConstraint("domain = lower(domain)", name="domain_lowercase"),
        CheckConstraint("status IN ('peered','suspended')", name="status_valid"),
        CheckConstraint("max_concurrent_guests >= 0", name="max_concurrent_guests_non_negative"),
    )

    domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    community_name: Mapped[str] = mapped_column(String(120), nullable=False)
    server_sig_public_key: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    fingerprint_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="peered", server_default=text("'peered'")
    )
    allow_campfires: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    allow_text_channels: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    allow_stream_broadcast: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    max_concurrent_guests: Mapped[int] = mapped_column(
        Integer, nullable=False, default=4, server_default=text("4")
    )
    # Phase 15: Immortal Communities peer pinning & monotonic migration sequence
    community_id: Mapped[str | None] = mapped_column(String(96), nullable=True, index=True)
    migration_seq: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    created_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    verified_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class FederatedDomainRule(Base):
    """Admin allow/block policy entry for federated DM/friend domains."""

    __tablename__ = "federated_domain_rules"
    __table_args__ = (
        CheckConstraint("domain = lower(domain)", name="domain_lowercase"),
        CheckConstraint("rule IN ('allow','block')", name="rule_valid"),
    )

    domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    rule: Mapped[str] = mapped_column(String(16), nullable=False)
    reason_encrypted: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class ChannelFederationPeer(Base):
    """Allowlist mapping for ``federation_access = 'federated_allowlist'`` channels."""

    __tablename__ = "channel_federation_peers"

    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    peer_domain: Mapped[str] = mapped_column(
        String(255), ForeignKey("federated_peers.domain", ondelete="CASCADE"), primary_key=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class FederatedGuestGrant(Base):
    """Zero-history scoped channel grant for a visiting federated guest."""

    __tablename__ = "federated_guest_grants"
    __table_args__ = (
        CheckConstraint("min_epoch >= 1", name="min_epoch_positive"),
        Index("ix_federated_guest_grants_channel_id", "channel_id"),
        Index("ix_federated_guest_grants_peer_domain", "peer_domain"),
        Index("ix_federated_guest_grants_peer_domain_expires_at", "peer_domain", "expires_at"),
        Index("ix_federated_guest_grants_expires_at", "expires_at"),
    )

    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    peer_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    min_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    granted_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class FederationReplayNonce(Base):
    """Atomic replay-protection cache for S2S request nonces and guest passport JTIs."""

    __tablename__ = "federation_replay_nonces"
    __table_args__ = (Index("ix_federation_replay_nonces_expires_at", "expires_at"),)

    origin_domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    nonce: Mapped[str] = mapped_column(String(128), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class FederationDmOutbox(Base):
    """Store-and-forward S2S delivery queue for federated friend requests & E2EE DM envelopes."""

    __tablename__ = "federation_dm_outbox"
    __table_args__ = (
        CheckConstraint("status IN ('pending','delivered','failed')", name="status_valid"),
        CheckConstraint("attempts >= 0", name="attempts_non_negative"),
        CheckConstraint("max_attempts >= 1", name="max_attempts_positive"),
        Index("ix_federation_dm_outbox_target_domain", "target_domain"),
        Index("ix_federation_dm_outbox_next_attempt_at", "next_attempt_at"),
        Index(
            "ix_federation_dm_outbox_status_next_attempt",
            "status",
            "next_attempt_at",
            postgresql_where=text("status = 'pending'"),
        ),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    target_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    endpoint_path: Mapped[str] = mapped_column(String(255), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    status: Mapped[str] = mapped_column(
        String(16), nullable=False, default="pending", server_default=text("'pending'")
    )
    attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    max_attempts: Mapped[int] = mapped_column(
        Integer, nullable=False, default=8, server_default=text("8")
    )
    next_attempt_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    last_error: Mapped[str | None] = mapped_column(String(512), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


# ---------------------------------------------------------------------------
# Phase 9: "The Campsite" Discovery Graph & Opt-In Central Directory
# ---------------------------------------------------------------------------


class FederationDirectoryCard(Base):
    """Cached, locally PQ-verified remote Server Cards discovered via 1-2 hop gossip."""

    __tablename__ = "federation_directory_cards"
    __table_args__ = (
        CheckConstraint("domain = lower(domain)", name="domain_lowercase"),
        CheckConstraint("hop_distance BETWEEN 1 AND 2", name="hop_distance_bounds"),
        Index("ix_federation_directory_cards_expires_at", "expires_at"),
    )

    domain: Mapped[str] = mapped_column(String(255), primary_key=True)
    hop_distance: Mapped[int] = mapped_column(Integer, nullable=False)
    source_peer_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    server_sig_fingerprint_sha384: Mapped[str] = mapped_column(String(96), nullable=False)
    card_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    signature_b64: Mapped[str] = mapped_column(String(5000), nullable=False)
    issued_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)
    fetched_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


# ---------------------------------------------------------------------------
# Phase 10 Wave 2: Hearth Gathering Rituals & Zero-Metadata WebPush/UnifiedPush
# ---------------------------------------------------------------------------


class HearthSpark(Base):
    """Ephemeral 'heading to the fire' signal with optional E2EE note bundle."""

    __tablename__ = "hearth_sparks"
    __table_args__ = (
        CheckConstraint("eta_minutes BETWEEN 0 AND 120", name="eta_minutes_bounds"),
        CheckConstraint("epoch IS NULL OR epoch >= 1", name="epoch_positive"),
        UniqueConstraint("user_id", name="uq_hearth_sparks_user_id"),
        Index("ix_hearth_sparks_expires_at", "expires_at"),
        Index("ix_hearth_sparks_channel_id", "channel_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    channel_id: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=True
    )
    eta_minutes: Mapped[int] = mapped_column(Integer, nullable=False)
    epoch: Mapped[int | None] = mapped_column(Integer, nullable=True)
    sender_device_id: Mapped[UUID | None] = mapped_column(_UUID, nullable=True)
    note_nonce: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    note_ciphertext: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    sender_sig: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


class PushSubscription(Base):
    """WebPush (RFC 8291/8292) or plain UnifiedPush opaque-wakeup endpoint."""

    __tablename__ = "push_subscriptions"
    __table_args__ = (
        CheckConstraint("kind IN ('webpush','unifiedpush')", name="kind_valid"),
        UniqueConstraint(
            "user_id",
            "endpoint_url",
            name="uq_push_subscriptions_user_id_endpoint_url",
        ),
        Index("ix_push_subscriptions_user_id", "user_id"),
        Index("ix_push_subscriptions_user_id_device_id", "user_id", "device_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    device_id: Mapped[UUID | None] = mapped_column(_UUID, nullable=True)
    kind: Mapped[str] = mapped_column(String(16), nullable=False)
    endpoint_url: Mapped[str] = mapped_column(String(1024), nullable=False)
    p256dh_b64: Mapped[str | None] = mapped_column(String(160), nullable=True)
    auth_b64: Mapped[str | None] = mapped_column(String(64), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)


class UserNotificationPreferences(Base):
    """Opt-in per-user push wakeup preferences and quiet-hours window (UTC minutes)."""

    __tablename__ = "user_notification_preferences"
    __table_args__ = (
        CheckConstraint(
            "campfire_lit_threshold BETWEEN 2 AND 16",
            name="campfire_lit_threshold_bounds",
        ),
        CheckConstraint(
            "quiet_hours_start_min BETWEEN 0 AND 1439",
            name="quiet_hours_start_min_bounds",
        ),
        CheckConstraint(
            "quiet_hours_end_min BETWEEN 0 AND 1439",
            name="quiet_hours_end_min_bounds",
        ),
    )

    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), primary_key=True
    )
    push_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    notify_sparks: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    notify_campfire_lit: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    notify_dm_messages: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    notify_dm_calls: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    campfire_lit_threshold: Mapped[int] = mapped_column(
        Integer, nullable=False, default=2, server_default=text("2")
    )
    quiet_hours_enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    quiet_hours_start_min: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1380, server_default=text("1380")
    )
    quiet_hours_end_min: Mapped[int] = mapped_column(
        Integer, nullable=False, default=420, server_default=text("420")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


# ---------------------------------------------------------------------------
# Phase 10 Wave 3: Async E2EE Hearth Traces & Living Ember Warmth
# ---------------------------------------------------------------------------


class HearthTrace(Base):
    """Zero-knowledge expiring artifact pinned to a scene surface."""

    __tablename__ = "hearth_traces"
    __table_args__ = (
        CheckConstraint(
            "trace_kind IN ('pin_note','pin_image','audio_postcard')",
            name="trace_kind_valid",
        ),
        CheckConstraint("epoch >= 1", name="epoch_positive"),
        CheckConstraint("ciphertext_byte_size >= 0", name="ciphertext_byte_size_non_negative"),
        CheckConstraint("expected_blob_bytes >= 0", name="expected_blob_bytes_non_negative"),
        Index("ix_hearth_traces_channel_id_expires_at", "channel_id", "expires_at"),
        Index("ix_hearth_traces_author_id", "author_id"),
        Index("ix_hearth_traces_expires_at", "expires_at"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=False
    )
    author_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    surface_id: Mapped[str] = mapped_column(String(64), nullable=False)
    trace_kind: Mapped[str] = mapped_column(String(24), nullable=False)
    epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    meta_nonce: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    meta_ciphertext: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    sender_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    storage_uuid_path: Mapped[str | None] = mapped_column(String(256), nullable=True)
    ciphertext_byte_size: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    expected_blob_bytes: Mapped[int] = mapped_column(
        BigInteger, nullable=False, default=0, server_default=text("0")
    )
    blob_uploaded: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), nullable=False)


# ---------------------------------------------------------------------------
# Phase 14 Wave 14.1: Diegetic Portals & Open Reachability Contact Cards
# ---------------------------------------------------------------------------


class PortalBinding(Base):
    """Per-channel binding connecting a manifest portal anchor to a remote/local target."""

    __tablename__ = "portal_bindings"
    __table_args__ = (
        UniqueConstraint("channel_id", "portal_id", name="uq_portal_bindings_channel_portal"),
        Index("ix_portal_bindings_channel_id", "channel_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), nullable=False
    )
    portal_id: Mapped[str] = mapped_column(String(64), nullable=False)
    target_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    target_channel_id: Mapped[UUID | None] = mapped_column(_UUID, nullable=True)
    display_label: Mapped[str] = mapped_column(
        String(80), nullable=False, default="", server_default=text("''")
    )
    created_by: Mapped[UUID | None] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="SET NULL"), nullable=True
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class UserContactCard(Base):
    """Single-secret PQ Contact Card intro token (stores ONLY hex SHA-384 hash)."""

    __tablename__ = "user_contact_cards"
    __table_args__ = (
        CheckConstraint("max_uses >= 1", name="max_uses_positive"),
        CheckConstraint("uses_count >= 0", name="uses_count_non_negative"),
        Index("ix_user_contact_cards_user_id", "user_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    intro_token_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    label: Mapped[str] = mapped_column(
        String(64), nullable=False, default="", server_default=text("''")
    )
    expires_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    max_uses: Mapped[int] = mapped_column(
        Integer, nullable=False, default=10, server_default=text("10")
    )
    uses_count: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


# ---------------------------------------------------------------------------
# Phase 14.5: PQ-Megolm Ratchet, PQXDH/SPQR Prekey Bundles & Disappearing TTL
# ---------------------------------------------------------------------------


class UserPrekeyBundle(Base):
    """Per-device Hybrid X25519+ML-KEM-768 Signed Prekey (SPK) bundle."""

    __tablename__ = "user_prekey_bundles"

    device_id: Mapped[UUID] = mapped_column(
        _UUID,
        ForeignKey("user_identity_keys.device_id", ondelete="CASCADE"),
        primary_key=True,
    )
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, index=True
    )
    signed_prekey_id: Mapped[int] = mapped_column(Integer, nullable=False)
    spk_x25519_pub: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False)
    spk_mlkem_pub: Mapped[bytes] = mapped_column(LargeBinary(1184), nullable=False)
    spk_sig: Mapped[bytes] = mapped_column(LargeBinary(3373), nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class UserOneTimePrekey(Base):
    """Single-use Hybrid X25519+ML-KEM-768 One-Time Prekey (OPK) consumed on claim."""

    __tablename__ = "user_one_time_prekeys"
    __table_args__ = (
        UniqueConstraint("device_id", "opk_id", name="uq_user_one_time_prekeys_device_opk"),
        Index(
            "ix_user_one_time_prekeys_device_created_opk",
            "device_id",
            "created_at",
            "opk_id",
        ),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    device_id: Mapped[UUID] = mapped_column(
        _UUID,
        ForeignKey("user_identity_keys.device_id", ondelete="CASCADE"),
        nullable=False,
    )
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    opk_id: Mapped[int] = mapped_column(Integer, nullable=False)
    opk_x25519_pub: Mapped[bytes] = mapped_column(LargeBinary(32), nullable=False)
    opk_mlkem_pub: Mapped[bytes] = mapped_column(LargeBinary(1184), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


# ---------------------------------------------------------------------------
# Phase 15: Immortal Communities & Hearth Keeper Zero-Knowledge Backup Log
# ---------------------------------------------------------------------------


class CommunityMigrationCert(Base):
    """Verified M-of-N PQ-signed ``DomainMigrationCertificate`` records."""

    __tablename__ = "community_migration_certs"
    __table_args__ = (
        CheckConstraint("monotonic_seq >= 1", name="monotonic_seq_positive"),
        UniqueConstraint(
            "community_id",
            "monotonic_seq",
            name="uq_community_migration_certs_community_seq",
        ),
        Index("ix_community_migration_certs_community_id", "community_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    community_id: Mapped[str] = mapped_column(String(96), nullable=False)
    monotonic_seq: Mapped[int] = mapped_column(Integer, nullable=False)
    old_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    new_domain: Mapped[str] = mapped_column(String(255), nullable=False)
    new_api_base_url: Mapped[str] = mapped_column(String(512), nullable=False)
    new_server_sig_fp: Mapped[str] = mapped_column(String(96), nullable=False)
    cert_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class HearthKeeper(Base):
    """Registered volunteer peer replicating opaque ciphertexts & encrypted blobs."""

    __tablename__ = "hearth_keepers"
    __table_args__ = (
        CheckConstraint(
            "quota_bytes >= 1073741824 AND quota_bytes <= 53687091200",
            name="quota_bytes_bounds",
        ),
        CheckConstraint("last_synced_seq >= 0", name="last_synced_seq_non_negative"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False, unique=True
    )
    device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    quota_bytes: Mapped[int] = mapped_column(BigInteger, nullable=False)
    last_synced_seq: Mapped[int] = mapped_column(
        Integer, nullable=False, default=0, server_default=text("0")
    )
    enabled: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class ReplicationLogEntry(Base):
    """Append-only hash-chained zero-plaintext replication log entry."""

    __tablename__ = "replication_log_entries"
    __table_args__ = (
        CheckConstraint(
            "entry_type IN ("
            "'channel_state','identity_key','cek_envelope','message_ciphertext',"
            "'message_tombstone','blob_manifest','poll_ciphertext','trace_ciphertext'"
            ")",
            name="entry_type_valid",
        ),
        Index("ix_replication_log_entries_entry_type", "entry_type"),
        Index("ix_replication_log_entries_entity_id", "entity_id"),
        Index(
            "ix_replication_log_entry_entity_seq",
            "entry_type",
            "entity_id",
            text("seq DESC"),
        ),
    )

    seq: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    prev_entry_hash: Mapped[str] = mapped_column(String(96), nullable=False)
    entry_hash: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    entry_type: Mapped[str] = mapped_column(String(48), nullable=False)
    entity_id: Mapped[str] = mapped_column(String(128), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    server_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


# ---------------------------------------------------------------------------
# Phase 16: Merkle-Batch CEK Envelopes, Hybrid PQ-TreeKEM & Horizontal Scale
# ---------------------------------------------------------------------------


class ChannelTreeKemNode(Base):
    """Public node in a channel's Hybrid PQ-TreeKEM ratchet tree."""

    __tablename__ = "channel_treekem_nodes"
    __table_args__ = (
        CheckConstraint("node_index >= 0", name="node_index_non_negative"),
        CheckConstraint("generation_epoch >= 1", name="generation_epoch_positive"),
    )

    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    node_index: Mapped[int] = mapped_column(Integer, primary_key=True)
    device_id: Mapped[UUID | None] = mapped_column(_UUID, nullable=True)
    kem_pub: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    generation_epoch: Mapped[int] = mapped_column(Integer, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class ChannelTreeKemCommit(Base):
    """Signed Hybrid PQ-TreeKEM v2 epoch commit record."""

    __tablename__ = "channel_treekem_commits"
    __table_args__ = (
        CheckConstraint("epoch >= 1", name="epoch_positive"),
        CheckConstraint("leaf_count >= 1", name="leaf_count_positive"),
    )

    channel_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("channels.id", ondelete="CASCADE"), primary_key=True
    )
    epoch: Mapped[int] = mapped_column(Integer, primary_key=True)
    sender_device_id: Mapped[UUID] = mapped_column(_UUID, nullable=False)
    leaf_count: Mapped[int] = mapped_column(Integer, nullable=False)
    commit_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    commit_sig: Mapped[bytes] = mapped_column(LargeBinary, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class DistributedRoomState(Base):
    """Shared multi-worker room state snapshot with optimistic CAS version."""

    __tablename__ = "distributed_room_state"

    channel_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    state_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    version: Mapped[int] = mapped_column(
        Integer, nullable=False, default=1, server_default=text("1")
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class DistributedRateLimit(Base):
    """Shared multi-worker fixed/sliding window rate limit bucket."""

    __tablename__ = "distributed_rate_limits"
    __table_args__ = (Index("ix_distributed_rate_limits_expires_at", "expires_at"),)

    bucket_key: Mapped[str] = mapped_column(String(256), primary_key=True)
    window_start: Mapped[float] = mapped_column(Float, nullable=False)
    hit_count: Mapped[int] = mapped_column(Integer, nullable=False)
    expires_at: Mapped[float] = mapped_column(Float, nullable=False)


class WsPubsubOverflow(Base):
    """Overflow storage for PostgreSQL LISTEN/NOTIFY WS fanout payloads > 7500 bytes."""

    __tablename__ = "ws_pubsub_overflow"
    __table_args__ = (Index("ix_ws_pubsub_overflow_created_at", "created_at"),)

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    channel: Mapped[str] = mapped_column(String(64), nullable=False)
    payload_json: Mapped[dict[str, Any]] = mapped_column(_JSONB, nullable=False)
    origin_worker_id: Mapped[str] = mapped_column(String(64), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )


class FederationConstellation(Base):
    """Phase 19 configured Nexus Constellation hub (max 5 per server, 3-way opt-in)."""

    __tablename__ = "federation_constellations"
    __table_args__ = (
        UniqueConstraint("nexus_url", name="uq_federation_constellations_nexus_url"),
        Index("ix_federation_constellations_nexus_id", "nexus_id"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    nexus_url: Mapped[str] = mapped_column(String(512), nullable=False)
    nexus_id: Mapped[str | None] = mapped_column(String(96), nullable=True)
    pinned_nexus_sig_pub: Mapped[bytes | None] = mapped_column(LargeBinary, nullable=True)
    endorsed_mesh_peers_json: Mapped[list[dict[str, Any]]] = mapped_column(
        _JSONB, nullable=False, default=list, server_default=text("'[]'")
    )
    active_failover_url: Mapped[str | None] = mapped_column(String(512), nullable=True)
    active_failover_nexus_id: Mapped[str | None] = mapped_column(String(96), nullable=True)
    send_telemetry: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    list_publicly: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    enable_constellation_dms: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=False, server_default=text("false")
    )
    trust_hop1_vouchers: Mapped[bool] = mapped_column(
        Boolean, nullable=False, default=True, server_default=text("true")
    )
    cached_voucher_json: Mapped[dict[str, Any] | None] = mapped_column(_JSONB, nullable=True)
    voucher_expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_synced_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )
    last_error: Mapped[str | None] = mapped_column(String(256), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    updated_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True),
        nullable=False,
        default=_utcnow,
        onupdate=_utcnow,
        server_default=func.now(),
    )


class FederatedDmLease(Base):
    """Phase 19 user-pair-scoped DM authorization lease from PQ Contact Card intro."""

    __tablename__ = "federated_dm_leases"
    __table_args__ = (
        UniqueConstraint(
            "local_user_id",
            "peer_handle",
            name="uq_federated_dm_leases_user_peer",
        ),
        Index("ix_federated_dm_leases_peer_domain", "peer_domain"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    local_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    peer_handle: Mapped[str] = mapped_column(String(320), nullable=False)
    peer_domain: Mapped[str] = mapped_column(String(253), nullable=False)
    source: Mapped[str] = mapped_column(
        String(32), nullable=False, default="contact_card", server_default=text("'contact_card'")
    )
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )
    expires_at: Mapped[datetime | None] = mapped_column(
        DateTime(timezone=True), nullable=True
    )


class FederationSpamSignal(Base):
    """Phase 29 (CF-8) privacy-preserving local spam flag driving domain circuit breakers."""

    __tablename__ = "federation_spam_signals"
    __table_args__ = (
        UniqueConstraint(
            "origin_domain",
            "reporter_user_id",
            name="uq_federation_spam_signals_domain_reporter",
        ),
        Index("ix_federation_spam_signals_domain_created", "origin_domain", "created_at"),
    )

    id: Mapped[UUID] = mapped_column(_UUID, primary_key=True, default=uuid4)
    origin_domain: Mapped[str] = mapped_column(String(253), nullable=False)
    reporter_user_id: Mapped[UUID] = mapped_column(
        _UUID, ForeignKey("users.id", ondelete="CASCADE"), nullable=False
    )
    issuer_nexus_id: Mapped[str | None] = mapped_column(String(96), nullable=True)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), nullable=False, default=_utcnow, server_default=func.now()
    )

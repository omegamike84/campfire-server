"""Phase 1 initial zero-knowledge PostgreSQL schema + Day-1 seams.

Revision ID: 0001_phase1_initial
Revises: None
Create Date: 2026-12-25 00:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001_phase1_initial"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    # 1. Singleton server_settings
    op.create_table(
        "server_settings",
        sa.Column("id", sa.Integer(), nullable=False),
        sa.Column("community_name", sa.String(length=120), nullable=False),
        sa.Column("max_upload_bytes", sa.BigInteger(), nullable=False),
        sa.Column("user_quota_bytes", sa.BigInteger(), nullable=False),
        sa.Column("max_stream_bitrate_kbps", sa.Integer(), nullable=False),
        sa.Column("max_concurrent_streams", sa.Integer(), nullable=False),
        sa.Column("require_invite", sa.Boolean(), server_default=sa.text("true"), nullable=False),
        sa.Column(
            "require_mfa_for_staff",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column("server_password_hash", sa.String(length=255), nullable=True),
        sa.Column("server_sig_public_key", sa.LargeBinary(), nullable=False),
        sa.Column("encrypted_server_secrets", sa.LargeBinary(), nullable=True),
        sa.Column("nexus_url", sa.String(length=512), nullable=True),
        sa.Column(
            "nexus_list_publicly",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "telemetry_opt_in",
            sa.Boolean(),
            server_default=sa.text("false"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("id = 1", name=op.f("ck_server_settings_singleton_id")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_server_settings")),
    )

    # 2. users
    op.create_table(
        "users",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("username", sa.String(length=64), nullable=False),
        sa.Column("home_domain", sa.String(length=255), nullable=False),
        sa.Column("auth_salt", sa.LargeBinary(), nullable=False),
        sa.Column("password_hash", sa.String(length=255), nullable=True),
        sa.Column("recovery_salt", sa.LargeBinary(), nullable=True),
        sa.Column("recovery_auth_hash", sa.String(length=255), nullable=True),
        sa.Column("display_name", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=16), server_default=sa.text("'member'"), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            server_default=sa.text("'active'"),
            nullable=False,
        ),
        sa.Column("is_bot", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("mfa_enabled", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column("totp_secret_enc", sa.LargeBinary(), nullable=True),
        sa.Column("mfa_last_used_step", sa.BigInteger(), nullable=True),
        sa.Column("email_ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("email_lookup_hmac", sa.LargeBinary(), nullable=True),
        sa.Column("default_avatar_preset_id", _UUID, nullable=True),
        sa.Column("is_banned", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "role IN ('owner','admin','moderator','member')",
            name=op.f("ck_users_role_valid"),
        ),
        sa.CheckConstraint(
            "status IN ('pending_claim','active','banned')",
            name=op.f("ck_users_status_valid"),
        ),
        sa.CheckConstraint(
            "status = 'pending_claim' OR password_hash IS NOT NULL",
            name=op.f("ck_users_password_hash_required_when_active"),
        ),
        sa.CheckConstraint(
            "status = 'pending_claim' OR recovery_salt IS NOT NULL",
            name=op.f("ck_users_recovery_salt_required_when_active"),
        ),
        sa.CheckConstraint(
            "status = 'pending_claim' OR recovery_auth_hash IS NOT NULL",
            name=op.f("ck_users_recovery_auth_hash_required_when_active"),
        ),
        sa.CheckConstraint("username = lower(username)", name=op.f("ck_users_username_lowercase")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_users")),
        sa.UniqueConstraint("username", name=op.f("uq_users_username")),
    )

    # 3. user_mfa_backup_codes
    op.create_table(
        "user_mfa_backup_codes",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("code_hash", sa.String(length=255), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_mfa_backup_codes_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_mfa_backup_codes")),
    )
    op.create_index(
        op.f("ix_user_mfa_backup_codes_user_id"),
        "user_mfa_backup_codes",
        ["user_id"],
        unique=False,
    )

    # 4. user_identity_keys
    op.create_table(
        "user_identity_keys",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("device_id", _UUID, nullable=False),
        sa.Column("device_label_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("ik_sig_pub", sa.LargeBinary(), nullable=False),
        sa.Column("dk_kem_pub", sa.LargeBinary(), nullable=False),
        sa.Column("device_self_sig", sa.LargeBinary(), nullable=False),
        sa.Column("fingerprint_sha384", sa.String(length=96), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_identity_keys_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_identity_keys")),
    )
    op.create_index(
        op.f("ix_user_identity_keys_user_id"),
        "user_identity_keys",
        ["user_id"],
        unique=False,
    )
    op.create_index(
        op.f("ix_user_identity_keys_device_id"),
        "user_identity_keys",
        ["device_id"],
        unique=True,
    )

    # 5. user_key_backups
    op.create_table(
        "user_key_backups",
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("kdf_params_json", _JSONB, nullable=False),
        sa.Column("password_wrapped_vault", sa.LargeBinary(), nullable=False),
        sa.Column("recovery_wrapped_vault", sa.LargeBinary(), nullable=False),
        sa.Column("vault_version", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_key_backups_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_user_key_backups")),
    )

    # 6. sessions
    op.create_table(
        "sessions",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("device_id", _UUID, nullable=False),
        sa.Column("refresh_token_hash", sa.String(length=96), nullable=False),
        sa.Column("token_family_id", _UUID, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "last_seen_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_sessions_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_sessions")),
        sa.UniqueConstraint("refresh_token_hash", name=op.f("uq_sessions_refresh_token_hash")),
    )
    op.create_index(op.f("ix_sessions_user_id"), "sessions", ["user_id"], unique=False)
    op.create_index(op.f("ix_sessions_device_id"), "sessions", ["device_id"], unique=False)
    op.create_index(
        op.f("ix_sessions_token_family_id"), "sessions", ["token_family_id"], unique=False
    )

    # 7. account_claim_tokens
    op.create_table(
        "account_claim_tokens",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("token_hash", sa.String(length=96), nullable=False),
        sa.Column("created_by_admin_id", _UUID, nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["created_by_admin_id"],
            ["users.id"],
            name=op.f("fk_account_claim_tokens_created_by_admin_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_account_claim_tokens_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_account_claim_tokens")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_account_claim_tokens_token_hash")),
    )
    op.create_index(
        op.f("ix_account_claim_tokens_user_id"),
        "account_claim_tokens",
        ["user_id"],
        unique=False,
    )

    # 8. password_reset_tokens
    op.create_table(
        "password_reset_tokens",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("source", sa.String(length=16), nullable=False),
        sa.Column("token_hash", sa.String(length=96), nullable=False),
        sa.Column("created_by_admin_id", _UUID, nullable=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "source IN ('admin','smtp')",
            name=op.f("ck_password_reset_tokens_source_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by_admin_id"],
            ["users.id"],
            name=op.f("fk_password_reset_tokens_created_by_admin_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_password_reset_tokens_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_password_reset_tokens")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_password_reset_tokens_token_hash")),
    )
    op.create_index(
        op.f("ix_password_reset_tokens_user_id"),
        "password_reset_tokens",
        ["user_id"],
        unique=False,
    )

    # 9. recovery_reset_challenges
    op.create_table(
        "recovery_reset_challenges",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("challenge_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_recovery_reset_challenges_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_recovery_reset_challenges")),
    )
    op.create_index(
        op.f("ix_recovery_reset_challenges_user_id"),
        "recovery_reset_challenges",
        ["user_id"],
        unique=False,
    )

    # 10. invites
    op.create_table(
        "invites",
        sa.Column("code", sa.String(length=128), nullable=False),
        sa.Column("created_by", _UUID, nullable=True),
        sa.Column(
            "grants_role",
            sa.String(length=16),
            server_default=sa.text("'member'"),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("max_uses", sa.Integer(), nullable=True),
        sa.Column("use_count", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("revoked", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "grants_role IN ('owner','admin','moderator','member')",
            name=op.f("ck_invites_grants_role_valid"),
        ),
        sa.CheckConstraint(
            "use_count >= 0",
            name=op.f("ck_invites_use_count_non_negative"),
        ),
        sa.CheckConstraint(
            "max_uses IS NULL OR max_uses >= 1",
            name=op.f("ck_invites_max_uses_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_invites_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("code", name=op.f("pk_invites")),
    )

    # 11. channels
    op.create_table(
        "channels",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("name", sa.String(length=100), nullable=False),
        sa.Column("name_ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("type", sa.String(length=16), nullable=False),
        sa.Column("position", sa.Integer(), server_default=sa.text("0"), nullable=False),
        sa.Column("is_private", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "federation_access",
            sa.String(length=24),
            server_default=sa.text("'local_only'"),
            nullable=False,
        ),
        sa.Column("current_key_epoch", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("theme_tag", sa.String(length=64), nullable=True),
        sa.Column("scene_id", sa.String(length=64), nullable=True),
        sa.Column("max_occupants", sa.Integer(), server_default=sa.text("16"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "type IN ('text','video','campfire')",
            name=op.f("ck_channels_type_valid"),
        ),
        sa.CheckConstraint(
            "federation_access IN ('local_only','federated_public','federated_allowlist')",
            name=op.f("ck_channels_federation_access_valid"),
        ),
        sa.CheckConstraint(
            "current_key_epoch >= 1",
            name=op.f("ck_channels_current_key_epoch_positive"),
        ),
        sa.CheckConstraint(
            "max_occupants BETWEEN 2 AND 16",
            name=op.f("ck_channels_max_occupants_bounds"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_channels")),
    )

    # 12. channel_members
    op.create_table(
        "channel_members",
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column(
            "added_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_channel_members_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_channel_members_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("channel_id", "user_id", name=op.f("pk_channel_members")),
    )

    # 13. channel_key_epochs
    op.create_table(
        "channel_key_epochs",
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("created_by_device_id", _UUID, nullable=False),
        sa.Column("rotation_reason", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("epoch >= 1", name=op.f("ck_channel_key_epochs_epoch_positive")),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_channel_key_epochs_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("channel_id", "epoch", name=op.f("pk_channel_key_epochs")),
    )

    # 14. channel_key_envelopes
    op.create_table(
        "channel_key_envelopes",
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("recipient_device_id", _UUID, nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("kem_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("wrapped_cek", sa.LargeBinary(), nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["channel_id", "epoch"],
            ["channel_key_epochs.channel_id", "channel_key_epochs.epoch"],
            name="fk_channel_key_envelopes_epoch",
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "channel_id",
            "epoch",
            "recipient_device_id",
            name=op.f("pk_channel_key_envelopes"),
        ),
    )
    op.create_index(
        op.f("ix_channel_key_envelopes_recipient_device_id"),
        "channel_key_envelopes",
        ["recipient_device_id"],
        unique=False,
    )

    # 15. messages (ZERO plaintext columns)
    op.create_table(
        "messages",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("author_id", _UUID, nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("reply_to_id", _UUID, nullable=True),
        sa.Column(
            "message_type",
            sa.String(length=16),
            server_default=sa.text("'default'"),
            nullable=False,
        ),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column("edited_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("deleted_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint("epoch >= 1", name=op.f("ck_messages_epoch_positive")),
        sa.CheckConstraint(
            "message_type IN ('default','poll','system')",
            name=op.f("ck_messages_message_type_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["author_id"],
            ["users.id"],
            name=op.f("fk_messages_author_id_users"),
            ondelete="RESTRICT",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_messages_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_messages")),
    )
    op.create_index(op.f("ix_messages_author_id"), "messages", ["author_id"], unique=False)
    op.create_index(
        "ix_messages_channel_created_desc",
        "messages",
        ["channel_id", sa.text("created_at DESC")],
        unique=False,
    )

    # 16. avatar_presets
    op.create_table(
        "avatar_presets",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("name", sa.String(length=64), nullable=False),
        sa.Column("theme_tag", sa.String(length=64), nullable=True),
        sa.Column("recipe_json", _JSONB, nullable=False),
        sa.Column("is_default", sa.Boolean(), server_default=sa.text("false"), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_avatar_presets_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_avatar_presets")),
    )
    op.create_index(
        op.f("ix_avatar_presets_user_id"), "avatar_presets", ["user_id"], unique=False
    )

    # 17. moderation_logs
    op.create_table(
        "moderation_logs",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("action", sa.String(length=64), nullable=False),
        sa.Column("actor_id", _UUID, nullable=True),
        sa.Column("target_user_id", _UUID, nullable=True),
        sa.Column("channel_id", _UUID, nullable=True),
        sa.Column("notes_encrypted", sa.LargeBinary(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["actor_id"],
            ["users.id"],
            name=op.f("fk_moderation_logs_actor_id_users"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_moderation_logs_channel_id_channels"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["target_user_id"],
            ["users.id"],
            name=op.f("fk_moderation_logs_target_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_moderation_logs")),
    )
    op.create_index(
        op.f("ix_moderation_logs_action"), "moderation_logs", ["action"], unique=False
    )
    op.create_index(
        op.f("ix_moderation_logs_target_user_id"),
        "moderation_logs",
        ["target_user_id"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(op.f("ix_moderation_logs_target_user_id"), table_name="moderation_logs")
    op.drop_index(op.f("ix_moderation_logs_action"), table_name="moderation_logs")
    op.drop_table("moderation_logs")

    op.drop_index(op.f("ix_avatar_presets_user_id"), table_name="avatar_presets")
    op.drop_table("avatar_presets")

    op.drop_index("ix_messages_channel_created_desc", table_name="messages")
    op.drop_index(op.f("ix_messages_author_id"), table_name="messages")
    op.drop_table("messages")

    op.drop_index(
        op.f("ix_channel_key_envelopes_recipient_device_id"),
        table_name="channel_key_envelopes",
    )
    op.drop_table("channel_key_envelopes")
    op.drop_table("channel_key_epochs")
    op.drop_table("channel_members")
    op.drop_table("channels")
    op.drop_table("invites")

    op.drop_index(
        op.f("ix_recovery_reset_challenges_user_id"),
        table_name="recovery_reset_challenges",
    )
    op.drop_table("recovery_reset_challenges")

    op.drop_index(
        op.f("ix_password_reset_tokens_user_id"),
        table_name="password_reset_tokens",
    )
    op.drop_table("password_reset_tokens")

    op.drop_index(
        op.f("ix_account_claim_tokens_user_id"),
        table_name="account_claim_tokens",
    )
    op.drop_table("account_claim_tokens")

    op.drop_index(op.f("ix_sessions_token_family_id"), table_name="sessions")
    op.drop_index(op.f("ix_sessions_device_id"), table_name="sessions")
    op.drop_index(op.f("ix_sessions_user_id"), table_name="sessions")
    op.drop_table("sessions")

    op.drop_table("user_key_backups")

    op.drop_index(op.f("ix_user_identity_keys_device_id"), table_name="user_identity_keys")
    op.drop_index(op.f("ix_user_identity_keys_user_id"), table_name="user_identity_keys")
    op.drop_table("user_identity_keys")

    op.drop_index(
        op.f("ix_user_mfa_backup_codes_user_id"),
        table_name="user_mfa_backup_codes",
    )
    op.drop_table("user_mfa_backup_codes")

    op.drop_table("users")
    op.drop_table("server_settings")

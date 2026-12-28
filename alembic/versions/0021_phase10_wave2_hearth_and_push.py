"""Phase 10 Wave 2: Hearth gathering rituals, E2EE sparks, and zero-metadata push.

Revision ID: 0021_phase10_wave2_hearth_and_push
Revises: 0020_phase10_wave1_seq_unread
Create Date: 2026-12-27 20:05:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0021_phase10_wave2_hearth_and_push"
down_revision: str | None = "0020_phase10_wave1_seq_unread"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    op.create_table(
        "hearth_sparks",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=True),
        sa.Column("eta_minutes", sa.Integer(), nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=True),
        sa.Column("sender_device_id", _UUID, nullable=True),
        sa.Column("note_nonce", sa.LargeBinary(), nullable=True),
        sa.Column("note_ciphertext", sa.LargeBinary(), nullable=True),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "eta_minutes BETWEEN 0 AND 120",
            name=op.f("ck_hearth_sparks_eta_minutes_bounds"),
        ),
        sa.CheckConstraint(
            "epoch IS NULL OR epoch >= 1",
            name=op.f("ck_hearth_sparks_epoch_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_hearth_sparks_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_hearth_sparks_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_hearth_sparks")),
        sa.UniqueConstraint("user_id", name=op.f("uq_hearth_sparks_user_id")),
    )
    op.create_index("ix_hearth_sparks_expires_at", "hearth_sparks", ["expires_at"])
    op.create_index("ix_hearth_sparks_channel_id", "hearth_sparks", ["channel_id"])

    op.create_table(
        "push_subscriptions",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("device_id", _UUID, nullable=True),
        sa.Column("kind", sa.String(length=16), nullable=False),
        sa.Column("endpoint_url", sa.String(length=1024), nullable=False),
        sa.Column("p256dh_b64", sa.String(length=160), nullable=True),
        sa.Column("auth_b64", sa.String(length=64), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            "kind IN ('webpush','unifiedpush')",
            name=op.f("ck_push_subscriptions_kind_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_push_subscriptions_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_push_subscriptions")),
        sa.UniqueConstraint(
            "user_id",
            "endpoint_url",
            name="uq_push_subscriptions_user_id_endpoint_url",
        ),
    )
    op.create_index("ix_push_subscriptions_user_id", "push_subscriptions", ["user_id"])
    op.create_index(
        "ix_push_subscriptions_user_id_device_id",
        "push_subscriptions",
        ["user_id", "device_id"],
    )

    op.create_table(
        "user_notification_preferences",
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column(
            "push_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "notify_sparks",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "notify_campfire_lit",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "notify_dm_messages",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "notify_dm_calls",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "campfire_lit_threshold",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("2"),
        ),
        sa.Column(
            "quiet_hours_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "quiet_hours_start_min",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1380"),
        ),
        sa.Column(
            "quiet_hours_end_min",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("420"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "campfire_lit_threshold BETWEEN 2 AND 16",
            name=op.f("ck_user_notification_preferences_campfire_lit_threshold_bounds"),
        ),
        sa.CheckConstraint(
            "quiet_hours_start_min BETWEEN 0 AND 1439",
            name=op.f("ck_user_notification_preferences_quiet_hours_start_min_bounds"),
        ),
        sa.CheckConstraint(
            "quiet_hours_end_min BETWEEN 0 AND 1439",
            name=op.f("ck_user_notification_preferences_quiet_hours_end_min_bounds"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_notification_preferences_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", name=op.f("pk_user_notification_preferences")),
    )


def downgrade() -> None:
    op.drop_table("user_notification_preferences")
    op.drop_index("ix_push_subscriptions_user_id_device_id", table_name="push_subscriptions")
    op.drop_index("ix_push_subscriptions_user_id", table_name="push_subscriptions")
    op.drop_table("push_subscriptions")
    op.drop_index("ix_hearth_sparks_channel_id", table_name="hearth_sparks")
    op.drop_index("ix_hearth_sparks_expires_at", table_name="hearth_sparks")
    op.drop_table("hearth_sparks")

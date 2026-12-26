"""Wave 2 scalability, lookup, FK child, and maintenance expiry indexes.

Revision ID: 0007_scalability_indexes
Revises: 0006_cek_rotation_pending
Create Date: 2026-12-25 21:45:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0007_scalability_indexes"
down_revision: str | None = "0006_cek_rotation_pending"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "postgresql":
        op.create_index(
            "ix_users_email_lookup_hmac",
            "users",
            ["email_lookup_hmac"],
            unique=True,
            postgresql_where=sa.text("email_lookup_hmac IS NOT NULL"),
        )
    else:
        op.create_index(
            "ix_users_email_lookup_hmac",
            "users",
            ["email_lookup_hmac"],
            unique=True,
            sqlite_where=sa.text("email_lookup_hmac IS NOT NULL"),
        )

    op.create_index("ix_moderation_logs_created_at_desc", "moderation_logs", ["created_at"])
    op.create_index("ix_users_active_status", "users", ["status", "is_banned"])

    # FK child indexes
    op.create_index("ix_attachments_channel_id", "attachments", ["channel_id"])
    op.create_index("ix_polls_channel_id", "polls", ["channel_id"])
    op.create_index("ix_channel_read_states_channel_id", "channel_read_states", ["channel_id"])
    op.create_index("ix_poll_votes_user_id", "poll_votes", ["user_id"])
    op.create_index("ix_message_reactions_user_id", "message_reactions", ["user_id"])

    # Maintenance reaper expiry indexes
    op.create_index(
        "ix_recovery_reset_challenges_expires_at",
        "recovery_reset_challenges",
        ["expires_at"],
    )
    op.create_index(
        "ix_password_reset_tokens_expires_at",
        "password_reset_tokens",
        ["expires_at"],
    )
    op.create_index(
        "ix_account_claim_tokens_expires_at",
        "account_claim_tokens",
        ["expires_at"],
    )


def downgrade() -> None:
    op.drop_index("ix_account_claim_tokens_expires_at", table_name="account_claim_tokens")
    op.drop_index("ix_password_reset_tokens_expires_at", table_name="password_reset_tokens")
    op.drop_index(
        "ix_recovery_reset_challenges_expires_at",
        table_name="recovery_reset_challenges",
    )
    op.drop_index("ix_message_reactions_user_id", table_name="message_reactions")
    op.drop_index("ix_poll_votes_user_id", table_name="poll_votes")
    op.drop_index("ix_channel_read_states_channel_id", table_name="channel_read_states")
    op.drop_index("ix_polls_channel_id", table_name="polls")
    op.drop_index("ix_attachments_channel_id", table_name="attachments")
    op.drop_index("ix_users_active_status", table_name="users")
    op.drop_index("ix_moderation_logs_created_at_desc", table_name="moderation_logs")
    op.drop_index("ix_users_email_lookup_hmac", table_name="users")

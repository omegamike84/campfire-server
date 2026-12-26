"""Phase 9.1: Sync wave-2 scalability indexes and add federation/guest composite indexes.

Revision ID: 0018_phase91_scalability_indexes
Revises: 0017_phase9_discovery
Create Date: 2026-12-26 22:35:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0018_phase91_scalability_indexes"
down_revision: str | None = "0017_phase9_discovery"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_pg = bind.dialect.name == "postgresql"

    # Ensure all 11 indexes from 0007_scalability_indexes exist idempotently.
    if is_pg:
        op.create_index(
            "ix_users_email_lookup_hmac",
            "users",
            ["email_lookup_hmac"],
            unique=True,
            if_not_exists=True,
            postgresql_where=sa.text("email_lookup_hmac IS NOT NULL"),
        )
    else:
        op.create_index(
            "ix_users_email_lookup_hmac",
            "users",
            ["email_lookup_hmac"],
            unique=True,
            if_not_exists=True,
            sqlite_where=sa.text("email_lookup_hmac IS NOT NULL"),
        )

    op.create_index(
        "ix_moderation_logs_created_at_desc",
        "moderation_logs",
        ["created_at"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_users_active_status",
        "users",
        ["status", "is_banned"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_attachments_channel_id",
        "attachments",
        ["channel_id"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_polls_channel_id",
        "polls",
        ["channel_id"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_channel_read_states_channel_id",
        "channel_read_states",
        ["channel_id"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_poll_votes_user_id",
        "poll_votes",
        ["user_id"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_message_reactions_user_id",
        "message_reactions",
        ["user_id"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_recovery_reset_challenges_expires_at",
        "recovery_reset_challenges",
        ["expires_at"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_password_reset_tokens_expires_at",
        "password_reset_tokens",
        ["expires_at"],
        if_not_exists=True,
    )
    op.create_index(
        "ix_account_claim_tokens_expires_at",
        "account_claim_tokens",
        ["expires_at"],
        if_not_exists=True,
    )

    # Phase 9.1 composite & partial indexes for federation outbox, guest reaper & shadow lookups.
    if is_pg:
        op.create_index(
            "ix_federation_dm_outbox_status_next_attempt",
            "federation_dm_outbox",
            ["status", "next_attempt_at"],
            if_not_exists=True,
            postgresql_where=sa.text("status = 'pending'"),
        )
        op.create_index(
            "ix_users_remote_home_domain",
            "users",
            ["home_domain"],
            if_not_exists=True,
            postgresql_where=sa.text("is_remote IS TRUE"),
        )
    else:
        op.create_index(
            "ix_federation_dm_outbox_status_next_attempt",
            "federation_dm_outbox",
            ["status", "next_attempt_at"],
            if_not_exists=True,
        )
        op.create_index(
            "ix_users_remote_home_domain",
            "users",
            ["home_domain"],
            if_not_exists=True,
        )

    op.create_index(
        "ix_federated_guest_grants_peer_domain_expires_at",
        "federated_guest_grants",
        ["peer_domain", "expires_at"],
        if_not_exists=True,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_federated_guest_grants_peer_domain_expires_at",
        table_name="federated_guest_grants",
    )
    op.drop_index("ix_users_remote_home_domain", table_name="users")
    op.drop_index(
        "ix_federation_dm_outbox_status_next_attempt",
        table_name="federation_dm_outbox",
    )

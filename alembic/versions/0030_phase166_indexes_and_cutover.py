"""Phase 16.6 Wave A: Composite/partial scale indexes for hot query paths.

Revision ID: 0030_phase166_indexes_and_cutover
Revises: 0029_phase165_deniable_dm_queue
Create Date: 2026-12-28 04:55:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0030_phase166_indexes_and_cutover"
down_revision: str | None = "0029_phase165_deniable_dm_queue"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    # 1. Replication log latest-per-(entry_type, entity_id) composite index.
    op.create_index(
        "ix_replication_log_entry_entity_seq",
        "replication_log_entries",
        ["entry_type", "entity_id", sa.text("seq DESC")],
    )

    # 2. OPK FIFO consumption composite index (replaces redundant device_id-only index).
    op.create_index(
        "ix_user_one_time_prekeys_device_created_opk",
        "user_one_time_prekeys",
        ["device_id", "created_at", "opk_id"],
    )
    op.drop_index("ix_user_one_time_prekeys_device_id", table_name="user_one_time_prekeys")

    # 3. Standalone expires_at indexes for reaper sweeps.
    op.create_index(
        "ix_federated_guest_grants_expires_at",
        "federated_guest_grants",
        ["expires_at"],
    )
    op.create_index(
        "ix_hearth_traces_expires_at",
        "hearth_traces",
        ["expires_at"],
    )

    # 4. Partial indexes for sparse message expiration/queue timestamps.
    op.drop_index("ix_messages_expires_at", table_name="messages")
    op.create_index(
        "ix_messages_expires_at",
        "messages",
        ["expires_at"],
        postgresql_where=sa.text("expires_at IS NOT NULL"),
        sqlite_where=sa.text("expires_at IS NOT NULL"),
    )
    op.drop_index("ix_messages_queue_expires_at", table_name="messages")
    op.create_index(
        "ix_messages_queue_expires_at",
        "messages",
        ["queue_expires_at"],
        postgresql_where=sa.text("queue_expires_at IS NOT NULL"),
        sqlite_where=sa.text("queue_expires_at IS NOT NULL"),
    )


def downgrade() -> None:
    op.drop_index("ix_messages_queue_expires_at", table_name="messages")
    op.create_index("ix_messages_queue_expires_at", "messages", ["queue_expires_at"])
    op.drop_index("ix_messages_expires_at", table_name="messages")
    op.create_index("ix_messages_expires_at", "messages", ["expires_at"])

    op.drop_index("ix_hearth_traces_expires_at", table_name="hearth_traces")
    op.drop_index("ix_federated_guest_grants_expires_at", table_name="federated_guest_grants")

    op.create_index(
        "ix_user_one_time_prekeys_device_id",
        "user_one_time_prekeys",
        ["device_id"],
    )
    op.drop_index(
        "ix_user_one_time_prekeys_device_created_opk",
        table_name="user_one_time_prekeys",
    )

    op.drop_index(
        "ix_replication_log_entry_entity_seq",
        table_name="replication_log_entries",
    )

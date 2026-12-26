"""Phase 1 performance indexes for channel membership, messages, and sessions.

Revision ID: 0003_phase1_perf_indexes
Revises: 0002_phase1_security_hardening
Create Date: 2026-12-25 17:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003_phase1_perf_indexes"
down_revision: str | None = "0002_phase1_security_hardening"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    op.create_index("ix_channel_members_user_id", "channel_members", ["user_id"])
    if bind.dialect.name == "postgresql":
        op.create_index(
            "ix_messages_channel_active_created_id_desc",
            "messages",
            ["channel_id", sa.text("created_at DESC"), sa.text("id DESC")],
            postgresql_where=sa.text("deleted_at IS NULL"),
        )
    else:
        op.create_index(
            "ix_messages_channel_active_created_id_desc",
            "messages",
            ["channel_id", sa.text("created_at DESC"), sa.text("id DESC")],
            sqlite_where=sa.text("deleted_at IS NULL"),
        )
    op.create_index("ix_sessions_expires_at", "sessions", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_sessions_expires_at", table_name="sessions")
    op.drop_index("ix_messages_channel_active_created_id_desc", table_name="messages")
    op.drop_index("ix_channel_members_user_id", table_name="channel_members")

"""Phase 10 Wave 5: Bridge bot configs for opt-in sidecar bridges.

Revision ID: 0024_phase10_wave5_bridge_bots
Revises: 0023_phase10_wave4_archived_channels
Create Date: 2026-12-27 20:40:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0024_phase10_wave5_bridge_bots"
down_revision: str | None = "0023_phase10_wave4_archived_channels"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_NETWORK_CHECK = "network IN ('matrix','xmpp','discord','irc')"


def upgrade() -> None:
    op.create_table(
        "bridge_bot_configs",
        sa.Column("bot_user_id", _UUID, nullable=False),
        sa.Column("network", sa.String(length=24), nullable=False),
        sa.Column("network_label", sa.String(length=48), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            _NETWORK_CHECK,
            name=op.f("ck_bridge_bot_configs_bridge_network_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["bot_user_id"],
            ["users.id"],
            name=op.f("fk_bridge_bot_configs_bot_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("bot_user_id", name=op.f("pk_bridge_bot_configs")),
    )


def downgrade() -> None:
    op.drop_table("bridge_bot_configs")

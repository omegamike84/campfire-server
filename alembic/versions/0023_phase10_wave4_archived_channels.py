"""Phase 10 Wave 4: Archived read-only channels for historical import.

Revision ID: 0023_phase10_wave4_archived_channels
Revises: 0022_phase10_wave3_traces_and_ember
Create Date: 2026-12-27 20:30:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0023_phase10_wave4_archived_channels"
down_revision: str | None = "0022_phase10_wave3_traces_and_ember"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("channels") as batch_op:
            batch_op.add_column(
                sa.Column(
                    "is_archived",
                    sa.Boolean(),
                    nullable=False,
                    server_default=sa.text("false"),
                )
            )
    else:
        op.add_column(
            "channels",
            sa.Column(
                "is_archived",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            ),
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("channels") as batch_op:
            batch_op.drop_column("is_archived")
    else:
        op.drop_column("channels", "is_archived")

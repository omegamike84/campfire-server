"""Add cek_rotation_pending flag to channels.

Revision ID: 0006_cek_rotation_pending
Revises: 0005_server_icon
Create Date: 2026-12-25 21:30:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0006_cek_rotation_pending"
down_revision: str | None = "0005_server_icon"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "channels",
        sa.Column(
            "cek_rotation_pending",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
    )


def downgrade() -> None:
    op.drop_column("channels", "cek_rotation_pending")

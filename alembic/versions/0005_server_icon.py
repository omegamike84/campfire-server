"""Add optional server icon columns to server_settings.

Revision ID: 0005_server_icon
Revises: 0004_phase2_schema
Create Date: 2026-12-25 21:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0005_server_icon"
down_revision: str | None = "0004_phase2_schema"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("server_settings", sa.Column("icon_bytes", sa.LargeBinary(), nullable=True))
    op.add_column("server_settings", sa.Column("icon_mime", sa.String(length=32), nullable=True))
    op.add_column("server_settings", sa.Column("icon_sha256", sa.String(length=64), nullable=True))


def downgrade() -> None:
    op.drop_column("server_settings", "icon_sha256")
    op.drop_column("server_settings", "icon_mime")
    op.drop_column("server_settings", "icon_bytes")

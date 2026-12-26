"""Add integrity and FK cascade indexes for avatar presets and channel overrides.

Revision ID: 0009_avatar_integrity_indexes
Revises: 0008_scenes_and_channel_avatars
Create Date: 2026-12-26 02:35:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0009_avatar_integrity_indexes"
down_revision: str | None = "0008_scenes_and_channel_avatars"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.create_index(
        "ix_user_campfire_avatars_preset_id",
        "user_campfire_avatars",
        ["preset_id"],
    )
    op.create_index(
        "uq_avatar_presets_user_default",
        "avatar_presets",
        ["user_id"],
        unique=True,
        postgresql_where=sa.text("is_default IS TRUE"),
        sqlite_where=sa.text("is_default = 1"),
    )


def downgrade() -> None:
    op.drop_index("uq_avatar_presets_user_default", table_name="avatar_presets")
    op.drop_index("ix_user_campfire_avatars_preset_id", table_name="user_campfire_avatars")

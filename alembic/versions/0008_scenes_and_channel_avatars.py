"""Add default_campfire_scene_id to server_settings and user_campfire_avatars table.

Revision ID: 0008_scenes_and_channel_avatars
Revises: 0007_scalability_indexes
Create Date: 2026-12-26 01:45:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0008_scenes_and_channel_avatars"
down_revision: str | None = "0007_scalability_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    op.add_column(
        "server_settings",
        sa.Column(
            "default_campfire_scene_id",
            sa.String(length=64),
            nullable=False,
            server_default=sa.text("'forest_camp_v1'"),
        ),
    )

    op.create_table(
        "user_campfire_avatars",
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("preset_id", _UUID, nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_campfire_avatars_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_user_campfire_avatars_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["preset_id"],
            ["avatar_presets.id"],
            name=op.f("fk_user_campfire_avatars_preset_id_avatar_presets"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "user_id",
            "channel_id",
            name=op.f("pk_user_campfire_avatars"),
        ),
    )
    op.create_index(
        "ix_user_campfire_avatars_channel_id",
        "user_campfire_avatars",
        ["channel_id"],
    )


def downgrade() -> None:
    op.drop_index("ix_user_campfire_avatars_channel_id", table_name="user_campfire_avatars")
    op.drop_table("user_campfire_avatars")
    op.drop_column("server_settings", "default_campfire_scene_id")

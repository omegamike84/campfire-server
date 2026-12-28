"""Switch default_campfire_scene_id to retro_forest_camp_2d_v1 and remap retired scenes.

Revision ID: 0011_default_2d_campfire
Revises: 0010_user_deleted_status
Create Date: 2026-12-26 11:25:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0011_default_2d_campfire"
down_revision: str | None = "0010_user_deleted_status"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_RETIRED_2D_SCENES = (
    "starship_bridge_2d_v1",
    "wild_west_saloon_2d_v1",
    "dark_hearth_2d_v1",
)
_RETIRED_3D_SCENES = (
    "scifi_outpost_v1",
    "wild_west_saloon_v1",
)
_ALL_RETIRED_SCENES = _RETIRED_2D_SCENES + _RETIRED_3D_SCENES


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("server_settings") as batch_op:
            batch_op.alter_column(
                "default_campfire_scene_id",
                existing_type=sa.String(length=64),
                existing_nullable=False,
                server_default=sa.text("'retro_forest_camp_2d_v1'"),
            )
    else:
        op.alter_column(
            "server_settings",
            "default_campfire_scene_id",
            existing_type=sa.String(length=64),
            existing_nullable=False,
            server_default=sa.text("'retro_forest_camp_2d_v1'"),
        )

    retired_all_sql = ", ".join(f"'{s}'" for s in _ALL_RETIRED_SCENES)
    retired_2d_sql = ", ".join(f"'{s}'" for s in _RETIRED_2D_SCENES)
    retired_3d_sql = ", ".join(f"'{s}'" for s in _RETIRED_3D_SCENES)

    op.execute(
        sa.text(
            f"UPDATE server_settings SET default_campfire_scene_id = 'retro_forest_camp_2d_v1' "  # noqa: S608
            f"WHERE default_campfire_scene_id IN ({retired_all_sql})"
        )
    )
    op.execute(
        sa.text(
            f"UPDATE channels SET scene_id = 'retro_forest_camp_2d_v1', theme_tag = 'fantasy' "  # noqa: S608
            f"WHERE type = 'campfire' AND scene_id IN ({retired_2d_sql})"
        )
    )
    op.execute(
        sa.text(
            f"UPDATE channels SET scene_id = 'forest_camp_v1', theme_tag = 'fantasy' "  # noqa: S608
            f"WHERE type = 'campfire' AND scene_id IN ({retired_3d_sql})"
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("server_settings") as batch_op:
            batch_op.alter_column(
                "default_campfire_scene_id",
                existing_type=sa.String(length=64),
                existing_nullable=False,
                server_default=sa.text("'forest_camp_v1'"),
            )
    else:
        op.alter_column(
            "server_settings",
            "default_campfire_scene_id",
            existing_type=sa.String(length=64),
            existing_nullable=False,
            server_default=sa.text("'forest_camp_v1'"),
        )

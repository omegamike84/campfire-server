"""Phase 6 Wave 1: custom rooms, jukebox tracks, custom avatar assets, and E2EE group DMs.

Revision ID: 0014_phase6_rooms_jukebox_group_dms
Revises: 0013_phase55_bots_and_commands
Create Date: 2026-12-26 18:30:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0014_phase6_rooms_jukebox_group_dms"
down_revision: str | None = "0013_phase55_bots_and_commands"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")

_CHANNEL_SCENE_SOURCE_CHECK = "scene_source IN ('builtin','server_e2ee','workshop')"
_DM_GROUP_PAIR_KEY_CHECK = (
    "((is_group = false AND pair_key IS NOT NULL) OR (is_group = true AND pair_key IS NULL))"
)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. Extend channels with scene provenance metadata
    if is_sqlite:
        with op.batch_alter_table("channels", recreate="always") as batch_op:
            batch_op.add_column(
                sa.Column(
                    "scene_source",
                    sa.String(length=24),
                    nullable=False,
                    server_default=sa.text("'builtin'"),
                )
            )
            batch_op.add_column(
                sa.Column("scene_sha384", sa.String(length=96), nullable=True)
            )
            batch_op.add_column(
                sa.Column("workshop_id", sa.String(length=128), nullable=True)
            )
            batch_op.create_check_constraint(
                op.f("ck_channels_scene_source_valid"),
                _CHANNEL_SCENE_SOURCE_CHECK,
            )
    else:
        op.add_column(
            "channels",
            sa.Column(
                "scene_source",
                sa.String(length=24),
                nullable=False,
                server_default=sa.text("'builtin'"),
            ),
        )
        op.add_column("channels", sa.Column("scene_sha384", sa.String(length=96), nullable=True))
        op.add_column("channels", sa.Column("workshop_id", sa.String(length=128), nullable=True))
        op.create_check_constraint(
            op.f("ck_channels_scene_source_valid"),
            "channels",
            _CHANNEL_SCENE_SOURCE_CHECK,
        )

    # 2. custom_rooms
    op.create_table(
        "custom_rooms",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("scene_id", sa.String(length=64), nullable=False),
        sa.Column("source", sa.String(length=24), nullable=False),
        sa.Column("renderer", sa.String(length=8), nullable=False),
        sa.Column("display_name", sa.String(length=80), nullable=False),
        sa.Column("theme_tag", sa.String(length=64), nullable=False),
        sa.Column("tile_size", sa.Integer(), nullable=True),
        sa.Column("mood_preset", sa.String(length=32), nullable=True),
        sa.Column("max_occupants", sa.Integer(), nullable=False),
        sa.Column("manifest_json", _JSONB, nullable=False),
        sa.Column("workshop_id", sa.String(length=128), nullable=True),
        sa.Column("scene_sha384", sa.String(length=96), nullable=False),
        sa.Column("storage_uuid_path", sa.String(length=255), nullable=True),
        sa.Column(
            "ciphertext_byte_size",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "epoch",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column("wrapped_fek", sa.LargeBinary(), nullable=True),
        sa.Column("nonce", sa.LargeBinary(), nullable=True),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column("created_by", _UUID, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "scene_id = lower(scene_id)",
            name=op.f("ck_custom_rooms_scene_id_lowercase"),
        ),
        sa.CheckConstraint(
            "source IN ('server_e2ee','workshop')",
            name=op.f("ck_custom_rooms_source_valid"),
        ),
        sa.CheckConstraint(
            "renderer IN ('3d','2d')",
            name=op.f("ck_custom_rooms_renderer_valid"),
        ),
        sa.CheckConstraint(
            "tile_size IS NULL OR tile_size IN (16, 32)",
            name=op.f("ck_custom_rooms_tile_size_valid"),
        ),
        sa.CheckConstraint(
            "max_occupants BETWEEN 2 AND 16",
            name=op.f("ck_custom_rooms_max_occupants_bounds"),
        ),
        sa.CheckConstraint(
            "ciphertext_byte_size >= 0",
            name=op.f("ck_custom_rooms_ciphertext_byte_size_non_negative"),
        ),
        sa.CheckConstraint(
            "epoch >= 1",
            name=op.f("ck_custom_rooms_epoch_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_custom_rooms_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_custom_rooms")),
        sa.UniqueConstraint("scene_id", name=op.f("uq_custom_rooms_scene_id")),
    )

    # 3. custom_jukebox_tracks
    op.create_table(
        "custom_jukebox_tracks",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=True),
        sa.Column("title_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("title_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("duration_ms", sa.Integer(), nullable=False),
        sa.Column("storage_uuid_path", sa.String(length=255), nullable=True),
        sa.Column(
            "ciphertext_byte_size",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("wrapped_fek", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("blob_sha384", sa.String(length=96), nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column("created_by", _UUID, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "duration_ms BETWEEN 1000 AND 1800000",
            name=op.f("ck_custom_jukebox_tracks_duration_ms_bounds"),
        ),
        sa.CheckConstraint(
            "ciphertext_byte_size >= 0",
            name=op.f("ck_custom_jukebox_tracks_ciphertext_byte_size_non_negative"),
        ),
        sa.CheckConstraint(
            "epoch >= 1",
            name=op.f("ck_custom_jukebox_tracks_epoch_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_custom_jukebox_tracks_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_custom_jukebox_tracks_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_custom_jukebox_tracks")),
    )
    op.create_index(
        "ix_custom_jukebox_tracks_channel_id",
        "custom_jukebox_tracks",
        ["channel_id"],
    )

    # 4. custom_avatar_assets
    op.create_table(
        "custom_avatar_assets",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("owner_id", _UUID, nullable=False),
        sa.Column("asset_kind", sa.String(length=16), nullable=False),
        sa.Column("storage_uuid_path", sa.String(length=255), nullable=True),
        sa.Column(
            "ciphertext_byte_size",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("blob_sha384", sa.String(length=96), nullable=False),
        sa.Column("wrapped_key_meta_json", _JSONB, nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "asset_kind IN ('vrm_3d','glb_3d','sheet_2d')",
            name=op.f("ck_custom_avatar_assets_asset_kind_valid"),
        ),
        sa.CheckConstraint(
            "ciphertext_byte_size >= 0",
            name=op.f("ck_custom_avatar_assets_ciphertext_byte_size_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["owner_id"],
            ["users.id"],
            name=op.f("fk_custom_avatar_assets_owner_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_custom_avatar_assets")),
    )
    op.create_index(
        "ix_custom_avatar_assets_owner_id",
        "custom_avatar_assets",
        ["owner_id"],
    )

    # 5. Extend dm_threads for E2EE Group DMs
    if is_sqlite:
        with op.batch_alter_table("dm_threads", recreate="always") as batch_op:
            batch_op.add_column(
                sa.Column(
                    "is_group",
                    sa.Boolean(),
                    nullable=False,
                    server_default=sa.text("false"),
                )
            )
            batch_op.add_column(sa.Column("owner_id", _UUID, nullable=True))
            batch_op.add_column(sa.Column("name_ciphertext", sa.LargeBinary(), nullable=True))
            batch_op.add_column(sa.Column("name_nonce", sa.LargeBinary(), nullable=True))
            batch_op.alter_column(
                "pair_key",
                existing_type=sa.String(length=160),
                nullable=True,
            )
            batch_op.create_foreign_key(
                op.f("fk_dm_threads_owner_id_users"),
                "users",
                ["owner_id"],
                ["id"],
                ondelete="SET NULL",
            )
            batch_op.create_check_constraint(
                op.f("ck_dm_threads_group_pair_key_valid"),
                _DM_GROUP_PAIR_KEY_CHECK,
            )
    else:
        op.add_column(
            "dm_threads",
            sa.Column(
                "is_group",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            ),
        )
        op.add_column("dm_threads", sa.Column("owner_id", _UUID, nullable=True))
        op.add_column("dm_threads", sa.Column("name_ciphertext", sa.LargeBinary(), nullable=True))
        op.add_column("dm_threads", sa.Column("name_nonce", sa.LargeBinary(), nullable=True))
        op.alter_column(
            "dm_threads",
            "pair_key",
            existing_type=sa.String(length=160),
            nullable=True,
        )
        op.create_foreign_key(
            op.f("fk_dm_threads_owner_id_users"),
            "dm_threads",
            "users",
            ["owner_id"],
            ["id"],
            ondelete="SET NULL",
        )
        op.create_check_constraint(
            op.f("ck_dm_threads_group_pair_key_valid"),
            "dm_threads",
            _DM_GROUP_PAIR_KEY_CHECK,
        )

    # 6. Extend dm_participants for E2EE Group DMs
    if is_sqlite:
        with op.batch_alter_table("dm_participants", recreate="always") as batch_op:
            batch_op.alter_column(
                "peer_handle",
                existing_type=sa.String(length=320),
                nullable=True,
            )
    else:
        op.alter_column(
            "dm_participants",
            "peer_handle",
            existing_type=sa.String(length=320),
            nullable=True,
        )
    op.create_index("ix_dm_participants_user_id", "dm_participants", ["user_id"])


def downgrade() -> None:
    """Revert Phase 6 schema changes.

    Fails closed if any Group DM rows exist (``is_group = true`` / ``pair_key IS NULL``
    or ``dm_participants.peer_handle IS NULL``), since restoring the ``NOT NULL``
    constraints cannot safely discard or fabricate 1:1 DM metadata.
    """
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index("ix_dm_participants_user_id", table_name="dm_participants")
    if is_sqlite:
        with op.batch_alter_table("dm_participants", recreate="always") as batch_op:
            batch_op.alter_column(
                "peer_handle",
                existing_type=sa.String(length=320),
                nullable=False,
            )
    else:
        op.alter_column(
            "dm_participants",
            "peer_handle",
            existing_type=sa.String(length=320),
            nullable=False,
        )

    if is_sqlite:
        with op.batch_alter_table("dm_threads", recreate="always") as batch_op:
            batch_op.drop_constraint(
                op.f("ck_dm_threads_group_pair_key_valid"), type_="check"
            )
            batch_op.drop_constraint(
                op.f("fk_dm_threads_owner_id_users"), type_="foreignkey"
            )
            batch_op.alter_column(
                "pair_key",
                existing_type=sa.String(length=160),
                nullable=False,
            )
            batch_op.drop_column("name_nonce")
            batch_op.drop_column("name_ciphertext")
            batch_op.drop_column("owner_id")
            batch_op.drop_column("is_group")
    else:
        op.drop_constraint(
            op.f("ck_dm_threads_group_pair_key_valid"), "dm_threads", type_="check"
        )
        op.drop_constraint(
            op.f("fk_dm_threads_owner_id_users"), "dm_threads", type_="foreignkey"
        )
        op.alter_column(
            "dm_threads",
            "pair_key",
            existing_type=sa.String(length=160),
            nullable=False,
        )
        op.drop_column("dm_threads", "name_nonce")
        op.drop_column("dm_threads", "name_ciphertext")
        op.drop_column("dm_threads", "owner_id")
        op.drop_column("dm_threads", "is_group")

    op.drop_index("ix_custom_avatar_assets_owner_id", table_name="custom_avatar_assets")
    op.drop_table("custom_avatar_assets")

    op.drop_index("ix_custom_jukebox_tracks_channel_id", table_name="custom_jukebox_tracks")
    op.drop_table("custom_jukebox_tracks")

    op.drop_table("custom_rooms")

    if is_sqlite:
        with op.batch_alter_table("channels", recreate="always") as batch_op:
            batch_op.drop_constraint(
                op.f("ck_channels_scene_source_valid"), type_="check"
            )
            batch_op.drop_column("workshop_id")
            batch_op.drop_column("scene_sha384")
            batch_op.drop_column("scene_source")
    else:
        op.drop_constraint(
            op.f("ck_channels_scene_source_valid"), "channels", type_="check"
        )
        op.drop_column("channels", "workshop_id")
        op.drop_column("channels", "scene_sha384")
        op.drop_column("channels", "scene_source")

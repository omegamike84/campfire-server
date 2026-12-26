"""Phase 5.1: user avatars, local friends graph, and E2EE DM threads.

Note: ``downgrade()`` intentionally fails closed on the restored
``ck_channels_type_valid`` constraint if any ``channels(type='dm')`` rows exist.

Revision ID: 0012_phase51_avatars_friends_dms
Revises: 0011_default_2d_campfire
Create Date: 2026-12-26 17:05:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0012_phase51_avatars_friends_dms"
down_revision: str | None = "0011_default_2d_campfire"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)

_NEW_CHANNEL_TYPE_CHECK = "type IN ('text','video','campfire','dm')"
_OLD_CHANNEL_TYPE_CHECK = "type IN ('text','video','campfire')"


def _replace_channel_type_check(expr: str) -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"
    constraint_name = op.f("ck_channels_type_valid")
    if is_sqlite:
        with op.batch_alter_table("channels", recreate="always") as batch_op:
            batch_op.drop_constraint(constraint_name, type_="check")
            batch_op.create_check_constraint(constraint_name, expr)
    else:
        op.drop_constraint(constraint_name, "channels", type_="check")
        op.create_check_constraint(constraint_name, "channels", expr)


def upgrade() -> None:
    # 1. User avatar columns
    op.add_column("users", sa.Column("avatar_bytes", sa.LargeBinary(), nullable=True))
    op.add_column("users", sa.Column("avatar_mime", sa.String(length=32), nullable=True))
    op.add_column("users", sa.Column("avatar_sha256", sa.String(length=64), nullable=True))

    # 2. Extend channels.type check constraint to allow 'dm'
    _replace_channel_type_check(_NEW_CHANNEL_TYPE_CHECK)

    # 3. friendships
    op.create_table(
        "friendships",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("peer_user_id", _UUID, nullable=True),
        sa.Column("peer_handle", sa.String(length=320), nullable=False),
        sa.Column("peer_domain", sa.String(length=255), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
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
            "status IN ('pending_in','pending_out','accepted','blocked')",
            name=op.f("ck_friendships_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_friendships_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["peer_user_id"],
            ["users.id"],
            name=op.f("fk_friendships_peer_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_friendships")),
        sa.UniqueConstraint("user_id", "peer_handle", name="uq_friendships_user_peer_handle"),
    )
    op.create_index(
        "ix_friendships_user_id_status",
        "friendships",
        ["user_id", "status"],
    )
    op.create_index(
        "ix_friendships_peer_user_id",
        "friendships",
        ["peer_user_id"],
    )

    # 4. dm_threads
    op.create_table(
        "dm_threads",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("pair_key", sa.String(length=160), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["id"],
            ["channels.id"],
            name=op.f("fk_dm_threads_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_dm_threads")),
        sa.UniqueConstraint("pair_key", name=op.f("uq_dm_threads_pair_key")),
    )

    # 5. dm_participants
    op.create_table(
        "dm_participants",
        sa.Column("dm_thread_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("peer_handle", sa.String(length=320), nullable=False),
        sa.Column(
            "joined_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["dm_thread_id"],
            ["dm_threads.id"],
            name=op.f("fk_dm_participants_dm_thread_id_dm_threads"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_dm_participants_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("dm_thread_id", "user_id", name=op.f("pk_dm_participants")),
    )


def downgrade() -> None:
    op.drop_table("dm_participants")
    op.drop_table("dm_threads")
    op.drop_index("ix_friendships_peer_user_id", table_name="friendships")
    op.drop_index("ix_friendships_user_id_status", table_name="friendships")
    op.drop_table("friendships")

    _replace_channel_type_check(_OLD_CHANNEL_TYPE_CHECK)

    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("users", recreate="always") as batch_op:
            batch_op.drop_column("avatar_sha256")
            batch_op.drop_column("avatar_mime")
            batch_op.drop_column("avatar_bytes")
    else:
        op.drop_column("users", "avatar_sha256")
        op.drop_column("users", "avatar_mime")
        op.drop_column("users", "avatar_bytes")

"""Phase 16 Wave 16.1: Merkle-batch CEK envelopes, Hybrid PQ-TreeKEM, and scale tables.

Revision ID: 0028_phase16_merkle_treekem_scale
Revises: 0027_phase15_immortal_hearth_keeper
Create Date: 2026-12-28 01:40:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0028_phase16_merkle_treekem_scale"
down_revision: str | None = "0027_phase15_immortal_hearth_keeper"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. Extend channels with key_distribution_mode ('pairwise' | 'treekem_v2').
    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "key_distribution_mode",
                sa.String(length=16),
                nullable=False,
                server_default=sa.text("'pairwise'"),
            )
        )
        batch_op.create_check_constraint(
            op.f("ck_channels_key_distribution_mode_valid"),
            "key_distribution_mode IN ('pairwise','treekem_v2')",
        )

    # 2. Extend channel_key_envelopes with nullable Merkle batch fields.
    with op.batch_alter_table(
        "channel_key_envelopes",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(sa.Column("merkle_root", sa.LargeBinary(), nullable=True))
        batch_op.add_column(sa.Column("merkle_proof_json", _JSONB, nullable=True))
        batch_op.add_column(sa.Column("merkle_leaf_count", sa.Integer(), nullable=True))

    # 3. Hybrid PQ-TreeKEM public ratchet tree nodes.
    op.create_table(
        "channel_treekem_nodes",
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("node_index", sa.Integer(), nullable=False),
        sa.Column("device_id", _UUID, nullable=True),
        sa.Column("kem_pub", sa.LargeBinary(), nullable=False),
        sa.Column("generation_epoch", sa.Integer(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "node_index >= 0",
            name=op.f("ck_channel_treekem_nodes_node_index_non_negative"),
        ),
        sa.CheckConstraint(
            "generation_epoch >= 1",
            name=op.f("ck_channel_treekem_nodes_generation_epoch_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_channel_treekem_nodes_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "channel_id",
            "node_index",
            name=op.f("pk_channel_treekem_nodes"),
        ),
    )

    # 4. Hybrid PQ-TreeKEM commit log.
    op.create_table(
        "channel_treekem_commits",
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("leaf_count", sa.Integer(), nullable=False),
        sa.Column("commit_json", _JSONB, nullable=False),
        sa.Column("commit_sig", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "epoch >= 1",
            name=op.f("ck_channel_treekem_commits_epoch_positive"),
        ),
        sa.CheckConstraint(
            "leaf_count >= 1",
            name=op.f("ck_channel_treekem_commits_leaf_count_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_channel_treekem_commits_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "channel_id",
            "epoch",
            name=op.f("pk_channel_treekem_commits"),
        ),
    )

    # 5. Distributed multi-worker room state.
    op.create_table(
        "distributed_room_state",
        sa.Column("channel_id", sa.String(length=64), nullable=False),
        sa.Column("state_json", _JSONB, nullable=False),
        sa.Column(
            "version",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1"),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("channel_id", name=op.f("pk_distributed_room_state")),
    )

    # 6. Distributed multi-worker rate limits.
    op.create_table(
        "distributed_rate_limits",
        sa.Column("bucket_key", sa.String(length=256), nullable=False),
        sa.Column("window_start", sa.Float(), nullable=False),
        sa.Column("hit_count", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.Float(), nullable=False),
        sa.PrimaryKeyConstraint("bucket_key", name=op.f("pk_distributed_rate_limits")),
    )
    op.create_index(
        "ix_distributed_rate_limits_expires_at",
        "distributed_rate_limits",
        ["expires_at"],
    )

    # 7. PostgreSQL LISTEN/NOTIFY overflow payloads (> 7500 B).
    op.create_table(
        "ws_pubsub_overflow",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("channel", sa.String(length=64), nullable=False),
        sa.Column("payload_json", _JSONB, nullable=False),
        sa.Column("origin_worker_id", sa.String(length=64), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ws_pubsub_overflow")),
    )
    op.create_index(
        "ix_ws_pubsub_overflow_created_at",
        "ws_pubsub_overflow",
        ["created_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index("ix_ws_pubsub_overflow_created_at", table_name="ws_pubsub_overflow")
    op.drop_table("ws_pubsub_overflow")

    op.drop_index(
        "ix_distributed_rate_limits_expires_at",
        table_name="distributed_rate_limits",
    )
    op.drop_table("distributed_rate_limits")

    op.drop_table("distributed_room_state")
    op.drop_table("channel_treekem_commits")
    op.drop_table("channel_treekem_nodes")

    with op.batch_alter_table(
        "channel_key_envelopes",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_column("merkle_leaf_count")
        batch_op.drop_column("merkle_proof_json")
        batch_op.drop_column("merkle_root")

    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint(
            op.f("ck_channels_key_distribution_mode_valid"),
            type_="check",
        )
        batch_op.drop_column("key_distribution_mode")

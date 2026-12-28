"""Phase 16.5: Deniable 1:1 DMs, retention_mode & delete-on-delivery queue.

Revision ID: 0029_phase165_deniable_dm_queue
Revises: 0028_phase16_merkle_treekem_scale
Create Date: 2026-12-28 02:10:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0029_phase165_deniable_dm_queue"
down_revision: str | None = "0028_phase16_merkle_treekem_scale"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. messages: nullable sender_sig (deniable 1:1 DMs) + delete-on-delivery queue columns.
    with op.batch_alter_table(
        "messages",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.alter_column(
            "sender_sig",
            existing_type=sa.LargeBinary(),
            nullable=True,
        )
        batch_op.add_column(
            sa.Column("queue_expires_at", sa.DateTime(timezone=True), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "remote_ack_pending",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch_op.create_index("ix_messages_queue_expires_at", ["queue_expires_at"])

    # 2. dm_threads: retention_mode + check constraints.
    with op.batch_alter_table(
        "dm_threads",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "retention_mode",
                sa.String(length=24),
                nullable=False,
                server_default=sa.text("'archive'"),
            )
        )
        batch_op.create_check_constraint(
            op.f("ck_dm_threads_retention_mode_valid"),
            "retention_mode IN ('archive', 'disappearing', 'delete_on_delivery')",
        )
        batch_op.create_check_constraint(
            op.f("ck_dm_threads_group_no_delete_on_delivery"),
            "is_group = false OR retention_mode != 'delete_on_delivery'",
        )

    # 3. dm_delivery_receipts: per-device pending delivery tracking table.
    op.create_table(
        "dm_delivery_receipts",
        sa.Column("message_id", _UUID, nullable=False),
        sa.Column("device_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name=op.f("fk_dm_delivery_receipts_message_id_messages"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_dm_delivery_receipts_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "message_id",
            "device_id",
            name=op.f("pk_dm_delivery_receipts"),
        ),
    )
    op.create_index(
        "ix_dm_delivery_receipts_device_id",
        "dm_delivery_receipts",
        ["device_id"],
    )
    op.create_index(
        "ix_dm_delivery_receipts_user_id",
        "dm_delivery_receipts",
        ["user_id"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index("ix_dm_delivery_receipts_user_id", table_name="dm_delivery_receipts")
    op.drop_index("ix_dm_delivery_receipts_device_id", table_name="dm_delivery_receipts")
    op.drop_table("dm_delivery_receipts")

    with op.batch_alter_table(
        "dm_threads",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint(
            op.f("ck_dm_threads_group_no_delete_on_delivery"),
            type_="check",
        )
        batch_op.drop_constraint(
            op.f("ck_dm_threads_retention_mode_valid"),
            type_="check",
        )
        batch_op.drop_column("retention_mode")

    # Backfill NULL sender_sig to empty bytes before restoring NOT NULL constraint.
    op.execute(
        sa.text(
            "UPDATE messages SET sender_sig = :empty WHERE sender_sig IS NULL"
        ).bindparams(empty=b"")
    )
    with op.batch_alter_table(
        "messages",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_index("ix_messages_queue_expires_at")
        batch_op.drop_column("remote_ack_pending")
        batch_op.drop_column("queue_expires_at")
        batch_op.alter_column(
            "sender_sig",
            existing_type=sa.LargeBinary(),
            nullable=False,
        )

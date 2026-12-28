"""Phase 14.5: PQ-Megolm ratchet headers, PQXDH/SPQR prekeys & disappearing TTL.

Revision ID: 0026_phase145_ratchet_prekeys_ttl
Revises: 0025_phase14_portals_reachability
Create Date: 2026-12-28 00:15:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0026_phase145_ratchet_prekeys_ttl"
down_revision: str | None = "0025_phase14_portals_reachability"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_TTL_CHECK = (
    "disappearing_ttl_seconds IS NULL "
    "OR disappearing_ttl_seconds BETWEEN 300 AND 2592000"
)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. user_prekey_bundles table.
    op.create_table(
        "user_prekey_bundles",
        sa.Column("device_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("signed_prekey_id", sa.Integer(), nullable=False),
        sa.Column("spk_x25519_pub", sa.LargeBinary(length=32), nullable=False),
        sa.Column("spk_mlkem_pub", sa.LargeBinary(length=1184), nullable=False),
        sa.Column("spk_sig", sa.LargeBinary(length=3373), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["user_identity_keys.device_id"],
            name=op.f("fk_user_prekey_bundles_device_id_user_identity_keys"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_prekey_bundles_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("device_id", name=op.f("pk_user_prekey_bundles")),
    )
    op.create_index(
        op.f("ix_user_prekey_bundles_user_id"),
        "user_prekey_bundles",
        ["user_id"],
    )

    # 2. user_one_time_prekeys table.
    op.create_table(
        "user_one_time_prekeys",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("device_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("opk_id", sa.Integer(), nullable=False),
        sa.Column("opk_x25519_pub", sa.LargeBinary(length=32), nullable=False),
        sa.Column("opk_mlkem_pub", sa.LargeBinary(length=1184), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["device_id"],
            ["user_identity_keys.device_id"],
            name=op.f("fk_user_one_time_prekeys_device_id_user_identity_keys"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_one_time_prekeys_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_one_time_prekeys")),
        sa.UniqueConstraint(
            "device_id",
            "opk_id",
            name="uq_user_one_time_prekeys_device_opk",
        ),
    )
    op.create_index(
        "ix_user_one_time_prekeys_device_id",
        "user_one_time_prekeys",
        ["device_id"],
    )

    # 3. messages ratchet & disappearing TTL columns + index.
    with op.batch_alter_table(
        "messages",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(sa.Column("chain_index", sa.Integer(), nullable=True))
        batch_op.add_column(sa.Column("ratchet_header_json", sa.Text(), nullable=True))
        batch_op.add_column(
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True)
        )
    op.create_index("ix_messages_expires_at", "messages", ["expires_at"])

    # 4. channels.disappearing_ttl_seconds + check constraint.
    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column("disappearing_ttl_seconds", sa.Integer(), nullable=True)
        )
        batch_op.create_check_constraint(
            "disappearing_ttl_seconds_bounds",
            _TTL_CHECK,
        )

    # 5. dm_threads.disappearing_ttl_seconds + check constraint.
    with op.batch_alter_table(
        "dm_threads",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column("disappearing_ttl_seconds", sa.Integer(), nullable=True)
        )
        batch_op.create_check_constraint(
            "disappearing_ttl_seconds_bounds",
            _TTL_CHECK,
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    with op.batch_alter_table(
        "dm_threads",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint("disappearing_ttl_seconds_bounds", type_="check")
        batch_op.drop_column("disappearing_ttl_seconds")

    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint("disappearing_ttl_seconds_bounds", type_="check")
        batch_op.drop_column("disappearing_ttl_seconds")

    op.drop_index("ix_messages_expires_at", table_name="messages")
    with op.batch_alter_table(
        "messages",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_column("expires_at")
        batch_op.drop_column("ratchet_header_json")
        batch_op.drop_column("chain_index")

    op.drop_index(
        "ix_user_one_time_prekeys_device_id",
        table_name="user_one_time_prekeys",
    )
    op.drop_table("user_one_time_prekeys")

    op.drop_index(
        op.f("ix_user_prekey_bundles_user_id"),
        table_name="user_prekey_bundles",
    )
    op.drop_table("user_prekey_bundles")

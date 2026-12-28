"""Phase 14 Wave 14.1: Diegetic portals, open reachability, contact cards & open_guests.

Revision ID: 0025_phase14_portals_reachability
Revises: 0024_phase10_wave5_bridge_bots
Create Date: 2026-12-27 23:45:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0025_phase14_portals_reachability"
down_revision: str | None = "0024_phase10_wave5_bridge_bots"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_REACHABILITY_CHECK = (
    "inbound_reachability IN "
    "('friends_only','peered_servers','message_requests','contact_card_only')"
)
_OLD_FED_ACCESS_CHECK = (
    "federation_access IN ('local_only','federated_public','federated_allowlist')"
)
_NEW_FED_ACCESS_CHECK = (
    "federation_access IN "
    "('local_only','federated_public','federated_allowlist','peered_only','open_guests')"
)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. portal_bindings table.
    op.create_table(
        "portal_bindings",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("portal_id", sa.String(length=64), nullable=False),
        sa.Column("target_domain", sa.String(length=255), nullable=False),
        sa.Column("target_channel_id", _UUID, nullable=True),
        sa.Column(
            "display_label",
            sa.String(length=80),
            nullable=False,
            server_default=sa.text("''"),
        ),
        sa.Column("created_by", _UUID, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_portal_bindings_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_portal_bindings_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_portal_bindings")),
        sa.UniqueConstraint(
            "channel_id",
            "portal_id",
            name="uq_portal_bindings_channel_portal",
        ),
    )
    op.create_index(
        "ix_portal_bindings_channel_id",
        "portal_bindings",
        ["channel_id"],
    )

    # 2. users.inbound_reachability column + check constraint.
    with op.batch_alter_table(
        "users",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "inbound_reachability",
                sa.String(length=32),
                nullable=False,
                server_default=sa.text("'peered_servers'"),
            )
        )
        batch_op.create_check_constraint(
            "inbound_reachability_valid",
            _REACHABILITY_CHECK,
        )

    # 3. user_contact_cards table (stores ONLY SHA-384 hex digest of intro token).
    op.create_table(
        "user_contact_cards",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("intro_token_hash", sa.String(length=96), nullable=False),
        sa.Column(
            "label",
            sa.String(length=64),
            nullable=False,
            server_default=sa.text("''"),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "max_uses",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("10"),
        ),
        sa.Column(
            "uses_count",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "max_uses >= 1",
            name=op.f("ck_user_contact_cards_max_uses_positive"),
        ),
        sa.CheckConstraint(
            "uses_count >= 0",
            name=op.f("ck_user_contact_cards_uses_count_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_user_contact_cards_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_user_contact_cards")),
        sa.UniqueConstraint(
            "intro_token_hash",
            name=op.f("uq_user_contact_cards_intro_token_hash"),
        ),
    )
    op.create_index(
        "ix_user_contact_cards_user_id",
        "user_contact_cards",
        ["user_id"],
    )

    # 4. Expand channels.federation_access to String(32) and allow peered_only / open_guests.
    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.alter_column(
            "federation_access",
            existing_type=sa.String(length=24),
            type_=sa.String(length=32),
            existing_nullable=False,
            existing_server_default=sa.text("'local_only'"),
        )
        batch_op.drop_constraint(
            "federation_access_valid",
            type_="check",
        )
        batch_op.create_check_constraint(
            "federation_access_valid",
            _NEW_FED_ACCESS_CHECK,
        )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.execute(
        sa.text(
            "UPDATE channels SET federation_access = 'federated_public' "
            "WHERE federation_access IN ('peered_only', 'open_guests')"
        )
    )
    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint(
            "federation_access_valid",
            type_="check",
        )
        batch_op.create_check_constraint(
            "federation_access_valid",
            _OLD_FED_ACCESS_CHECK,
        )
        batch_op.alter_column(
            "federation_access",
            existing_type=sa.String(length=32),
            type_=sa.String(length=24),
            existing_nullable=False,
            existing_server_default=sa.text("'local_only'"),
        )

    op.drop_index("ix_user_contact_cards_user_id", table_name="user_contact_cards")
    op.drop_table("user_contact_cards")

    with op.batch_alter_table(
        "users",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint("inbound_reachability_valid", type_="check")
        batch_op.drop_column("inbound_reachability")

    op.drop_index("ix_portal_bindings_channel_id", table_name="portal_bindings")
    op.drop_table("portal_bindings")

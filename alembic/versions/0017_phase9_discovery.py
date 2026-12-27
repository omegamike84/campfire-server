"""Phase 9: "The Campsite" discovery graph, PQ server cards & opt-in directory cache.

Revision ID: 0017_phase9_discovery
Revises: 0016_phase8_federation
Create Date: 2026-12-26 21:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0017_phase9_discovery"
down_revision: str | None = "0016_phase8_federation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_JSONB = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. Extend server_settings with discovery card & gossip opt-in fields.
    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "discovery_description",
                sa.String(length=500),
                nullable=False,
                server_default=sa.text("''"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "discovery_tags_json",
                _JSONB,
                nullable=False,
                server_default=sa.text("'[]'"),
            )
        )
        batch_op.add_column(
            sa.Column("discovery_public_link", sa.String(length=512), nullable=True)
        )
        batch_op.add_column(
            sa.Column(
                "discovery_gossip_enabled",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch_op.add_column(
            sa.Column("nexus_admin_contact_enc", sa.LargeBinary(), nullable=True)
        )

    # 2. Extend channels with per-channel opt-in is_listed + hard DB invariant.
    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "is_listed",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch_op.create_check_constraint(
            "is_listed_requires_public_federated",
            "NOT is_listed OR (is_private = false AND type != 'dm' "
            "AND federation_access != 'local_only')",
        )

    # 3. Create federation_directory_cards gossip cache table.
    op.create_table(
        "federation_directory_cards",
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("hop_distance", sa.Integer(), nullable=False),
        sa.Column("source_peer_domain", sa.String(length=255), nullable=False),
        sa.Column("server_sig_fingerprint_sha384", sa.String(length=96), nullable=False),
        sa.Column("card_json", _JSONB, nullable=False),
        sa.Column("signature_b64", sa.String(length=5000), nullable=False),
        sa.Column("issued_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "fetched_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "domain = lower(domain)",
            name=op.f("ck_federation_directory_cards_domain_lowercase"),
        ),
        sa.CheckConstraint(
            "hop_distance BETWEEN 1 AND 2",
            name=op.f("ck_federation_directory_cards_hop_distance_bounds"),
        ),
        sa.PrimaryKeyConstraint("domain", name=op.f("pk_federation_directory_cards")),
    )
    op.create_index(
        "ix_federation_directory_cards_expires_at",
        "federation_directory_cards",
        ["expires_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index(
        "ix_federation_directory_cards_expires_at",
        table_name="federation_directory_cards",
    )
    op.drop_table("federation_directory_cards")

    with op.batch_alter_table(
        "channels",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint(
            "is_listed_requires_public_federated", type_="check"
        )
        batch_op.drop_column("is_listed")

    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_column("nexus_admin_contact_enc")
        batch_op.drop_column("discovery_gossip_enabled")
        batch_op.drop_column("discovery_public_link")
        batch_op.drop_column("discovery_tags_json")
        batch_op.drop_column("discovery_description")

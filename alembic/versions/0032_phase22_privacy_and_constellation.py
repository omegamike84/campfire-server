"""Phase 22: federation discoverability preferences and Hop-1 voucher trust toggle.

Revision ID: 0032_phase22_privacy_and_constellation
Revises: 0031_phase19_constellation_and_leases
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0032_phase22_privacy_and_constellation"
down_revision: str | None = "0031_phase19_constellation_and_leases"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    is_sqlite = op.get_bind().dialect.name == "sqlite"
    recreate = "always" if is_sqlite else "auto"

    with op.batch_alter_table("server_settings", recreate=recreate) as batch_op:
        batch_op.add_column(
            sa.Column(
                "default_federation_discoverability",
                sa.String(24),
                nullable=False,
                server_default=sa.text("'anyone'"),
            )
        )
        batch_op.create_check_constraint(
            "ck_server_settings_default_federation_discoverability_valid",
            "default_federation_discoverability IN ('leases_only','constellation','anyone')",
        )

    with op.batch_alter_table("users", recreate=recreate) as batch_op:
        batch_op.add_column(
            sa.Column(
                "federation_discoverability",
                sa.String(24),
                nullable=False,
                server_default=sa.text("'constellation'"),
            )
        )
        batch_op.create_check_constraint(
            "ck_users_federation_discoverability_valid",
            "federation_discoverability IN ('leases_only','constellation','anyone')",
        )

    with op.batch_alter_table("federation_constellations", recreate=recreate) as batch_op:
        batch_op.add_column(
            sa.Column(
                "trust_hop1_vouchers",
                sa.Boolean(),
                nullable=False,
                server_default=sa.true(),
            )
        )


def downgrade() -> None:
    is_sqlite = op.get_bind().dialect.name == "sqlite"
    recreate = "always" if is_sqlite else "auto"

    with op.batch_alter_table("federation_constellations", recreate=recreate) as batch_op:
        batch_op.drop_column("trust_hop1_vouchers")

    with op.batch_alter_table("users", recreate=recreate) as batch_op:
        batch_op.drop_constraint("ck_users_federation_discoverability_valid", type_="check")
        batch_op.drop_column("federation_discoverability")

    with op.batch_alter_table("server_settings", recreate=recreate) as batch_op:
        batch_op.drop_constraint(
            "ck_server_settings_default_federation_discoverability_valid",
            type_="check",
        )
        batch_op.drop_column("default_federation_discoverability")

"""Phase 9.8: Add federated DM attachment origin reference columns.

Revision ID: 0019_phase98_dm_attachments
Revises: 0018_phase91_scalability_indexes
Create Date: 2026-12-27 14:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0019_phase98_dm_attachments"
down_revision: str | None = "0018_phase91_scalability_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "attachments",
        sa.Column("origin_domain", sa.String(length=255), nullable=True),
    )
    op.add_column(
        "attachments",
        sa.Column(
            "origin_has_preview",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
    )


def downgrade() -> None:
    bind = op.get_bind()
    if bind.dialect.name == "sqlite":
        with op.batch_alter_table("attachments") as batch_op:
            batch_op.drop_column("origin_has_preview")
            batch_op.drop_column("origin_domain")
    else:
        op.drop_column("attachments", "origin_has_preview")
        op.drop_column("attachments", "origin_domain")

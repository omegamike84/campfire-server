"""Phase 1 security hardening: hash invite codes at rest.

Replaces plaintext ``invites.code`` PK with ``invites.id`` (UUID PK),
``invites.code_hash`` (unique SHA-384 hex digest), and ``invites.code_prefix``
(first 8 chars + ``"..."`` for non-secret operator display).

Revision ID: 0002_phase1_security_hardening
Revises: 0001_phase1_initial
Create Date: 2026-12-25 16:30:00
"""

from __future__ import annotations

import hashlib
from collections.abc import Sequence
from uuid import uuid4

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0002_phase1_security_hardening"
down_revision: str | None = "0001_phase1_initial"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.add_column("invites", sa.Column("id", _UUID, nullable=True))
    op.add_column("invites", sa.Column("code_hash", sa.String(length=96), nullable=True))
    op.add_column("invites", sa.Column("code_prefix", sa.String(length=12), nullable=True))

    if not op.get_context().as_sql:
        rows = bind.execute(sa.text("SELECT code FROM invites")).fetchall()
        for (code,) in rows:
            code_str = str(code)
            invite_id = uuid4()
            code_hash = hashlib.sha384(code_str.encode("utf-8")).hexdigest()
            code_prefix = f"{code_str[:8]}..."
            bind.execute(
                sa.text(
                    "UPDATE invites "
                    "SET id = :id, code_hash = :code_hash, code_prefix = :code_prefix "
                    "WHERE code = :code"
                ),
                {
                    "id": invite_id if not is_sqlite else invite_id.hex,
                    "code_hash": code_hash,
                    "code_prefix": code_prefix,
                    "code": code_str,
                },
            )

    if is_sqlite:
        with op.batch_alter_table("invites", recreate="always") as batch_op:
            batch_op.alter_column("id", existing_type=_UUID, nullable=False)
            batch_op.alter_column("code_hash", existing_type=sa.String(length=96), nullable=False)
            batch_op.alter_column(
                "code_prefix", existing_type=sa.String(length=12), nullable=False
            )
            batch_op.drop_column("code")
            batch_op.create_primary_key(op.f("pk_invites"), ["id"])
            batch_op.create_index(op.f("ix_invites_code_hash"), ["code_hash"], unique=True)
    else:
        op.alter_column("invites", "id", existing_type=_UUID, nullable=False)
        op.alter_column("invites", "code_hash", existing_type=sa.String(length=96), nullable=False)
        op.alter_column(
            "invites", "code_prefix", existing_type=sa.String(length=12), nullable=False
        )
        op.drop_constraint(op.f("pk_invites"), "invites", type_="primary")
        op.create_primary_key(op.f("pk_invites"), "invites", ["id"])
        op.create_index(op.f("ix_invites_code_hash"), "invites", ["code_hash"], unique=True)
        op.drop_column("invites", "code")


def downgrade() -> None:
    """Revert ``invites`` to ``code`` primary key.

    NOTE: Original plaintext invite codes cannot be recovered from SHA-384 hashes.
    Existing rows are populated with ``code_hash`` (96 hex chars, guaranteed unique)
    so the downgrade completes cleanly without data loss of invite metadata.
    """
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.add_column("invites", sa.Column("code", sa.String(length=128), nullable=True))

    if not op.get_context().as_sql:
        bind.execute(sa.text("UPDATE invites SET code = code_hash WHERE code IS NULL"))

    if is_sqlite:
        with op.batch_alter_table("invites", recreate="always") as batch_op:
            batch_op.drop_index(op.f("ix_invites_code_hash"))
            batch_op.alter_column("code", existing_type=sa.String(length=128), nullable=False)
            batch_op.drop_column("id")
            batch_op.drop_column("code_hash")
            batch_op.drop_column("code_prefix")
            batch_op.create_primary_key(op.f("pk_invites"), ["code"])
    else:
        op.drop_index(op.f("ix_invites_code_hash"), table_name="invites")
        op.drop_constraint(op.f("pk_invites"), "invites", type_="primary")
        op.alter_column("invites", "code", existing_type=sa.String(length=128), nullable=False)
        op.create_primary_key(op.f("pk_invites"), "invites", ["code"])
        op.drop_column("invites", "id")
        op.drop_column("invites", "code_hash")
        op.drop_column("invites", "code_prefix")

"""Phase 10 Wave 3: Async E2EE Hearth Traces and Living Ember Warmth.

Revision ID: 0022_phase10_wave3_traces_and_ember
Revises: 0021_phase10_wave2_hearth_and_push
Create Date: 2026-12-27 20:17:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0022_phase10_wave3_traces_and_ember"
down_revision: str | None = "0021_phase10_wave2_hearth_and_push"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("channels") as batch_op:
            batch_op.add_column(
                sa.Column(
                    "ember_score",
                    sa.Float(),
                    nullable=False,
                    server_default=sa.text("0.0"),
                )
            )
            batch_op.add_column(
                sa.Column(
                    "ember_updated_at",
                    sa.DateTime(timezone=True),
                    nullable=True,
                )
            )
    else:
        op.add_column(
            "channels",
            sa.Column(
                "ember_score",
                sa.Float(),
                nullable=False,
                server_default=sa.text("0.0"),
            ),
        )
        op.add_column(
            "channels",
            sa.Column(
                "ember_updated_at",
                sa.DateTime(timezone=True),
                nullable=True,
            ),
        )

    op.create_table(
        "hearth_traces",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("author_id", _UUID, nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("surface_id", sa.String(length=64), nullable=False),
        sa.Column("trace_kind", sa.String(length=24), nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("meta_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("meta_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column("storage_uuid_path", sa.String(length=256), nullable=True),
        sa.Column(
            "ciphertext_byte_size",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "expected_blob_bytes",
            sa.BigInteger(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "blob_uploaded",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "trace_kind IN ('pin_note','pin_image','audio_postcard')",
            name=op.f("ck_hearth_traces_trace_kind_valid"),
        ),
        sa.CheckConstraint(
            "epoch >= 1",
            name=op.f("ck_hearth_traces_epoch_positive"),
        ),
        sa.CheckConstraint(
            "ciphertext_byte_size >= 0",
            name=op.f("ck_hearth_traces_ciphertext_byte_size_non_negative"),
        ),
        sa.CheckConstraint(
            "expected_blob_bytes >= 0",
            name=op.f("ck_hearth_traces_expected_blob_bytes_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_hearth_traces_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["author_id"],
            ["users.id"],
            name=op.f("fk_hearth_traces_author_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_hearth_traces")),
    )
    op.create_index(
        "ix_hearth_traces_channel_id_expires_at",
        "hearth_traces",
        ["channel_id", "expires_at"],
    )
    op.create_index("ix_hearth_traces_author_id", "hearth_traces", ["author_id"])


def downgrade() -> None:
    op.drop_index("ix_hearth_traces_author_id", table_name="hearth_traces")
    op.drop_index("ix_hearth_traces_channel_id_expires_at", table_name="hearth_traces")
    op.drop_table("hearth_traces")

    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("channels") as batch_op:
            batch_op.drop_column("ember_updated_at")
            batch_op.drop_column("ember_score")
    else:
        op.drop_column("channels", "ember_updated_at")
        op.drop_column("channels", "ember_score")

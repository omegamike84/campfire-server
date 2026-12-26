"""Phase 2 zero-plaintext schema: read states, attachments, emojis, reactions, polls.

Revision ID: 0004_phase2_schema
Revises: 0003_phase1_perf_indexes
Create Date: 2026-12-25 18:00:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0004_phase2_schema"
down_revision: str | None = "0003_phase1_perf_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    # 1. channel_read_states
    op.create_table(
        "channel_read_states",
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("last_read_message_id", _UUID, nullable=True),
        sa.Column("unread_count", sa.Integer(), server_default=sa.text("'0'"), nullable=False),
        sa.Column("muted", sa.Boolean(), server_default=sa.false(), nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "unread_count >= 0",
            name=op.f("ck_channel_read_states_unread_count_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_channel_read_states_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_channel_read_states_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("user_id", "channel_id", name=op.f("pk_channel_read_states")),
    )

    # 2. attachments (zero filename/MIME columns)
    op.create_table(
        "attachments",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("message_id", _UUID, nullable=True),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("uploader_id", _UUID, nullable=False),
        sa.Column("storage_uuid_path", sa.String(length=255), nullable=False),
        sa.Column("preview_uuid_path", sa.String(length=255), nullable=True),
        sa.Column("ciphertext_byte_size", sa.BigInteger(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "ciphertext_byte_size >= 0",
            name=op.f("ck_attachments_ciphertext_byte_size_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name=op.f("fk_attachments_message_id_messages"),
            ondelete="SET NULL",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_attachments_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["uploader_id"],
            ["users.id"],
            name=op.f("fk_attachments_uploader_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_attachments")),
    )
    op.create_index(op.f("ix_attachments_message_id"), "attachments", ["message_id"])
    op.create_index(op.f("ix_attachments_uploader_id"), "attachments", ["uploader_id"])

    # 3. custom_emojis
    op.create_table(
        "custom_emojis",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("shortcode", sa.String(length=32), nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("storage_uuid_path", sa.String(length=255), nullable=False),
        sa.Column("wrapped_fek", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column("created_by", _UUID, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("epoch >= 1", name=op.f("ck_custom_emojis_epoch_positive")),
        sa.CheckConstraint(
            "shortcode = lower(shortcode)",
            name=op.f("ck_custom_emojis_shortcode_lowercase"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_custom_emojis_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_custom_emojis")),
        sa.UniqueConstraint("shortcode", name=op.f("uq_custom_emojis_shortcode")),
    )

    # 4. message_reactions (opaque HMAC-SHA384 slot IDs)
    op.create_table(
        "message_reactions",
        sa.Column("message_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("reaction_slot_id", sa.String(length=64), nullable=False),
        sa.Column("ciphertext_emoji", sa.LargeBinary(), nullable=False),
        sa.Column("nonce", sa.LargeBinary(), nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("epoch >= 1", name=op.f("ck_message_reactions_epoch_positive")),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name=op.f("fk_message_reactions_message_id_messages"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_message_reactions_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "message_id",
            "user_id",
            "reaction_slot_id",
            name=op.f("pk_message_reactions"),
        ),
    )
    op.create_index("ix_message_reactions_message_id", "message_reactions", ["message_id"])

    # 5. polls (zero plaintext question column)
    op.create_table(
        "polls",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("message_id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("epoch", sa.Integer(), nullable=False),
        sa.Column("question_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("question_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("sender_device_id", _UUID, nullable=False),
        sa.Column("sender_sig", sa.LargeBinary(), nullable=False),
        sa.Column(
            "allows_multi_select",
            sa.Boolean(),
            server_default=sa.false(),
            nullable=False,
        ),
        sa.Column("closes_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("closed_by", _UUID, nullable=True),
        sa.Column("closed_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint("epoch >= 1", name=op.f("ck_polls_epoch_positive")),
        sa.ForeignKeyConstraint(
            ["message_id"],
            ["messages.id"],
            name=op.f("fk_polls_message_id_messages"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_polls_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["closed_by"],
            ["users.id"],
            name=op.f("fk_polls_closed_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_polls")),
        sa.UniqueConstraint("message_id", name=op.f("uq_polls_message_id")),
    )

    # 6. poll_options (zero plaintext label column)
    op.create_table(
        "poll_options",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("poll_id", _UUID, nullable=False),
        sa.Column("label_ciphertext", sa.LargeBinary(), nullable=False),
        sa.Column("label_nonce", sa.LargeBinary(), nullable=False),
        sa.Column("position", sa.Integer(), nullable=False),
        sa.CheckConstraint("position >= 0", name=op.f("ck_poll_options_position_non_negative")),
        sa.ForeignKeyConstraint(
            ["poll_id"],
            ["polls.id"],
            name=op.f("fk_poll_options_poll_id_polls"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_poll_options")),
    )
    op.create_index(op.f("ix_poll_options_poll_id"), "poll_options", ["poll_id"])

    # 7. poll_votes (atomic uniqueness on opaque UUIDs)
    op.create_table(
        "poll_votes",
        sa.Column("poll_id", _UUID, nullable=False),
        sa.Column("option_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["poll_id"],
            ["polls.id"],
            name=op.f("fk_poll_votes_poll_id_polls"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["option_id"],
            ["poll_options.id"],
            name=op.f("fk_poll_votes_option_id_poll_options"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_poll_votes_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "poll_id",
            "option_id",
            "user_id",
            name=op.f("pk_poll_votes"),
        ),
    )
    op.create_index("ix_poll_votes_poll_id_user_id", "poll_votes", ["poll_id", "user_id"])


def downgrade() -> None:
    op.drop_index("ix_poll_votes_poll_id_user_id", table_name="poll_votes")
    op.drop_table("poll_votes")
    op.drop_index(op.f("ix_poll_options_poll_id"), table_name="poll_options")
    op.drop_table("poll_options")
    op.drop_table("polls")
    op.drop_index("ix_message_reactions_message_id", table_name="message_reactions")
    op.drop_table("message_reactions")
    op.drop_table("custom_emojis")
    op.drop_index(op.f("ix_attachments_uploader_id"), table_name="attachments")
    op.drop_index(op.f("ix_attachments_message_id"), table_name="attachments")
    op.drop_table("attachments")
    op.drop_table("channel_read_states")

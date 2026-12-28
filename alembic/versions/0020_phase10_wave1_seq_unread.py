"""Phase 10 Wave 1: O(1) sequence-based unread counters.

Revision ID: 0020_phase10_wave1_seq_unread
Revises: 0019_phase98_dm_attachments
Create Date: 2026-12-27 19:55:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0020_phase10_wave1_seq_unread"
down_revision: str | None = "0019_phase98_dm_attachments"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("channels") as batch_op:
            batch_op.add_column(
                sa.Column(
                    "last_message_seq",
                    sa.BigInteger(),
                    nullable=False,
                    server_default=sa.text("0"),
                )
            )
            batch_op.create_check_constraint(
                "ck_channels_last_message_seq_non_negative",
                "last_message_seq >= 0",
            )
        with op.batch_alter_table("channel_read_states") as batch_op:
            batch_op.add_column(
                sa.Column(
                    "last_read_seq",
                    sa.BigInteger(),
                    nullable=False,
                    server_default=sa.text("0"),
                )
            )
            batch_op.create_check_constraint(
                "ck_channel_read_states_last_read_seq_non_negative",
                "last_read_seq >= 0",
            )
    else:
        op.add_column(
            "channels",
            sa.Column(
                "last_message_seq",
                sa.BigInteger(),
                nullable=False,
                server_default=sa.text("0"),
            ),
        )
        op.create_check_constraint(
            "ck_channels_last_message_seq_non_negative",
            "channels",
            "last_message_seq >= 0",
        )
        op.add_column(
            "channel_read_states",
            sa.Column(
                "last_read_seq",
                sa.BigInteger(),
                nullable=False,
                server_default=sa.text("0"),
            ),
        )
        op.create_check_constraint(
            "ck_channel_read_states_last_read_seq_non_negative",
            "channel_read_states",
            "last_read_seq >= 0",
        )

    # Backfill channels.last_message_seq = max(message count, max unread_count).
    op.execute(
        sa.text(
            """
            UPDATE channels
            SET last_message_seq = CASE
                WHEN (SELECT COUNT(*) FROM messages WHERE messages.channel_id = channels.id)
                     >= COALESCE(
                         (SELECT MAX(unread_count) FROM channel_read_states
                          WHERE channel_read_states.channel_id = channels.id),
                         0
                     )
                THEN (SELECT COUNT(*) FROM messages WHERE messages.channel_id = channels.id)
                ELSE COALESCE(
                    (SELECT MAX(unread_count) FROM channel_read_states
                     WHERE channel_read_states.channel_id = channels.id),
                    0
                )
            END
            """
        )
    )

    # Backfill channel_read_states.last_read_seq preserving existing unread_count values.
    op.execute(
        sa.text(
            """
            UPDATE channel_read_states
            SET last_read_seq = CASE
                WHEN (SELECT last_message_seq FROM channels
                      WHERE channels.id = channel_read_states.channel_id)
                     > channel_read_states.unread_count
                THEN (SELECT last_message_seq FROM channels
                      WHERE channels.id = channel_read_states.channel_id)
                     - channel_read_states.unread_count
                ELSE 0
            END
            """
        )
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    if is_sqlite:
        with op.batch_alter_table("channel_read_states") as batch_op:
            batch_op.drop_constraint(
                "ck_channel_read_states_last_read_seq_non_negative",
                type_="check",
            )
            batch_op.drop_column("last_read_seq")
        with op.batch_alter_table("channels") as batch_op:
            batch_op.drop_constraint(
                "ck_channels_last_message_seq_non_negative",
                type_="check",
            )
            batch_op.drop_column("last_message_seq")
    else:
        op.drop_constraint(
            "ck_channel_read_states_last_read_seq_non_negative",
            "channel_read_states",
            type_="check",
        )
        op.drop_column("channel_read_states", "last_read_seq")
        op.drop_constraint(
            "ck_channels_last_message_seq_non_negative",
            "channels",
            type_="check",
        )
        op.drop_column("channels", "last_message_seq")

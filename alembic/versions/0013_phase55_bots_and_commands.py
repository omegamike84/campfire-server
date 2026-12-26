"""Phase 5.5: scoped E2EE bots, bot tokens, channel grants, and /command manifests.

Note: ``downgrade()`` intentionally fails closed on the restored ``users`` CHECK
constraints if any active ``users(is_bot=true)`` rows exist with NULL credentials.

Revision ID: 0013_phase55_bots_and_commands
Revises: 0012_phase51_avatars_friends_dms
Create Date: 2026-12-26 17:40:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0013_phase55_bots_and_commands"
down_revision: str | None = "0012_phase51_avatars_friends_dms"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")

_NEW_USER_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    (
        "ck_users_password_hash_required_when_active",
        "status IN ('pending_claim','deleted') OR is_bot = true OR password_hash IS NOT NULL",
    ),
    (
        "ck_users_recovery_salt_required_when_active",
        "status IN ('pending_claim','deleted') OR is_bot = true OR recovery_salt IS NOT NULL",
    ),
    (
        "ck_users_recovery_auth_hash_required_when_active",
        "status IN ('pending_claim','deleted') OR is_bot = true OR recovery_auth_hash IS NOT NULL",
    ),
)

_OLD_USER_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    (
        "ck_users_password_hash_required_when_active",
        "status IN ('pending_claim','deleted') OR password_hash IS NOT NULL",
    ),
    (
        "ck_users_recovery_salt_required_when_active",
        "status IN ('pending_claim','deleted') OR recovery_salt IS NOT NULL",
    ),
    (
        "ck_users_recovery_auth_hash_required_when_active",
        "status IN ('pending_claim','deleted') OR recovery_auth_hash IS NOT NULL",
    ),
)


def _replace_user_constraints(constraints: tuple[tuple[str, str], ...]) -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"
    if is_sqlite:
        with op.batch_alter_table("users", recreate="always") as batch_op:
            for name, _ in constraints:
                batch_op.drop_constraint(op.f(name), type_="check")
            for name, expr in constraints:
                batch_op.create_check_constraint(op.f(name), expr)
    else:
        for name, _ in constraints:
            op.drop_constraint(op.f(name), "users", type_="check")
        for name, expr in constraints:
            op.create_check_constraint(op.f(name), "users", expr)


def upgrade() -> None:
    # 1. Relax credential CHECK constraints on users for is_bot = true accounts.
    _replace_user_constraints(_NEW_USER_CONSTRAINTS)

    # 2. bot_tokens
    op.create_table(
        "bot_tokens",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("bot_user_id", _UUID, nullable=False),
        sa.Column("created_by_user_id", _UUID, nullable=True),
        sa.Column("device_id", _UUID, nullable=False),
        sa.Column("token_prefix", sa.String(length=16), nullable=False),
        sa.Column("token_hash", sa.String(length=96), nullable=False),
        sa.Column("label", sa.String(length=64), nullable=False),
        sa.Column("scopes_json", _JSONB, nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("revoked_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_used_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["bot_user_id"],
            ["users.id"],
            name=op.f("fk_bot_tokens_bot_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["created_by_user_id"],
            ["users.id"],
            name=op.f("fk_bot_tokens_created_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_bot_tokens")),
        sa.UniqueConstraint("token_hash", name=op.f("uq_bot_tokens_token_hash")),
    )
    op.create_index("ix_bot_tokens_bot_user_id", "bot_tokens", ["bot_user_id"])
    op.create_index("ix_bot_tokens_device_id", "bot_tokens", ["device_id"])

    # 3. bot_channel_grants
    op.create_table(
        "bot_channel_grants",
        sa.Column("bot_user_id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("granted_by_user_id", _UUID, nullable=True),
        sa.Column(
            "granted_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["bot_user_id"],
            ["users.id"],
            name=op.f("fk_bot_channel_grants_bot_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_bot_channel_grants_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["granted_by_user_id"],
            ["users.id"],
            name=op.f("fk_bot_channel_grants_granted_by_user_id_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint(
            "bot_user_id",
            "channel_id",
            name=op.f("pk_bot_channel_grants"),
        ),
    )
    op.create_index("ix_bot_channel_grants_channel_id", "bot_channel_grants", ["channel_id"])

    # 4. bot_commands
    op.create_table(
        "bot_commands",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("bot_user_id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=True),
        sa.Column("name", sa.String(length=32), nullable=False),
        sa.Column("description", sa.String(length=200), nullable=False),
        sa.Column("args_schema_json", _JSONB, nullable=False),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["bot_user_id"],
            ["users.id"],
            name=op.f("fk_bot_commands_bot_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_bot_commands_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_bot_commands")),
    )
    op.create_index(
        "uq_bot_commands_global_name",
        "bot_commands",
        ["bot_user_id", "name"],
        unique=True,
        sqlite_where=sa.text("channel_id IS NULL"),
        postgresql_where=sa.text("channel_id IS NULL"),
    )
    op.create_index(
        "uq_bot_commands_channel_name",
        "bot_commands",
        ["bot_user_id", "channel_id", "name"],
        unique=True,
        sqlite_where=sa.text("channel_id IS NOT NULL"),
        postgresql_where=sa.text("channel_id IS NOT NULL"),
    )
    op.create_index("ix_bot_commands_bot_user_id", "bot_commands", ["bot_user_id"])
    op.create_index("ix_bot_commands_channel_id", "bot_commands", ["channel_id"])


def downgrade() -> None:
    op.drop_index("ix_bot_commands_channel_id", table_name="bot_commands")
    op.drop_index("ix_bot_commands_bot_user_id", table_name="bot_commands")
    op.drop_index("uq_bot_commands_channel_name", table_name="bot_commands")
    op.drop_index("uq_bot_commands_global_name", table_name="bot_commands")
    op.drop_table("bot_commands")

    op.drop_index("ix_bot_channel_grants_channel_id", table_name="bot_channel_grants")
    op.drop_table("bot_channel_grants")

    op.drop_index("ix_bot_tokens_device_id", table_name="bot_tokens")
    op.drop_index("ix_bot_tokens_bot_user_id", table_name="bot_tokens")
    op.drop_table("bot_tokens")

    _replace_user_constraints(_OLD_USER_CONSTRAINTS)

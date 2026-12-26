"""Phase 7 Wave 1: opt-in AI agent rails, encrypted BYOK config, and memory privacy requests.

Revision ID: 0015_phase7_ai_agents
Revises: 0014_phase6_rooms_jukebox_group_dms
Create Date: 2026-12-26 19:30:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0015_phase7_ai_agents"
down_revision: str | None = "0014_phase6_rooms_jukebox_group_dms"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")

_PROVIDER_KIND_CHECK = (
    "provider_kind IN ('gemini','anthropic','xai','openai','ollama','openrouter','openai_compat')"
)
_PROVIDER_TYPE_CHECK = "provider_type IN ('cloud','local')"
_INVOCATION_MODE_CHECK = "invocation_mode IN ('explicit','passive')"
_DAILY_CAP_CHECK = "daily_token_cap BETWEEN 1000 AND 10000000"
_MONTHLY_CAP_CHECK = "monthly_token_cap BETWEEN 1000 AND 100000000"
_COOLDOWN_CHECK = "user_cooldown_seconds BETWEEN 0 AND 3600"
_MEMORY_ACTION_CHECK = "action IN ('view','forget','ban_purge')"
_MEMORY_STATUS_CHECK = "status IN ('pending','fulfilled')"


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. Opt-in AI agents kill-switch on server_settings (default-off).
    if is_sqlite:
        with op.batch_alter_table("server_settings", recreate="always") as batch_op:
            batch_op.add_column(
                sa.Column(
                    "ai_agents_enabled",
                    sa.Boolean(),
                    nullable=False,
                    server_default=sa.text("false"),
                )
            )
    else:
        op.add_column(
            "server_settings",
            sa.Column(
                "ai_agents_enabled",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            ),
        )

    # 2. ai_agent_configs (1:1 extension of users where is_bot = true)
    op.create_table(
        "ai_agent_configs",
        sa.Column("bot_user_id", _UUID, nullable=False),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("provider_kind", sa.String(length=32), nullable=False),
        sa.Column("provider_type", sa.String(length=16), nullable=False),
        sa.Column("provider_label", sa.String(length=48), nullable=False),
        sa.Column("model_name", sa.String(length=128), nullable=False),
        sa.Column("endpoint_url", sa.String(length=512), nullable=True),
        sa.Column(
            "allow_local_endpoint",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column("api_key_enc", sa.LargeBinary(), nullable=True),
        sa.Column("soul_md_enc", sa.LargeBinary(), nullable=True),
        sa.Column(
            "invocation_mode",
            sa.String(length=24),
            nullable=False,
            server_default=sa.text("'explicit'"),
        ),
        sa.Column(
            "daily_token_cap",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("50000"),
        ),
        sa.Column(
            "monthly_token_cap",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("1000000"),
        ),
        sa.Column(
            "user_cooldown_seconds",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("10"),
        ),
        sa.Column("allowed_actions_json", _JSONB, nullable=False),
        sa.Column(
            "memory_enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "tokens_used_today",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "tokens_used_month",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column("usage_day", sa.String(length=10), nullable=True),
        sa.Column("usage_month", sa.String(length=7), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            _PROVIDER_KIND_CHECK,
            name=op.f("ck_ai_agent_configs_provider_kind_valid"),
        ),
        sa.CheckConstraint(
            _PROVIDER_TYPE_CHECK,
            name=op.f("ck_ai_agent_configs_provider_type_valid"),
        ),
        sa.CheckConstraint(
            _INVOCATION_MODE_CHECK,
            name=op.f("ck_ai_agent_configs_invocation_mode_valid"),
        ),
        sa.CheckConstraint(
            _DAILY_CAP_CHECK,
            name=op.f("ck_ai_agent_configs_daily_token_cap_bounds"),
        ),
        sa.CheckConstraint(
            _MONTHLY_CAP_CHECK,
            name=op.f("ck_ai_agent_configs_monthly_token_cap_bounds"),
        ),
        sa.CheckConstraint(
            _COOLDOWN_CHECK,
            name=op.f("ck_ai_agent_configs_user_cooldown_bounds"),
        ),
        sa.ForeignKeyConstraint(
            ["bot_user_id"],
            ["users.id"],
            name=op.f("fk_ai_agent_configs_bot_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("bot_user_id", name=op.f("pk_ai_agent_configs")),
    )

    # 3. ai_memory_requests (user privacy controls & ban-purge queue)
    op.create_table(
        "ai_memory_requests",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("bot_user_id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("action", sa.String(length=16), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column("response_json", _JSONB, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("fulfilled_at", sa.DateTime(timezone=True), nullable=True),
        sa.CheckConstraint(
            _MEMORY_ACTION_CHECK,
            name=op.f("ck_ai_memory_requests_action_valid"),
        ),
        sa.CheckConstraint(
            _MEMORY_STATUS_CHECK,
            name=op.f("ck_ai_memory_requests_status_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["bot_user_id"],
            ["users.id"],
            name=op.f("fk_ai_memory_requests_bot_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_ai_memory_requests_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_ai_memory_requests")),
    )
    op.create_index(
        "ix_ai_memory_requests_bot_user_id_status",
        "ai_memory_requests",
        ["bot_user_id", "status"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index(
        "ix_ai_memory_requests_bot_user_id_status",
        table_name="ai_memory_requests",
    )
    op.drop_table("ai_memory_requests")
    op.drop_table("ai_agent_configs")

    if is_sqlite:
        with op.batch_alter_table("server_settings", recreate="always") as batch_op:
            batch_op.drop_column("ai_agents_enabled")
    else:
        op.drop_column("server_settings", "ai_agents_enabled")

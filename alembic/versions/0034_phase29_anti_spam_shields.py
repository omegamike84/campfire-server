"""Phase 29 anti-spam shields: probation, PoW, cold-intro budgets, quarantine & spam signals.

Revision ID: 0034_phase29_anti_spam_shields
Revises: 0033_phase28_unified_federation_leases
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0034_phase29_anti_spam_shields"
down_revision: str | None = "0033_phase28_unified_federation_leases"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = sa.Uuid(as_uuid=True).with_variant(postgresql.UUID(as_uuid=True), "postgresql")


def upgrade() -> None:
    with op.batch_alter_table("server_settings") as batch_op:
        batch_op.add_column(
            sa.Column(
                "min_constellation_domain_age_hours",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("0"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "s2s_intro_pow_difficulty_bits",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("0"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "s2s_intro_pow_mode",
                sa.String(length=16),
                nullable=False,
                server_default=sa.text("'fixed'"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "s2s_cold_intro_origin_limit_per_hour",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("15"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "s2s_cold_intro_sender_limit_per_hour",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("4"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "max_pending_inbound_requests_per_origin",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("25"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "spam_circuit_breaker_unique_users",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("3"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "spam_circuit_breaker_cooldown_days",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("7"),
            )
        )
        batch_op.create_check_constraint(
            "min_constellation_domain_age_hours_bounds",
            "min_constellation_domain_age_hours BETWEEN 0 AND 720",
        )
        batch_op.create_check_constraint(
            "s2s_intro_pow_difficulty_bits_bounds",
            "s2s_intro_pow_difficulty_bits = 0 "
            "OR s2s_intro_pow_difficulty_bits BETWEEN 16 AND 24",
        )
        batch_op.create_check_constraint(
            "s2s_intro_pow_mode_valid",
            "s2s_intro_pow_mode IN ('fixed','auto')",
        )
        batch_op.create_check_constraint(
            "s2s_cold_intro_origin_limit_bounds",
            "s2s_cold_intro_origin_limit_per_hour BETWEEN 1 AND 1000",
        )
        batch_op.create_check_constraint(
            "s2s_cold_intro_sender_limit_bounds",
            "s2s_cold_intro_sender_limit_per_hour BETWEEN 1 AND 200",
        )
        batch_op.create_check_constraint(
            "max_pending_inbound_requests_bounds",
            "max_pending_inbound_requests_per_origin BETWEEN 1 AND 1000",
        )
        batch_op.create_check_constraint(
            "spam_circuit_breaker_users_bounds",
            "spam_circuit_breaker_unique_users BETWEEN 0 AND 100",
        )
        batch_op.create_check_constraint(
            "spam_circuit_breaker_cooldown_bounds",
            "spam_circuit_breaker_cooldown_days BETWEEN 1 AND 365",
        )

    with op.batch_alter_table("users") as batch_op:
        batch_op.add_column(
            sa.Column(
                "quarantine_unpeered_requests",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("true"),
            )
        )

    with op.batch_alter_table("friendships") as batch_op:
        batch_op.add_column(
            sa.Column(
                "intro_trust_tier",
                sa.String(length=24),
                nullable=False,
                server_default=sa.text("'local'"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "is_quarantined",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch_op.add_column(
            sa.Column("issuer_nexus_id", sa.String(length=96), nullable=True)
        )
        batch_op.create_check_constraint(
            "intro_trust_tier_valid",
            "intro_trust_tier IN ('local','peered','contact_card','constellation','open')",
        )
    op.create_index(
        "ix_friendships_peer_domain_status",
        "friendships",
        ["peer_domain", "status"],
        unique=False,
    )

    with op.batch_alter_table("federated_domain_rules") as batch_op:
        batch_op.add_column(
            sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True)
        )

    op.create_table(
        "federation_spam_signals",
        sa.Column("id", _UUID, primary_key=True, nullable=False),
        sa.Column("origin_domain", sa.String(length=253), nullable=False),
        sa.Column(
            "reporter_user_id",
            _UUID,
            sa.ForeignKey("users.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("issuer_nexus_id", sa.String(length=96), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.UniqueConstraint(
            "origin_domain",
            "reporter_user_id",
            name="uq_federation_spam_signals_domain_reporter",
        ),
    )
    op.create_index(
        "ix_federation_spam_signals_domain_created",
        "federation_spam_signals",
        ["origin_domain", "created_at"],
        unique=False,
    )


def downgrade() -> None:
    op.drop_index(
        "ix_federation_spam_signals_domain_created",
        table_name="federation_spam_signals",
    )
    op.drop_table("federation_spam_signals")

    with op.batch_alter_table("federated_domain_rules") as batch_op:
        batch_op.drop_column("expires_at")

    op.drop_index("ix_friendships_peer_domain_status", table_name="friendships")
    with op.batch_alter_table("friendships") as batch_op:
        batch_op.drop_constraint("intro_trust_tier_valid", type_="check")
        batch_op.drop_column("issuer_nexus_id")
        batch_op.drop_column("is_quarantined")
        batch_op.drop_column("intro_trust_tier")

    with op.batch_alter_table("users") as batch_op:
        batch_op.drop_column("quarantine_unpeered_requests")

    with op.batch_alter_table("server_settings") as batch_op:
        batch_op.drop_constraint("spam_circuit_breaker_cooldown_bounds", type_="check")
        batch_op.drop_constraint("spam_circuit_breaker_users_bounds", type_="check")
        batch_op.drop_constraint("max_pending_inbound_requests_bounds", type_="check")
        batch_op.drop_constraint("s2s_cold_intro_sender_limit_bounds", type_="check")
        batch_op.drop_constraint("s2s_cold_intro_origin_limit_bounds", type_="check")
        batch_op.drop_constraint("s2s_intro_pow_mode_valid", type_="check")
        batch_op.drop_constraint("s2s_intro_pow_difficulty_bits_bounds", type_="check")
        batch_op.drop_constraint("min_constellation_domain_age_hours_bounds", type_="check")
        batch_op.drop_column("spam_circuit_breaker_cooldown_days")
        batch_op.drop_column("spam_circuit_breaker_unique_users")
        batch_op.drop_column("max_pending_inbound_requests_per_origin")
        batch_op.drop_column("s2s_cold_intro_sender_limit_per_hour")
        batch_op.drop_column("s2s_cold_intro_origin_limit_per_hour")
        batch_op.drop_column("s2s_intro_pow_mode")
        batch_op.drop_column("s2s_intro_pow_difficulty_bits")
        batch_op.drop_column("min_constellation_domain_age_hours")

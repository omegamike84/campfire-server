"""Phase 8: Post-quantum trusted-server federation ("Campfire Portals" & federated DMs).

Revision ID: 0016_phase8_federation
Revises: 0015_phase7_ai_agents
Create Date: 2026-12-26 20:15:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0016_phase8_federation"
down_revision: str | None = "0015_phase7_ai_agents"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. Extend server_settings with federation_enabled & dm_federation_policy.
    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "federation_enabled",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("true"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "dm_federation_policy",
                sa.String(length=16),
                nullable=False,
                server_default=sa.text("'peered_only'"),
            )
        )
        batch_op.create_check_constraint(
            "dm_federation_policy_valid",
            "dm_federation_policy IN ('local_only','peered_only','open')",
        )

    # 2. Extend users for remote/federated guest shadow identities.
    with op.batch_alter_table(
        "users",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "is_remote",
                sa.Boolean(),
                nullable=False,
                server_default=sa.text("false"),
            )
        )
        batch_op.add_column(
            sa.Column("remote_username", sa.String(length=64), nullable=True)
        )
        batch_op.drop_constraint("role_valid", type_="check")
        batch_op.drop_constraint(
            "password_hash_required_when_active", type_="check"
        )
        batch_op.drop_constraint(
            "recovery_salt_required_when_active", type_="check"
        )
        batch_op.drop_constraint(
            "recovery_auth_hash_required_when_active", type_="check"
        )
        batch_op.create_check_constraint(
            "role_valid",
            "role IN ('owner','admin','moderator','member','guest')",
        )
        batch_op.create_check_constraint(
            "password_hash_required_when_active",
            "status IN ('pending_claim','deleted') OR is_bot = true OR is_remote = true "
            "OR password_hash IS NOT NULL",
        )
        batch_op.create_check_constraint(
            "recovery_salt_required_when_active",
            "status IN ('pending_claim','deleted') OR is_bot = true OR is_remote = true "
            "OR recovery_salt IS NOT NULL",
        )
        batch_op.create_check_constraint(
            "recovery_auth_hash_required_when_active",
            "status IN ('pending_claim','deleted') OR is_bot = true OR is_remote = true "
            "OR recovery_auth_hash IS NOT NULL",
        )

    op.create_index(
        "uq_users_remote_identity",
        "users",
        ["remote_username", "home_domain"],
        unique=True,
        postgresql_where=sa.text("is_remote IS TRUE"),
        sqlite_where=sa.text("is_remote = 1"),
    )

    # 3. federated_peers
    op.create_table(
        "federated_peers",
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("base_url", sa.String(length=512), nullable=False),
        sa.Column("community_name", sa.String(length=120), nullable=False),
        sa.Column("server_sig_public_key", sa.LargeBinary(), nullable=False),
        sa.Column("fingerprint_sha384", sa.String(length=96), nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'peered'"),
        ),
        sa.Column(
            "allow_campfires",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "allow_text_channels",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "allow_stream_broadcast",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("false"),
        ),
        sa.Column(
            "max_concurrent_guests",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("4"),
        ),
        sa.Column("created_by", _UUID, nullable=True),
        sa.Column(
            "verified_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "domain = lower(domain)", name=op.f("ck_federated_peers_domain_lowercase")
        ),
        sa.CheckConstraint(
            "status IN ('peered','suspended')",
            name=op.f("ck_federated_peers_status_valid"),
        ),
        sa.CheckConstraint(
            "max_concurrent_guests >= 0",
            name=op.f("ck_federated_peers_max_concurrent_guests_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_federated_peers_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("domain", name=op.f("pk_federated_peers")),
    )

    # 4. federated_domain_rules
    op.create_table(
        "federated_domain_rules",
        sa.Column("domain", sa.String(length=255), nullable=False),
        sa.Column("rule", sa.String(length=16), nullable=False),
        sa.Column("reason_encrypted", sa.LargeBinary(), nullable=True),
        sa.Column("created_by", _UUID, nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "domain = lower(domain)",
            name=op.f("ck_federated_domain_rules_domain_lowercase"),
        ),
        sa.CheckConstraint(
            "rule IN ('allow','block')",
            name=op.f("ck_federated_domain_rules_rule_valid"),
        ),
        sa.ForeignKeyConstraint(
            ["created_by"],
            ["users.id"],
            name=op.f("fk_federated_domain_rules_created_by_users"),
            ondelete="SET NULL",
        ),
        sa.PrimaryKeyConstraint("domain", name=op.f("pk_federated_domain_rules")),
    )

    # 5. channel_federation_peers
    op.create_table(
        "channel_federation_peers",
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("peer_domain", sa.String(length=255), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_channel_federation_peers_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["peer_domain"],
            ["federated_peers.domain"],
            name=op.f("fk_channel_federation_peers_peer_domain_federated_peers"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "channel_id", "peer_domain", name=op.f("pk_channel_federation_peers")
        ),
    )

    # 6. federated_guest_grants
    op.create_table(
        "federated_guest_grants",
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("channel_id", _UUID, nullable=False),
        sa.Column("peer_domain", sa.String(length=255), nullable=False),
        sa.Column("min_epoch", sa.Integer(), nullable=False),
        sa.Column(
            "granted_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.CheckConstraint(
            "min_epoch >= 1",
            name=op.f("ck_federated_guest_grants_min_epoch_positive"),
        ),
        sa.ForeignKeyConstraint(
            ["channel_id"],
            ["channels.id"],
            name=op.f("fk_federated_guest_grants_channel_id_channels"),
            ondelete="CASCADE",
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_federated_guest_grants_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint(
            "user_id", "channel_id", name=op.f("pk_federated_guest_grants")
        ),
    )
    op.create_index(
        "ix_federated_guest_grants_channel_id",
        "federated_guest_grants",
        ["channel_id"],
    )
    op.create_index(
        "ix_federated_guest_grants_peer_domain",
        "federated_guest_grants",
        ["peer_domain"],
    )

    # 7. federation_replay_nonces
    op.create_table(
        "federation_replay_nonces",
        sa.Column("origin_domain", sa.String(length=255), nullable=False),
        sa.Column("nonce", sa.String(length=128), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.PrimaryKeyConstraint(
            "origin_domain", "nonce", name=op.f("pk_federation_replay_nonces")
        ),
    )
    op.create_index(
        "ix_federation_replay_nonces_expires_at",
        "federation_replay_nonces",
        ["expires_at"],
    )

    # 8. federation_dm_outbox
    op.create_table(
        "federation_dm_outbox",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("target_domain", sa.String(length=255), nullable=False),
        sa.Column("endpoint_path", sa.String(length=255), nullable=False),
        sa.Column("payload_json", _JSONB, nullable=False),
        sa.Column(
            "status",
            sa.String(length=16),
            nullable=False,
            server_default=sa.text("'pending'"),
        ),
        sa.Column(
            "attempts",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "max_attempts",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("8"),
        ),
        sa.Column(
            "next_attempt_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column("last_error", sa.String(length=512), nullable=True),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.func.now(),
            nullable=False,
        ),
        sa.CheckConstraint(
            "status IN ('pending','delivered','failed')",
            name=op.f("ck_federation_dm_outbox_status_valid"),
        ),
        sa.CheckConstraint(
            "attempts >= 0",
            name=op.f("ck_federation_dm_outbox_attempts_non_negative"),
        ),
        sa.CheckConstraint(
            "max_attempts >= 1",
            name=op.f("ck_federation_dm_outbox_max_attempts_positive"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_federation_dm_outbox")),
    )
    op.create_index(
        "ix_federation_dm_outbox_target_domain",
        "federation_dm_outbox",
        ["target_domain"],
    )
    op.create_index(
        "ix_federation_dm_outbox_next_attempt_at",
        "federation_dm_outbox",
        ["next_attempt_at"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index(
        "ix_federation_dm_outbox_next_attempt_at", table_name="federation_dm_outbox"
    )
    op.drop_index(
        "ix_federation_dm_outbox_target_domain", table_name="federation_dm_outbox"
    )
    op.drop_table("federation_dm_outbox")

    op.drop_index(
        "ix_federation_replay_nonces_expires_at", table_name="federation_replay_nonces"
    )
    op.drop_table("federation_replay_nonces")

    op.drop_index(
        "ix_federated_guest_grants_peer_domain", table_name="federated_guest_grants"
    )
    op.drop_index(
        "ix_federated_guest_grants_channel_id", table_name="federated_guest_grants"
    )
    op.drop_table("federated_guest_grants")

    op.drop_table("channel_federation_peers")
    op.drop_table("federated_domain_rules")
    op.drop_table("federated_peers")

    op.drop_index("uq_users_remote_identity", table_name="users")
    with op.batch_alter_table(
        "users",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint("role_valid", type_="check")
        batch_op.drop_constraint(
            "password_hash_required_when_active", type_="check"
        )
        batch_op.drop_constraint(
            "recovery_salt_required_when_active", type_="check"
        )
        batch_op.drop_constraint(
            "recovery_auth_hash_required_when_active", type_="check"
        )
        batch_op.create_check_constraint(
            "role_valid",
            "role IN ('owner','admin','moderator','member')",
        )
        batch_op.create_check_constraint(
            "password_hash_required_when_active",
            "status IN ('pending_claim','deleted') OR is_bot = true "
            "OR password_hash IS NOT NULL",
        )
        batch_op.create_check_constraint(
            "recovery_salt_required_when_active",
            "status IN ('pending_claim','deleted') OR is_bot = true "
            "OR recovery_salt IS NOT NULL",
        )
        batch_op.create_check_constraint(
            "recovery_auth_hash_required_when_active",
            "status IN ('pending_claim','deleted') OR is_bot = true "
            "OR recovery_auth_hash IS NOT NULL",
        )
        batch_op.drop_column("remote_username")
        batch_op.drop_column("is_remote")

    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint(
            "dm_federation_policy_valid", type_="check"
        )
        batch_op.drop_column("dm_federation_policy")
        batch_op.drop_column("federation_enabled")

"""Phase 15 Wave 15.1: Immortal Communities M-of-N quorum & Hearth Keeper log.

Revision ID: 0027_phase15_immortal_hearth_keeper
Revises: 0026_phase145_ratchet_prekeys_ttl
Create Date: 2026-12-28 01:15:00
"""

from __future__ import annotations

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0027_phase15_immortal_hearth_keeper"
down_revision: str | None = "0026_phase145_ratchet_prekeys_ttl"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB().with_variant(sa.JSON(), "sqlite")
_QUOTA_CHECK = "quota_bytes >= 1073741824 AND quota_bytes <= 53687091200"
_ENTRY_TYPE_CHECK = (
    "entry_type IN ("
    "'channel_state','identity_key','cek_envelope','message_ciphertext',"
    "'message_tombstone','blob_manifest','poll_ciphertext','trace_ciphertext'"
    ")"
)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. Extend server_settings with immutable community root & quorum fields.
    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(sa.Column("community_id", sa.String(length=96), nullable=True))
        batch_op.add_column(sa.Column("quorum_threshold", sa.Integer(), nullable=True))
        batch_op.add_column(
            sa.Column(
                "quorum_seq",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("0"),
            )
        )
        batch_op.add_column(
            sa.Column(
                "quorum_stewards_json",
                _JSONB,
                nullable=False,
                server_default=sa.text("'[]'"),
            )
        )
        batch_op.add_column(sa.Column("latest_migration_cert_json", _JSONB, nullable=True))
    op.create_index(
        op.f("ix_server_settings_community_id"),
        "server_settings",
        ["community_id"],
    )

    # 2. Extend federated_peers with community_id & migration_seq pinning.
    with op.batch_alter_table(
        "federated_peers",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(sa.Column("community_id", sa.String(length=96), nullable=True))
        batch_op.add_column(
            sa.Column(
                "migration_seq",
                sa.Integer(),
                nullable=False,
                server_default=sa.text("0"),
            )
        )
    op.create_index(
        op.f("ix_federated_peers_community_id"),
        "federated_peers",
        ["community_id"],
    )

    # 3. community_migration_certs table.
    op.create_table(
        "community_migration_certs",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("community_id", sa.String(length=96), nullable=False),
        sa.Column("monotonic_seq", sa.Integer(), nullable=False),
        sa.Column("old_domain", sa.String(length=255), nullable=False),
        sa.Column("new_domain", sa.String(length=255), nullable=False),
        sa.Column("new_api_base_url", sa.String(length=512), nullable=False),
        sa.Column("new_server_sig_fp", sa.String(length=96), nullable=False),
        sa.Column("cert_json", _JSONB, nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            "monotonic_seq >= 1",
            name=op.f("ck_community_migration_certs_monotonic_seq_positive"),
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_community_migration_certs")),
        sa.UniqueConstraint(
            "community_id",
            "monotonic_seq",
            name="uq_community_migration_certs_community_seq",
        ),
    )
    op.create_index(
        "ix_community_migration_certs_community_id",
        "community_migration_certs",
        ["community_id"],
    )

    # 4. hearth_keepers table.
    op.create_table(
        "hearth_keepers",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("user_id", _UUID, nullable=False),
        sa.Column("device_id", _UUID, nullable=False),
        sa.Column("quota_bytes", sa.BigInteger(), nullable=False),
        sa.Column(
            "last_synced_seq",
            sa.Integer(),
            nullable=False,
            server_default=sa.text("0"),
        ),
        sa.Column(
            "enabled",
            sa.Boolean(),
            nullable=False,
            server_default=sa.text("true"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            _QUOTA_CHECK,
            name=op.f("ck_hearth_keepers_quota_bytes_bounds"),
        ),
        sa.CheckConstraint(
            "last_synced_seq >= 0",
            name=op.f("ck_hearth_keepers_last_synced_seq_non_negative"),
        ),
        sa.ForeignKeyConstraint(
            ["user_id"],
            ["users.id"],
            name=op.f("fk_hearth_keepers_user_id_users"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_hearth_keepers")),
        sa.UniqueConstraint("user_id", name=op.f("uq_hearth_keepers_user_id")),
    )

    # 5. replication_log_entries table.
    op.create_table(
        "replication_log_entries",
        sa.Column("seq", sa.Integer(), autoincrement=True, nullable=False),
        sa.Column("prev_entry_hash", sa.String(length=96), nullable=False),
        sa.Column("entry_hash", sa.String(length=96), nullable=False),
        sa.Column("entry_type", sa.String(length=48), nullable=False),
        sa.Column("entity_id", sa.String(length=128), nullable=False),
        sa.Column("payload_json", _JSONB, nullable=False),
        sa.Column("server_sig", sa.LargeBinary(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.CheckConstraint(
            _ENTRY_TYPE_CHECK,
            name=op.f("ck_replication_log_entries_entry_type_valid"),
        ),
        sa.PrimaryKeyConstraint("seq", name=op.f("pk_replication_log_entries")),
        sa.UniqueConstraint("entry_hash", name=op.f("uq_replication_log_entries_entry_hash")),
    )
    op.create_index(
        "ix_replication_log_entries_entry_type",
        "replication_log_entries",
        ["entry_type"],
    )
    op.create_index(
        "ix_replication_log_entries_entity_id",
        "replication_log_entries",
        ["entity_id"],
    )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    op.drop_index("ix_replication_log_entries_entity_id", table_name="replication_log_entries")
    op.drop_index("ix_replication_log_entries_entry_type", table_name="replication_log_entries")
    op.drop_table("replication_log_entries")

    op.drop_table("hearth_keepers")

    op.drop_index(
        "ix_community_migration_certs_community_id",
        table_name="community_migration_certs",
    )
    op.drop_table("community_migration_certs")

    op.drop_index(op.f("ix_federated_peers_community_id"), table_name="federated_peers")
    with op.batch_alter_table(
        "federated_peers",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_column("migration_seq")
        batch_op.drop_column("community_id")

    op.drop_index(op.f("ix_server_settings_community_id"), table_name="server_settings")
    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_column("latest_migration_cert_json")
        batch_op.drop_column("quorum_stewards_json")
        batch_op.drop_column("quorum_seq")
        batch_op.drop_column("quorum_threshold")
        batch_op.drop_column("community_id")

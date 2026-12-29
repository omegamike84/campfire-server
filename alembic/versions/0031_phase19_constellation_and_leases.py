"""Phase 19: Constellation Supernode hubs, auto-failover & Contact Card DM pair leases.

Revision ID: 0031_phase19_constellation_and_leases
Revises: 0030_phase166_indexes_and_cutover
Create Date: 2026-12-28 21:30:00
"""

from __future__ import annotations

from collections.abc import Sequence
from uuid import uuid4

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import postgresql

revision: str = "0031_phase19_constellation_and_leases"
down_revision: str | None = "0030_phase166_indexes_and_cutover"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)
_JSONB = postgresql.JSONB(astext_type=sa.Text()).with_variant(sa.JSON(), "sqlite")

_OLD_DM_POLICY_CHECK = "dm_federation_policy IN ('local_only','peered_only','open')"
_NEW_DM_POLICY_CHECK = (
    "dm_federation_policy IN ('local_only','peered_only','constellation','open')"
)
_OLD_REACHABILITY_CHECK = (
    "inbound_reachability IN "
    "('friends_only','peered_servers','message_requests','contact_card_only')"
)
_NEW_REACHABILITY_CHECK = (
    "inbound_reachability IN "
    "('friends_only','peered_servers','constellation_servers','message_requests',"
    "'contact_card_only')"
)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # 1. federation_constellations table (max 5 hubs enforced at app layer).
    op.create_table(
        "federation_constellations",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("nexus_url", sa.String(length=512), nullable=False),
        sa.Column("nexus_id", sa.String(length=96), nullable=True),
        sa.Column("pinned_nexus_sig_pub", sa.LargeBinary(), nullable=True),
        sa.Column(
            "endorsed_mesh_peers_json",
            _JSONB,
            nullable=False,
            server_default=sa.text("'[]'"),
        ),
        sa.Column("active_failover_url", sa.String(length=512), nullable=True),
        sa.Column("active_failover_nexus_id", sa.String(length=96), nullable=True),
        sa.Column(
            "send_telemetry",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "list_publicly",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column(
            "enable_constellation_dms",
            sa.Boolean(),
            nullable=False,
            server_default=sa.false(),
        ),
        sa.Column("cached_voucher_json", _JSONB, nullable=True),
        sa.Column("voucher_expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_synced_at", sa.DateTime(timezone=True), nullable=True),
        sa.Column("last_error", sa.String(length=256), nullable=True),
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
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint("nexus_url", name="uq_federation_constellations_nexus_url"),
    )
    op.create_index(
        "ix_federation_constellations_nexus_id",
        "federation_constellations",
        ["nexus_id"],
    )

    # 2. federated_dm_leases table (pair-scoped zero-supernode Contact Card leases).
    op.create_table(
        "federated_dm_leases",
        sa.Column("id", _UUID, nullable=False),
        sa.Column("local_user_id", _UUID, nullable=False),
        sa.Column("peer_handle", sa.String(length=320), nullable=False),
        sa.Column("peer_domain", sa.String(length=253), nullable=False),
        sa.Column(
            "source",
            sa.String(length=32),
            nullable=False,
            server_default=sa.text("'contact_card'"),
        ),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            nullable=False,
            server_default=sa.func.now(),
        ),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=True),
        sa.ForeignKeyConstraint(["local_user_id"], ["users.id"], ondelete="CASCADE"),
        sa.PrimaryKeyConstraint("id"),
        sa.UniqueConstraint(
            "local_user_id",
            "peer_handle",
            name="uq_federated_dm_leases_user_peer",
        ),
    )
    op.create_index(
        "ix_federated_dm_leases_peer_domain",
        "federated_dm_leases",
        ["peer_domain"],
    )

    # 3. server_settings: allow_contact_card_dms + extend dm_federation_policy CHECK.
    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.add_column(
            sa.Column(
                "allow_contact_card_dms",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )
        batch_op.drop_constraint("dm_federation_policy_valid", type_="check")
        batch_op.create_check_constraint(
            "dm_federation_policy_valid",
            _NEW_DM_POLICY_CHECK,
        )

    # 4. users: extend inbound_reachability CHECK to include 'constellation_servers'.
    with op.batch_alter_table(
        "users",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint("inbound_reachability_valid", type_="check")
        batch_op.create_check_constraint(
            "inbound_reachability_valid",
            _NEW_REACHABILITY_CHECK,
        )

    # 5. Data migration: seed federation_constellations from legacy server_settings.nexus_url.
    if not context.is_offline_mode():
        row = bind.execute(
            sa.text(
                "SELECT nexus_url, telemetry_opt_in, nexus_list_publicly "
                "FROM server_settings WHERE id = 1"
            )
        ).mappings().first()
        if row is not None and row["nexus_url"] and str(row["nexus_url"]).strip():
            from datetime import UTC, datetime

            clean_url = str(row["nexus_url"]).strip().rstrip("/")
            now_ts = datetime.now(UTC)
            insert_stmt = sa.text(
                "INSERT INTO federation_constellations "
                "(id, nexus_url, endorsed_mesh_peers_json, send_telemetry, list_publicly, "
                "enable_constellation_dms, created_at, updated_at) "
                "VALUES (:id, :url, :peers, :tel, :pub, :dms, :now_ts, :now_ts)"
                if is_sqlite
                else "INSERT INTO federation_constellations "
                "(id, nexus_url, endorsed_mesh_peers_json, send_telemetry, list_publicly, "
                "enable_constellation_dms, created_at, updated_at) "
                "VALUES (:id, :url, CAST(:peers AS jsonb), :tel, :pub, :dms, :now_ts, :now_ts)"
            )
            bind.execute(
                insert_stmt,
                {
                    "id": str(uuid4()) if is_sqlite else uuid4(),
                    "url": clean_url,
                    "peers": "[]",
                    "tel": bool(row["telemetry_opt_in"]),
                    "pub": bool(row["nexus_list_publicly"]),
                    "dms": False,
                    "now_ts": now_ts.isoformat() if is_sqlite else now_ts,
                },
            )


def downgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"

    # Normalize values back before tightening CHECK constraints.
    bind.execute(
        sa.text(
            "UPDATE users SET inbound_reachability = 'peered_servers' "
            "WHERE inbound_reachability = 'constellation_servers'"
        )
    )
    bind.execute(
        sa.text(
            "UPDATE server_settings SET dm_federation_policy = 'peered_only' "
            "WHERE dm_federation_policy = 'constellation'"
        )
    )

    with op.batch_alter_table(
        "users",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint("inbound_reachability_valid", type_="check")
        batch_op.create_check_constraint(
            "inbound_reachability_valid",
            _OLD_REACHABILITY_CHECK,
        )

    with op.batch_alter_table(
        "server_settings",
        recreate="always" if is_sqlite else "auto",
    ) as batch_op:
        batch_op.drop_constraint("dm_federation_policy_valid", type_="check")
        batch_op.create_check_constraint(
            "dm_federation_policy_valid",
            _OLD_DM_POLICY_CHECK,
        )
        batch_op.drop_column("allow_contact_card_dms")

    op.drop_index("ix_federated_dm_leases_peer_domain", table_name="federated_dm_leases")
    op.drop_table("federated_dm_leases")
    op.drop_index(
        "ix_federation_constellations_nexus_id",
        table_name="federation_constellations",
    )
    op.drop_table("federation_constellations")

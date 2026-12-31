"""Phase 28: mutual-friend lease backfill, coupled discoverability & Nexus domain fallback.

Revision ID: 0033_phase28_unified_federation_leases
Revises: 0032_phase22_privacy_and_constellation
Create Date: 2026-12-31
"""

from __future__ import annotations

from collections.abc import Sequence
from datetime import UTC, datetime
from uuid import UUID, uuid4

import sqlalchemy as sa
from alembic import context, op
from sqlalchemy.dialects import postgresql

revision: str = "0033_phase28_unified_federation_leases"
down_revision: str | None = "0032_phase22_privacy_and_constellation"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_UUID = postgresql.UUID(as_uuid=True)


def upgrade() -> None:
    bind = op.get_bind()
    is_sqlite = bind.dialect.name == "sqlite"
    recreate = "always" if is_sqlite else "auto"

    with op.batch_alter_table("server_settings", recreate=recreate) as batch_op:
        batch_op.add_column(
            sa.Column(
                "allow_nexus_domain_fallback",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )

    with op.batch_alter_table("users", recreate=recreate) as batch_op:
        batch_op.add_column(
            sa.Column(
                "federation_discoverability_override",
                sa.Boolean(),
                nullable=False,
                server_default=sa.false(),
            )
        )

    if context.is_offline_mode():
        return

    # Data backfill using SQLAlchemy Core so both SQLite and PostgreSQL work identically.
    friendships = sa.table(
        "friendships",
        sa.column("user_id", _UUID),
        sa.column("peer_handle", sa.String(320)),
        sa.column("peer_domain", sa.String(253)),
        sa.column("status", sa.String(16)),
    )
    users = sa.table(
        "users",
        sa.column("id", _UUID),
        sa.column("home_domain", sa.String(255)),
        sa.column("is_remote", sa.Boolean()),
        sa.column("inbound_reachability", sa.String(32)),
        sa.column("federation_discoverability", sa.String(24)),
        sa.column("federation_discoverability_override", sa.Boolean()),
    )
    leases = sa.table(
        "federated_dm_leases",
        sa.column("id", _UUID),
        sa.column("local_user_id", _UUID),
        sa.column("peer_handle", sa.String(320)),
        sa.column("peer_domain", sa.String(253)),
        sa.column("source", sa.String(32)),
        sa.column("created_at", sa.DateTime(timezone=True)),
        sa.column("expires_at", sa.DateTime(timezone=True)),
    )
    server_settings = sa.table(
        "server_settings",
        sa.column("dm_federation_policy", sa.String(16)),
        sa.column("default_federation_discoverability", sa.String(24)),
    )

    existing_lease_keys: set[tuple[str, str]] = {
        (str(uid).lower(), str(handle or "").strip().lower())
        for uid, handle in bind.execute(
            sa.select(leases.c.local_user_id, leases.c.peer_handle)
        ).all()
    }

    accepted_rows = bind.execute(
        sa.select(
            friendships.c.user_id,
            friendships.c.peer_handle,
            friendships.c.peer_domain,
            users.c.home_domain,
        )
        .select_from(friendships.join(users, friendships.c.user_id == users.c.id))
        .where(friendships.c.status == "accepted")
    ).all()

    now_dt = datetime.now(UTC)
    new_leases: list[dict[str, object]] = []
    for user_id, peer_handle, peer_domain, home_domain in accepted_rows:
        norm_peer_dom = str(peer_domain or "").strip().lower()
        norm_home_dom = str(home_domain or "").strip().lower()
        norm_handle = str(peer_handle or "").strip().lower()
        if not norm_peer_dom or not norm_handle or norm_peer_dom == norm_home_dom:
            continue
        key = (str(user_id).lower(), norm_handle)
        if key in existing_lease_keys:
            continue
        existing_lease_keys.add(key)
        new_leases.append(
            {
                "id": uuid4(),
                "local_user_id": UUID(str(user_id)),
                "peer_handle": norm_handle,
                "peer_domain": norm_peer_dom,
                "source": "mutual_friend",
                "created_at": now_dt,
                "expires_at": None,
            }
        )
    if new_leases:
        bind.execute(sa.insert(leases), new_leases)

    # Tighten uncustomized server discoverability ceilings to match dm_federation_policy.
    bind.execute(
        sa.update(server_settings)
        .where(
            server_settings.c.dm_federation_policy.in_(("local_only", "peered_only")),
            server_settings.c.default_federation_discoverability == "anyone",
        )
        .values(default_federation_discoverability="leases_only")
    )
    bind.execute(
        sa.update(server_settings)
        .where(
            server_settings.c.dm_federation_policy == "constellation",
            server_settings.c.default_federation_discoverability == "anyone",
        )
        .values(default_federation_discoverability="constellation")
    )

    # Synchronize non-overridden local user discoverability with inbound_reachability.
    bind.execute(
        sa.update(users)
        .where(
            users.c.is_remote.is_(False),
            users.c.federation_discoverability_override.is_(False),
            users.c.inbound_reachability.in_(
                ("friends_only", "contact_card_only", "peered_servers")
            ),
        )
        .values(federation_discoverability="leases_only")
    )
    bind.execute(
        sa.update(users)
        .where(
            users.c.is_remote.is_(False),
            users.c.federation_discoverability_override.is_(False),
            users.c.inbound_reachability == "constellation_servers",
        )
        .values(federation_discoverability="constellation")
    )
    bind.execute(
        sa.update(users)
        .where(
            users.c.is_remote.is_(False),
            users.c.federation_discoverability_override.is_(False),
            users.c.inbound_reachability == "message_requests",
        )
        .values(federation_discoverability="anyone")
    )


def downgrade() -> None:
    is_sqlite = op.get_bind().dialect.name == "sqlite"
    recreate = "always" if is_sqlite else "auto"

    with op.batch_alter_table("users", recreate=recreate) as batch_op:
        batch_op.drop_column("federation_discoverability_override")

    with op.batch_alter_table("server_settings", recreate=recreate) as batch_op:
        batch_op.drop_column("allow_nexus_domain_fallback")

"""Allow 'deleted' user status and nullable credential columns when deleted.

Revision ID: 0010_user_deleted_status
Revises: 0009_avatar_integrity_indexes
Create Date: 2026-12-26 06:20:00
"""

from __future__ import annotations

from collections.abc import Sequence

from alembic import op

revision: str = "0010_user_deleted_status"
down_revision: str | None = "0009_avatar_integrity_indexes"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

_NEW_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    ("ck_users_status_valid", "status IN ('pending_claim','active','banned','deleted')"),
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

_OLD_CONSTRAINTS: tuple[tuple[str, str], ...] = (
    ("ck_users_status_valid", "status IN ('pending_claim','active','banned')"),
    (
        "ck_users_password_hash_required_when_active",
        "status = 'pending_claim' OR password_hash IS NOT NULL",
    ),
    (
        "ck_users_recovery_salt_required_when_active",
        "status = 'pending_claim' OR recovery_salt IS NOT NULL",
    ),
    (
        "ck_users_recovery_auth_hash_required_when_active",
        "status = 'pending_claim' OR recovery_auth_hash IS NOT NULL",
    ),
)


def _replace_constraints(constraints: tuple[tuple[str, str], ...]) -> None:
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
    _replace_constraints(_NEW_CONSTRAINTS)


def downgrade() -> None:
    _replace_constraints(_OLD_CONSTRAINTS)

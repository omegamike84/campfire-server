"""Tests for the campfire-admin CLI (zero-knowledge bootstrap & reset tooling)."""

from __future__ import annotations

from datetime import UTC, datetime
from pathlib import Path

from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session as SyncSession

from campfire_server.cli import main as cli_main
from campfire_server.db import Base, Channel, Invite, PasswordResetToken, ServerSettings, User
from campfire_server.security.tokens import (
    hash_invite_code,
    hash_opaque_token,
    invite_code_prefix,
)


def _init_sqlite_file(tmp_path: Path) -> str:
    db_path = tmp_path / "campfire_cli_test.db"
    url = f"sqlite:///{db_path}"
    engine = create_engine(url)
    Base.metadata.create_all(engine)
    engine.dispose()
    return url


def _parse_kv_value(stdout: str, prefix: str) -> str:
    for line in stdout.splitlines():
        if line.startswith(prefix):
            return line.split(prefix, 1)[1].strip()
    raise AssertionError(f"Prefix {prefix!r} not found in output:\n{stdout}")


def test_cli_create_owner_and_create_invite(tmp_path: Path, capsys) -> None:
    db_url = _init_sqlite_file(tmp_path)

    rc = cli_main(
        [
            "--database-url",
            db_url,
            "create-owner",
            "--username",
            "HostOwner",
            "--display-name",
            "Innkeeper",
            "--expires-hours",
            "12",
        ]
    )
    assert rc == 0
    out = capsys.readouterr().out
    owner_code = _parse_kv_value(out, "Invite code: ")
    assert len(owner_code) >= 24
    assert "hostowner" in out

    # Running create-invite mints a member invite cleanly.
    rc2 = cli_main(
        [
            "--database-url",
            db_url,
            "create-invite",
            "--role",
            "moderator",
            "--max-uses",
            "3",
            "--expires-hours",
            "48",
        ]
    )
    assert rc2 == 0
    mod_code = _parse_kv_value(capsys.readouterr().out, "Invite code: ")

    engine = create_engine(db_url)
    try:
        with SyncSession(bind=engine) as s:
            assert s.get(ServerSettings, 1) is not None
            channels = s.execute(select(Channel).order_by(Channel.position.asc())).scalars().all()
            assert len(channels) == 3
            assert [(c.name, c.type, c.position) for c in channels] == [
                ("general", "text", 0),
                ("Lounge", "video", 1),
                ("Retro Woodland Camp", "campfire", 2),
            ]

            owner_inv = s.execute(
                select(Invite).where(Invite.code_hash == hash_invite_code(owner_code))
            ).scalar_one_or_none()
            assert owner_inv is not None
            assert owner_inv.code_prefix == invite_code_prefix(owner_code)
            assert owner_inv.grants_role == "owner"
            assert owner_inv.max_uses == 1
            assert owner_inv.use_count == 0

            mod_inv = s.execute(
                select(Invite).where(Invite.code_hash == hash_invite_code(mod_code))
            ).scalar_one_or_none()
            assert mod_inv is not None
            assert mod_inv.code_prefix == invite_code_prefix(mod_code)
            assert mod_inv.grants_role == "moderator"
            assert mod_inv.max_uses == 3
    finally:
        engine.dispose()


def test_cli_reset_password_and_list_users_no_secrets(tmp_path: Path, capsys) -> None:
    db_url = _init_sqlite_file(tmp_path)
    engine = create_engine(db_url)
    try:
        with SyncSession(bind=engine) as s:
            s.add(
                User(
                    username="alice",
                    home_domain="campfire.local",
                    auth_salt=b"0123456789abcdef",
                    password_hash="$argon2id$fake-stored-hash-must-not-print",
                    recovery_salt=b"fedcba9876543210",
                    recovery_auth_hash="$argon2id$fake-recovery-hash-must-not-print",
                    display_name="Alice",
                    role="member",
                    status="active",
                    created_at=datetime.now(UTC),
                )
            )
            s.commit()
    finally:
        engine.dispose()

    # Unknown user returns non-zero.
    assert (
        cli_main(["--database-url", db_url, "reset-password", "--username", "nobody"]) == 1
    )
    capsys.readouterr()

    # Known user emits one-time reset token and stores ONLY SHA-384 hash.
    assert (
        cli_main(
            [
                "--database-url",
                db_url,
                "reset-password",
                "--username",
                "Alice",
                "--expires-hours",
                "6",
            ]
        )
        == 0
    )
    reset_token = _parse_kv_value(capsys.readouterr().out, "Reset token: ")
    assert len(reset_token) >= 32

    engine = create_engine(db_url)
    try:
        with SyncSession(bind=engine) as s:
            rows = s.execute(select(PasswordResetToken)).scalars().all()
            assert len(rows) == 1
            assert rows[0].source == "admin"
            assert rows[0].token_hash == hash_opaque_token(reset_token)
            assert rows[0].token_hash != reset_token
    finally:
        engine.dispose()

    # list-users outputs metadata only — zero hashes/salts/secrets.
    assert cli_main(["--database-url", db_url, "list-users"]) == 0
    listing = capsys.readouterr().out
    assert "alice" in listing
    assert "member" in listing
    assert "fake-stored-hash" not in listing
    assert "fake-recovery-hash" not in listing
    assert "$argon2id$" not in listing

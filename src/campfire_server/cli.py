"""Command-line administration tool (``campfire-admin``).

Zero-knowledge invariants:
- ``create-owner`` mints a single-use ``grants_role="owner"`` bootstrap invite code;
  the Owner's password, Recovery Key, and PQ keypair are generated strictly client-side.
- ``reset-password`` issues a one-time hashed reset token (``source="admin"``) without
  ever setting or seeing a plaintext password.
- ``list-users`` displays only non-secret account metadata.
"""

from __future__ import annotations

import argparse
import os
import secrets
import sys
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.bootstrap import ensure_server_initialized_sync
from campfire_server.db.models import Invite, PasswordResetToken, ServerSettings, User
from campfire_server.pqc import (
    HYBRID_SIG_PRIV_LEN,
    HybridSigKeypair,
    decrypt_server_secret,
    encrypt_server_secret,
    sig_keygen,
    sig_public_from_private,
)
from campfire_server.security.tokens import (
    generate_opaque_token,
    hash_invite_code,
    hash_opaque_token,
    invite_code_prefix,
)

_SERVER_IDENTITY_PURPOSE = "server_sig_private_key"
_VALID_ROLES = ("owner", "admin", "moderator", "member")


def _load_or_create_server_pub_for_cli(cfg: Settings) -> bytes:
    """Reuse the encrypted server identity key when ``CAMPFIRE_SERVER_KEY_PATH`` is set."""
    key_path: Path | None = cfg.server_key_path
    if key_path is None:
        return sig_keygen().public_key

    if key_path.exists():
        priv_bytes = decrypt_server_secret(
            cfg.secret_key_bytes,
            _SERVER_IDENTITY_PURPOSE,
            key_path.read_bytes(),
        )
        if len(priv_bytes) != HYBRID_SIG_PRIV_LEN:
            raise RuntimeError("Corrupted server identity key length")
        return sig_public_from_private(priv_bytes)

    keypair: HybridSigKeypair = sig_keygen()
    encrypted = encrypt_server_secret(
        cfg.secret_key_bytes,
        _SERVER_IDENTITY_PURPOSE,
        keypair.private_key,
    )
    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = key_path.with_suffix(key_path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encrypted)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, key_path)
    return keypair.public_key


def _make_sync_session(database_url: str) -> tuple[object, SyncSession]:
    engine = create_engine(database_url, pool_pre_ping=True)
    return engine, SyncSession(bind=engine)


def _cmd_create_owner(args: argparse.Namespace, cfg: Settings, database_url: str) -> int:
    if args.expires_hours < 1:
        print("Error: --expires-hours must be >= 1", file=sys.stderr)
        return 2

    engine, session = _make_sync_session(database_url)
    try:
        with session:
            existing_settings = session.get(ServerSettings, 1)
            if existing_settings is None:
                server_pub = _load_or_create_server_pub_for_cli(cfg)
            else:
                server_pub = existing_settings.server_sig_public_key
            ensure_server_initialized_sync(session, cfg, server_pub)

            code = secrets.token_urlsafe(24)
            expires_at = datetime.now(UTC) + timedelta(hours=args.expires_hours)
            invite = Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                created_by=None,
                grants_role="owner",
                expires_at=expires_at,
                max_uses=1,
                use_count=0,
                revoked=False,
            )
            session.add(invite)
            session.commit()

        print("Owner bootstrap invite created (single-use, client generates password & PQ keys):")
        if args.username:
            print(f"Suggested username: {args.username.strip().lower()}")
        if args.display_name:
            print(f"Suggested display name: {args.display_name.strip()}")
        print(f"Invite code: {code}")
        print(f"Expires at: {expires_at.isoformat()}")
        return 0
    finally:
        engine.dispose()  # type: ignore[attr-defined]


def _cmd_create_invite(args: argparse.Namespace, _cfg: Settings, database_url: str) -> int:
    if args.expires_hours is not None and args.expires_hours < 1:
        print("Error: --expires-hours must be >= 1", file=sys.stderr)
        return 2
    if args.max_uses is not None and args.max_uses < 1:
        print("Error: --max-uses must be >= 1", file=sys.stderr)
        return 2

    engine, session = _make_sync_session(database_url)
    try:
        with session:
            code = secrets.token_urlsafe(24)
            expires_at = (
                datetime.now(UTC) + timedelta(hours=args.expires_hours)
                if args.expires_hours is not None
                else None
            )
            invite = Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                created_by=None,
                grants_role=args.role,
                expires_at=expires_at,
                max_uses=args.max_uses,
                use_count=0,
                revoked=False,
            )
            session.add(invite)
            session.commit()

        print(f"Invite code: {code}")
        print(f"Role: {args.role}")
        print(f"Max uses: {args.max_uses}")
        print(f"Expires at: {expires_at.isoformat() if expires_at else 'never'}")
        return 0
    finally:
        engine.dispose()  # type: ignore[attr-defined]


def _cmd_reset_password(args: argparse.Namespace, _cfg: Settings, database_url: str) -> int:
    if args.expires_hours < 1:
        print("Error: --expires-hours must be >= 1", file=sys.stderr)
        return 2

    username_lower = args.username.strip().lower()
    engine, session = _make_sync_session(database_url)
    try:
        with session:
            user = session.execute(
                select(User).where(func.lower(User.username) == username_lower)
            ).scalar_one_or_none()
            if user is None:
                print(f"Error: user '{username_lower}' not found", file=sys.stderr)
                return 1

            raw_token = generate_opaque_token(32)
            expires_at = datetime.now(UTC) + timedelta(hours=args.expires_hours)
            reset_row = PasswordResetToken(
                id=uuid4(),
                user_id=user.id,
                source="admin",
                token_hash=hash_opaque_token(raw_token),
                created_by_admin_id=None,
                expires_at=expires_at,
            )
            session.add(reset_row)
            session.commit()

        print(f"One-time admin reset token created for '{username_lower}':")
        print(f"Reset token: {raw_token}")
        print(f"Expires at: {expires_at.isoformat()}")
        return 0
    finally:
        engine.dispose()  # type: ignore[attr-defined]


def _cmd_list_users(_args: argparse.Namespace, _cfg: Settings, database_url: str) -> int:
    engine, session = _make_sync_session(database_url)
    try:
        with session:
            users = session.execute(select(User).order_by(User.created_at.asc())).scalars().all()
            if not users:
                print("No users registered.")
                return 0
            print(f"{'USERNAME':<24} {'ROLE':<12} {'STATUS':<15} {'BANNED':<8} CREATED_AT")
            for user in users:
                created = user.created_at.isoformat() if user.created_at else ""
                print(
                    f"{user.username:<24} {user.role:<12} {user.status:<15} "
                    f"{str(user.is_banned).lower():<8} {created}"
                )
        return 0
    finally:
        engine.dispose()  # type: ignore[attr-defined]


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="campfire-admin",
        description="Campfire zero-knowledge server administration CLI",
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="Override CAMPFIRE_DATABASE_URL",
    )
    subparsers = parser.add_subparsers(dest="command", required=True)

    create_owner = subparsers.add_parser(
        "create-owner",
        help="Bootstrap server defaults and mint a single-use owner invite code",
    )
    create_owner.add_argument("--username", default=None, help="Optional suggested owner username")
    create_owner.add_argument(
        "--display-name", default=None, help="Optional suggested owner display name"
    )
    create_owner.add_argument(
        "--expires-hours", type=int, default=24, help="Invite TTL in hours (default: 24)"
    )

    create_invite = subparsers.add_parser(
        "create-invite",
        help="Mint a high-entropy invite code",
    )
    create_invite.add_argument(
        "--role", choices=_VALID_ROLES, default="member", help="Granted role (default: member)"
    )
    create_invite.add_argument(
        "--max-uses", type=int, default=1, help="Maximum redemptions (default: 1)"
    )
    create_invite.add_argument(
        "--expires-hours", type=int, default=72, help="Invite TTL in hours (default: 72)"
    )

    reset_pw = subparsers.add_parser(
        "reset-password",
        help="Issue a single-use admin password reset token",
    )
    reset_pw.add_argument("--username", required=True, help="Target username (lowercased)")
    reset_pw.add_argument(
        "--expires-hours", type=int, default=24, help="Token TTL in hours (default: 24)"
    )

    subparsers.add_parser(
        "list-users",
        help="List registered users (non-secret metadata only)",
    )

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    cfg = Settings()
    database_url = args.database_url or cfg.database_url

    if args.command == "create-owner":
        return _cmd_create_owner(args, cfg, database_url)
    if args.command == "create-invite":
        return _cmd_create_invite(args, cfg, database_url)
    if args.command == "reset-password":
        return _cmd_reset_password(args, cfg, database_url)
    if args.command == "list-users":
        return _cmd_list_users(args, cfg, database_url)

    print(f"Unknown command: {args.command}", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())

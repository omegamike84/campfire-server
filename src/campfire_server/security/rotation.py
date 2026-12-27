"""Atomic rotation of ``CAMPFIRE_SECRET_KEY`` across all at-rest dependents.

Covers every server-held secret derived from ``CAMPFIRE_SECRET_KEY``:
1. ``server_key_path`` (``/data/server_identity.key.enc``, purpose ``server_sig_private_key``)
2. ``server_settings.encrypted_server_secrets`` (purpose ``server_secrets``)
3. ``moderation_logs.notes_encrypted`` (purpose ``mod_log``; opaque client-E2EE blobs
   that cannot be decrypted under ``old_key_bytes`` are preserved byte-for-byte)
4. ``users.totp_secret_enc`` (via ``security.totp.decrypt_totp_secret`` / ``encrypt_totp_secret``)
5. ``users.email_ciphertext`` and ``users.email_lookup_hmac``
   (via ``security.totp.decrypt_email`` / ``encrypt_email`` / ``compute_email_lookup_hmac``)

Non-rotatable dependents reported clearly in ``RotationSummary``:
- ``user_mfa_backup_codes``: hashed with user-scoped ``HMAC-SHA384`` keyed from
  ``CAMPFIRE_SECRET_KEY`` (one-way, cannot be re-hashed without plaintext codes).
  Rotating invalidates existing backup codes; affected users must regenerate them.
- Active HS384 JWT access tokens: signing key is derived from ``CAMPFIRE_SECRET_KEY``.
  Rotating immediately invalidates active access tokens (clients refresh cleanly
  via opaque refresh tokens stored in ``sessions``).
"""

from __future__ import annotations

import hmac
import os
import secrets
from contextlib import suppress
from dataclasses import dataclass
from pathlib import Path
from typing import Final

from sqlalchemy import create_engine, func, select
from sqlalchemy.orm import Session as SyncSession

from campfire_server.db.models import (
    AiAgentConfig,
    FederatedDomainRule,
    ModerationLog,
    ServerSettings,
    User,
    UserMfaBackupCode,
)
from campfire_server.pqc import (
    HYBRID_SIG_PRIV_LEN,
    PqcDecryptionError,
    decrypt_server_secret,
    encrypt_server_secret,
)
from campfire_server.security.server_secrets import (
    AI_AGENT_API_KEY_PURPOSE,
    AI_AGENT_SOUL_MD_PURPOSE,
    NEXUS_ADMIN_CONTACT_PURPOSE,
    SERVER_SECRETS_PURPOSE,
    decrypt_mod_log_note,
    encrypt_mod_log_note,
)
from campfire_server.security.totp import (
    compute_email_lookup_hmac,
    decrypt_email,
    decrypt_totp_secret,
    encrypt_email,
    encrypt_totp_secret,
)

SERVER_IDENTITY_PURPOSE: Final[str] = "server_sig_private_key"
MIN_SECRET_KEY_BYTES: Final[int] = 32


class RotationError(RuntimeError):
    """Raised when ``CAMPFIRE_SECRET_KEY`` rotation cannot safely proceed."""


@dataclass(frozen=True, slots=True)
class RotationSummary:
    """Summary counts produced by ``rotate_server_secret_key`` (contains zero secrets)."""

    dry_run: bool
    server_key_rotated: bool
    server_settings_rotated: bool
    mod_logs_reencrypted: int
    mod_logs_skipped_opaque: int
    totp_secrets_rotated: int
    emails_rotated: int
    users_with_backup_codes: int
    backup_code_rows: int
    unused_backup_codes: int
    backup_codes_invalidated: bool
    jwt_access_tokens_invalidated: bool = True
    ai_agent_secrets_rotated: int = 0
    federated_domain_rules_rotated: int = 0
    nexus_admin_contact_rotated: bool = False


def parse_secret_key_hex(raw_hex: str, *, label: str) -> bytes:
    """Decode and validate a hex-encoded ``CAMPFIRE_SECRET_KEY`` (>= 32 bytes)."""
    cleaned = raw_hex.strip()
    if not cleaned:
        raise RotationError(f"{label} is empty or not set")
    try:
        key_bytes = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise RotationError(f"{label} must be valid hex (>= {MIN_SECRET_KEY_BYTES} bytes)") from exc
    if len(key_bytes) < MIN_SECRET_KEY_BYTES:
        raise RotationError(
            f"{label} must decode to at least {MIN_SECRET_KEY_BYTES} bytes (got {len(key_bytes)})"
        )
    return key_bytes


def _write_temp_file_0600(target_path: Path, data: bytes) -> Path:
    """Write ``data`` to a unique sibling temp file with mode ``0o600`` and ``fsync``."""
    target_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target_path.with_name(f".{target_path.name}.rot.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return tmp_path


def _fsync_dir_best_effort(directory: Path) -> None:
    if not hasattr(os, "O_DIRECTORY"):
        return
    with suppress(OSError):
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def _normalize_sync_database_url(database_url: str) -> str:
    if database_url.startswith("sqlite+aiosqlite://"):
        return "sqlite://" + database_url.removeprefix("sqlite+aiosqlite://")
    return database_url


def rotate_server_secret_key(
    *,
    old_key_bytes: bytes,
    new_key_bytes: bytes,
    database_url: str,
    server_key_path: Path | None = None,
    dry_run: bool = False,
    allow_missing_server_key: bool = False,
) -> RotationSummary:
    """Atomically re-encrypt all ``CAMPFIRE_SECRET_KEY`` at-rest dependents.

    If any decrypt check fails (``server_key_path``, ``ServerSettings.encrypted_server_secrets``,
    ``User.totp_secret_enc``, or ``User.email_ciphertext``) or the DB commit fails,
    no database changes are committed and ``server_key_path`` is left untouched.
    """
    if len(old_key_bytes) < MIN_SECRET_KEY_BYTES:
        raise RotationError(
            f"old_key_bytes must be at least {MIN_SECRET_KEY_BYTES} bytes "
            f"(got {len(old_key_bytes)})"
        )
    if len(new_key_bytes) < MIN_SECRET_KEY_BYTES:
        raise RotationError(
            f"new_key_bytes must be at least {MIN_SECRET_KEY_BYTES} bytes "
            f"(got {len(new_key_bytes)})"
        )
    if hmac.compare_digest(old_key_bytes, new_key_bytes):
        raise RotationError("New CAMPFIRE_SECRET_KEY must differ from old CAMPFIRE_SECRET_KEY")

    # 1. Validate and prepare server identity key file (if configured).
    server_key_rotated = False
    new_server_key_blob: bytes | None = None
    if server_key_path is not None:
        if not server_key_path.exists():
            if not allow_missing_server_key:
                raise RotationError(
                    f"Server identity key not found at '{server_key_path}'. "
                    "Verify --server-key-path / CAMPFIRE_SERVER_KEY_PATH or pass "
                    "allow_missing_server_key=True."
                )
        else:
            try:
                old_priv = decrypt_server_secret(
                    old_key_bytes,
                    SERVER_IDENTITY_PURPOSE,
                    server_key_path.read_bytes(),
                )
            except (PqcDecryptionError, ValueError) as exc:
                raise RotationError(
                    f"Failed to decrypt server identity key at '{server_key_path}' with old key"
                ) from exc
            if len(old_priv) != HYBRID_SIG_PRIV_LEN:
                raise RotationError(
                    f"Corrupted server identity key length ({len(old_priv)} bytes, "
                    f"expected {HYBRID_SIG_PRIV_LEN})"
                )
            new_server_key_blob = encrypt_server_secret(
                new_key_bytes,
                SERVER_IDENTITY_PURPOSE,
                old_priv,
            )
            server_key_rotated = True

    sync_url = _normalize_sync_database_url(database_url)
    engine = create_engine(sync_url, pool_pre_ping=True)
    tmp_key_path: Path | None = None

    server_settings_rotated = False
    mod_logs_reencrypted = 0
    mod_logs_skipped_opaque = 0
    totp_secrets_rotated = 0
    emails_rotated = 0
    ai_agent_secrets_rotated = 0
    federated_domain_rules_rotated = 0
    nexus_admin_contact_rotated = False

    try:
        with SyncSession(bind=engine) as session:
            # 2. ServerSettings.encrypted_server_secrets & nexus_admin_contact_enc
            settings_row = session.get(ServerSettings, 1)
            if settings_row is not None and settings_row.encrypted_server_secrets:
                try:
                    raw_secrets = decrypt_server_secret(
                        old_key_bytes,
                        SERVER_SECRETS_PURPOSE,
                        settings_row.encrypted_server_secrets,
                    )
                except (PqcDecryptionError, ValueError) as exc:
                    raise RotationError(
                        "Failed to decrypt server_settings.encrypted_server_secrets with old key"
                    ) from exc
                settings_row.encrypted_server_secrets = encrypt_server_secret(
                    new_key_bytes,
                    SERVER_SECRETS_PURPOSE,
                    raw_secrets,
                )
                server_settings_rotated = True
            if settings_row is not None and settings_row.nexus_admin_contact_enc:
                try:
                    raw_contact = decrypt_server_secret(
                        old_key_bytes,
                        NEXUS_ADMIN_CONTACT_PURPOSE,
                        settings_row.nexus_admin_contact_enc,
                    )
                except (PqcDecryptionError, ValueError) as exc:
                    raise RotationError(
                        "Failed to decrypt server_settings.nexus_admin_contact_enc with old key"
                    ) from exc
                settings_row.nexus_admin_contact_enc = encrypt_server_secret(
                    new_key_bytes,
                    NEXUS_ADMIN_CONTACT_PURPOSE,
                    raw_contact,
                )
                nexus_admin_contact_rotated = True

            # 3. ModerationLog.notes_encrypted (skip opaque client-E2EE blobs byte-for-byte)
            mod_rows = (
                session.execute(
                    select(ModerationLog).where(ModerationLog.notes_encrypted.is_not(None))
                )
                .scalars()
                .all()
            )
            for row in mod_rows:
                note_text, is_opaque = decrypt_mod_log_note(old_key_bytes, row.notes_encrypted)
                if is_opaque:
                    mod_logs_skipped_opaque += 1
                    continue
                if note_text is None:
                    continue
                row.notes_encrypted = encrypt_mod_log_note(new_key_bytes, note_text)
                mod_logs_reencrypted += 1

            # 4 & 5. User.totp_secret_enc, User.email_ciphertext + User.email_lookup_hmac
            users = (
                session.execute(
                    select(User).where(
                        User.totp_secret_enc.is_not(None)
                        | User.email_ciphertext.is_not(None)
                        | User.email_lookup_hmac.is_not(None)
                    )
                )
                .scalars()
                .all()
            )
            for user in users:
                if user.totp_secret_enc is not None:
                    try:
                        secret_b32 = decrypt_totp_secret(
                            old_key_bytes,
                            user.id,
                            user.totp_secret_enc,
                        )
                    except (PqcDecryptionError, UnicodeDecodeError, ValueError) as exc:
                        raise RotationError(
                            f"Failed to decrypt totp_secret_enc for user '{user.id}' with old key"
                        ) from exc
                    user.totp_secret_enc = encrypt_totp_secret(
                        new_key_bytes,
                        user.id,
                        secret_b32,
                    )
                    totp_secrets_rotated += 1

                if user.email_ciphertext is not None:
                    try:
                        email = decrypt_email(
                            old_key_bytes,
                            user.id,
                            user.email_ciphertext,
                        )
                    except (PqcDecryptionError, UnicodeDecodeError, ValueError) as exc:
                        raise RotationError(
                            f"Failed to decrypt email_ciphertext for user '{user.id}' with old key"
                        ) from exc
                    user.email_ciphertext = encrypt_email(
                        new_key_bytes,
                        user.id,
                        email,
                    )
                    user.email_lookup_hmac = compute_email_lookup_hmac(new_key_bytes, email)
                    emails_rotated += 1
                elif user.email_lookup_hmac is not None:
                    raise RotationError(
                        f"User '{user.id}' has email_lookup_hmac without email_ciphertext; "
                        "cannot re-key blind index"
                    )

            # 5b. AiAgentConfig.api_key_enc & soul_md_enc
            ai_rows = (
                session.execute(
                    select(AiAgentConfig).where(
                        AiAgentConfig.api_key_enc.is_not(None)
                        | AiAgentConfig.soul_md_enc.is_not(None)
                    )
                )
                .scalars()
                .all()
            )
            for ai_row in ai_rows:
                if ai_row.api_key_enc is not None:
                    try:
                        raw_api_key = decrypt_server_secret(
                            old_key_bytes,
                            AI_AGENT_API_KEY_PURPOSE,
                            ai_row.api_key_enc,
                        )
                    except (PqcDecryptionError, ValueError) as exc:
                        raise RotationError(
                            f"Failed to decrypt ai_agent_configs.api_key_enc for bot "
                            f"'{ai_row.bot_user_id}' with old key"
                        ) from exc
                    ai_row.api_key_enc = encrypt_server_secret(
                        new_key_bytes,
                        AI_AGENT_API_KEY_PURPOSE,
                        raw_api_key,
                    )
                    ai_agent_secrets_rotated += 1
                if ai_row.soul_md_enc is not None:
                    try:
                        raw_soul = decrypt_server_secret(
                            old_key_bytes,
                            AI_AGENT_SOUL_MD_PURPOSE,
                            ai_row.soul_md_enc,
                        )
                    except (PqcDecryptionError, ValueError) as exc:
                        raise RotationError(
                            f"Failed to decrypt ai_agent_configs.soul_md_enc for bot "
                            f"'{ai_row.bot_user_id}' with old key"
                        ) from exc
                    ai_row.soul_md_enc = encrypt_server_secret(
                        new_key_bytes,
                        AI_AGENT_SOUL_MD_PURPOSE,
                        raw_soul,
                    )
                    ai_agent_secrets_rotated += 1

            # 5c. FederatedDomainRule.reason_encrypted (uses mod_log subkey)
            fed_rule_rows = (
                session.execute(
                    select(FederatedDomainRule).where(
                        FederatedDomainRule.reason_encrypted.is_not(None)
                    )
                )
                .scalars()
                .all()
            )
            for fed_rule in fed_rule_rows:
                note_text, is_opaque = decrypt_mod_log_note(
                    old_key_bytes, fed_rule.reason_encrypted
                )
                if is_opaque or note_text is None:
                    continue
                fed_rule.reason_encrypted = encrypt_mod_log_note(new_key_bytes, note_text)
                federated_domain_rules_rotated += 1

            # 6. Inspect UserMfaBackupCode counts (HMAC-SHA384 keyed by CAMPFIRE_SECRET_KEY)
            users_with_backup_codes = int(
                session.execute(
                    select(func.count(func.distinct(UserMfaBackupCode.user_id)))
                ).scalar_one()
                or 0
            )
            backup_code_rows = int(
                session.execute(select(func.count(UserMfaBackupCode.id))).scalar_one() or 0
            )
            unused_backup_codes = int(
                session.execute(
                    select(func.count(UserMfaBackupCode.id)).where(
                        UserMfaBackupCode.used_at.is_(None)
                    )
                ).scalar_one()
                or 0
            )

            if dry_run:
                session.rollback()
            else:
                # Flush DB updates first to catch schema/constraint errors before touching disk.
                session.flush()
                if server_key_rotated and server_key_path is not None:
                    assert new_server_key_blob is not None
                    tmp_key_path = _write_temp_file_0600(server_key_path, new_server_key_blob)
                try:
                    session.commit()
                except Exception:
                    session.rollback()
                    if tmp_key_path is not None:
                        tmp_key_path.unlink(missing_ok=True)
                        tmp_key_path = None
                    raise

                if tmp_key_path is not None and server_key_path is not None:
                    try:
                        os.replace(tmp_key_path, server_key_path)
                        _fsync_dir_best_effort(server_key_path.parent)
                        tmp_key_path = None
                    except Exception as exc:
                        preserved_path = tmp_key_path
                        tmp_key_path = None
                        raise RotationError(
                            f"Database commit succeeded, but failed to atomically replace "
                            f"'{server_key_path}'. New encrypted key preserved at "
                            f"'{preserved_path}'."
                        ) from exc
    finally:
        if tmp_key_path is not None:
            tmp_key_path.unlink(missing_ok=True)
        engine.dispose()

    return RotationSummary(
        dry_run=dry_run,
        server_key_rotated=server_key_rotated,
        server_settings_rotated=server_settings_rotated,
        mod_logs_reencrypted=mod_logs_reencrypted,
        mod_logs_skipped_opaque=mod_logs_skipped_opaque,
        totp_secrets_rotated=totp_secrets_rotated,
        emails_rotated=emails_rotated,
        users_with_backup_codes=users_with_backup_codes,
        backup_code_rows=backup_code_rows,
        unused_backup_codes=unused_backup_codes,
        backup_codes_invalidated=backup_code_rows > 0,
        jwt_access_tokens_invalidated=True,
        ai_agent_secrets_rotated=ai_agent_secrets_rotated,
        federated_domain_rules_rotated=federated_domain_rules_rotated,
        nexus_admin_contact_rotated=nexus_admin_contact_rotated,
    )

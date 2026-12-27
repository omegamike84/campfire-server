"""Phase 5 Workstream 3 tests: Docker hardening, secret rotation & offline PQ backups."""

from __future__ import annotations

import hashlib
import io
import json
import os
import secrets
import shutil
import sqlite3
import stat
import struct
import subprocess
import tarfile
from datetime import UTC, datetime
from pathlib import Path
from unittest.mock import patch
from uuid import uuid4

import pytest
from sqlalchemy import create_engine
from sqlalchemy.orm import Session as SyncSession

from campfire_server.cli import main as cli_main
from campfire_server.db import Base, ModerationLog, ServerSettings, User, UserMfaBackupCode
from campfire_server.pqc import (
    HYBRID_KEM_CT_LEN,
    HYBRID_KEM_PRIV_LEN,
    HYBRID_KEM_PUB_LEN,
    PqcDecryptionError,
    decrypt_server_secret,
    encrypt_server_secret,
    sig_keygen,
)
from campfire_server.security.pq_backup import (
    CFBK_HEADER_HASH_LEN,
    CFBK_MAGIC,
    CFBK_SALT_LEN,
    BackupError,
    create_pq_backup,
    encrypt_stream_to_cfbk,
    generate_backup_keypair,
    restore_pq_backup,
)
from campfire_server.security.rotation import (
    SERVER_IDENTITY_PURPOSE,
    RotationError,
    rotate_server_secret_key,
)
from campfire_server.security.server_secrets import (
    decrypt_mod_log_note,
    encrypt_mod_log_note,
    load_encrypted_server_secrets,
    save_encrypted_server_secrets,
)
from campfire_server.security.totp import (
    compute_email_lookup_hmac,
    decrypt_email,
    decrypt_totp_secret,
    encrypt_email,
    encrypt_totp_secret,
    hash_backup_code,
)

REPO_ROOT = Path(__file__).resolve().parent.parent


def _seed_rotation_fixture(tmp_path: Path, old_key: bytes) -> dict[str, object]:
    db_path = tmp_path / "rotation_test.db"
    db_url = f"sqlite:///{db_path}"
    server_key_path = tmp_path / "server_identity.key.enc"

    sig_kp = sig_keygen()
    server_key_enc = encrypt_server_secret(old_key, SERVER_IDENTITY_PURPOSE, sig_kp.private_key)
    server_key_path.write_bytes(server_key_enc)
    os.chmod(server_key_path, 0o600)

    user_id = uuid4()
    totp_b32 = "JBSWY3DPEHPK3PXP"
    email = "alice@example.com"
    settings_payload = {"smtp_host": "mail.example.com", "smtp_password": "super-secret-smtp-pw"}
    mod_note_text = json.dumps({"event": "role_change", "by": "owner"}, sort_keys=True)
    opaque_e2ee_blob = b"CLIENT-E2EE-OPAQUE-BLOB-\x00\x01\x02\xff" + secrets.token_bytes(32)

    engine = create_engine(db_url)
    Base.metadata.create_all(engine)
    try:
        with SyncSession(bind=engine) as s:
            s.add(
                ServerSettings(
                    id=1,
                    community_name="Campfire Test",
                    server_sig_public_key=sig_kp.public_key,
                    encrypted_server_secrets=save_encrypted_server_secrets(
                        old_key, settings_payload
                    ),
                )
            )
            s.add(
                User(
                    id=user_id,
                    username="alice",
                    home_domain="campfire.local",
                    auth_salt=b"0123456789abcdef",
                    password_hash="$argon2id$test-hash",
                    recovery_salt=b"fedcba9876543210",
                    recovery_auth_hash="$argon2id$test-rec-hash",
                    display_name="Alice",
                    role="admin",
                    status="active",
                    mfa_enabled=True,
                    totp_secret_enc=encrypt_totp_secret(old_key, user_id, totp_b32),
                    email_ciphertext=encrypt_email(old_key, user_id, email),
                    email_lookup_hmac=compute_email_lookup_hmac(old_key, email),
                    created_at=datetime.now(UTC),
                )
            )
            s.add(
                UserMfaBackupCode(
                    id=uuid4(),
                    user_id=user_id,
                    code_hash=hash_backup_code(old_key, user_id, "ABCD-EFGH"),
                    used_at=None,
                )
            )
            s.add(
                UserMfaBackupCode(
                    id=uuid4(),
                    user_id=user_id,
                    code_hash=hash_backup_code(old_key, user_id, "JKLM-NPQR"),
                    used_at=datetime.now(UTC),
                )
            )
            s.add(
                ModerationLog(
                    id=uuid4(),
                    action="role_change",
                    actor_id=user_id,
                    target_user_id=user_id,
                    notes_encrypted=encrypt_mod_log_note(old_key, mod_note_text),
                )
            )
            s.add(
                ModerationLog(
                    id=uuid4(),
                    action="kick",
                    actor_id=user_id,
                    target_user_id=user_id,
                    notes_encrypted=opaque_e2ee_blob,
                )
            )
            s.commit()
    finally:
        engine.dispose()

    return {
        "db_url": db_url,
        "server_key_path": server_key_path,
        "sig_priv": sig_kp.private_key,
        "sig_pub": sig_kp.public_key,
        "orig_server_key_enc": server_key_enc,
        "user_id": user_id,
        "totp_b32": totp_b32,
        "email": email,
        "settings_payload": settings_payload,
        "mod_note_text": mod_note_text,
        "opaque_e2ee_blob": opaque_e2ee_blob,
    }


def test_rotate_secret_key_dry_run_real_and_rollback(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
) -> None:
    old_key = secrets.token_bytes(32)
    new_key = secrets.token_bytes(32)
    wrong_key = secrets.token_bytes(32)
    fx = _seed_rotation_fixture(tmp_path, old_key)
    db_url = str(fx["db_url"])
    key_path: Path = fx["server_key_path"]  # type: ignore[assignment]

    # 1. Reject identical and short keys
    with pytest.raises(RotationError):
        rotate_server_secret_key(
            old_key_bytes=old_key,
            new_key_bytes=old_key,
            database_url=db_url,
            server_key_path=key_path,
        )
    with pytest.raises(RotationError):
        rotate_server_secret_key(
            old_key_bytes=b"short",
            new_key_bytes=new_key,
            database_url=db_url,
            server_key_path=key_path,
        )

    # 2. Wrong old key fails loudly & leaves disk key untouched
    monkeypatch.setenv("TEST_OLD_CF_KEY", wrong_key.hex())
    monkeypatch.setenv("TEST_NEW_CF_KEY", new_key.hex())
    rc_bad = cli_main(
        [
            "--database-url",
            db_url,
            "rotate-secret-key",
            "--old-key-env",
            "TEST_OLD_CF_KEY",
            "--new-key-env",
            "TEST_NEW_CF_KEY",
            "--server-key-path",
            str(key_path),
        ]
    )
    assert rc_bad == 1
    assert key_path.read_bytes() == fx["orig_server_key_enc"]
    capsys.readouterr()

    # 3. DB commit failure rolls back cleanly leaving disk key untouched & no temp files
    with (
        patch.object(SyncSession, "commit", side_effect=RuntimeError("simulated commit failure")),
        pytest.raises(RuntimeError, match="simulated commit failure"),
    ):
        rotate_server_secret_key(
            old_key_bytes=old_key,
            new_key_bytes=new_key,
            database_url=db_url,
            server_key_path=key_path,
        )
    assert key_path.read_bytes() == fx["orig_server_key_enc"]
    assert list(tmp_path.glob("*.rot.*.tmp")) == []

    # 4. Dry-run verifies everything without mutating disk or DB
    monkeypatch.setenv("TEST_OLD_CF_KEY", old_key.hex())
    monkeypatch.setenv("TEST_NEW_CF_KEY", new_key.hex())
    rc_dry = cli_main(
        [
            "--database-url",
            db_url,
            "rotate-secret-key",
            "--old-key-env",
            "TEST_OLD_CF_KEY",
            "--new-key-env",
            "TEST_NEW_CF_KEY",
            "--server-key-path",
            str(key_path),
            "--dry-run",
        ]
    )
    assert rc_dry == 0
    dry_out = capsys.readouterr().out
    assert "DRY RUN" in dry_out
    assert "users with MFA backup codes     : 1 (rows=2, unused=1)" in dry_out
    assert "JWT access token" in dry_out
    assert "backup codes" in dry_out.lower()
    assert key_path.read_bytes() == fx["orig_server_key_enc"]
    assert old_key.hex() not in dry_out
    assert new_key.hex() not in dry_out

    # 5. Real rotation via CLI
    rc_real = cli_main(
        [
            "--database-url",
            db_url,
            "rotate-secret-key",
            "--old-key-env",
            "TEST_OLD_CF_KEY",
            "--new-key-env",
            "TEST_NEW_CF_KEY",
            "--server-key-path",
            str(key_path),
        ]
    )
    assert rc_real == 0
    real_out = capsys.readouterr().out
    assert "ROTATION COMPLETE" in real_out
    assert "moderation_logs re-encrypted    : 1" in real_out
    assert "moderation_logs skipped (E2EE)  : 1" in real_out
    assert "totp_secret_enc rotated         : 1" in real_out
    assert "email_ciphertext + hmac rotated : 1" in real_out

    # Disk key checks: mode 0600, decrypts under new, fails under old, preserves raw privkey
    assert stat.S_IMODE(key_path.stat().st_mode) == 0o600
    new_key_blob = key_path.read_bytes()
    assert new_key_blob != fx["orig_server_key_enc"]
    assert decrypt_server_secret(new_key, SERVER_IDENTITY_PURPOSE, new_key_blob) == fx["sig_priv"]
    with pytest.raises(PqcDecryptionError):
        decrypt_server_secret(old_key, SERVER_IDENTITY_PURPOSE, new_key_blob)

    # DB checks
    engine = create_engine(db_url)
    try:
        with SyncSession(bind=engine) as s:
            settings_row = s.get(ServerSettings, 1)
            assert settings_row is not None
            assert (
                load_encrypted_server_secrets(new_key, settings_row.encrypted_server_secrets)
                == fx["settings_payload"]
            )
            with pytest.raises(PqcDecryptionError):
                load_encrypted_server_secrets(old_key, settings_row.encrypted_server_secrets)

            user = s.get(User, fx["user_id"])
            assert user is not None
            assert user.totp_secret_enc is not None
            assert decrypt_totp_secret(new_key, user.id, user.totp_secret_enc) == fx["totp_b32"]
            with pytest.raises(PqcDecryptionError):
                decrypt_totp_secret(old_key, user.id, user.totp_secret_enc)

            assert user.email_ciphertext is not None
            assert decrypt_email(new_key, user.id, user.email_ciphertext) == fx["email"]
            with pytest.raises(PqcDecryptionError):
                decrypt_email(old_key, user.id, user.email_ciphertext)
            assert user.email_lookup_hmac == compute_email_lookup_hmac(
                new_key,
                str(fx["email"]),
            )
            assert user.email_lookup_hmac != compute_email_lookup_hmac(
                old_key,
                str(fx["email"]),
            )

            mod_rows = s.query(ModerationLog).all()
            by_action = {r.action: r.notes_encrypted for r in mod_rows}
            note_new, is_opaque_new = decrypt_mod_log_note(new_key, by_action["role_change"])
            assert not is_opaque_new
            assert note_new == fx["mod_note_text"]
            _, is_opaque_old = decrypt_mod_log_note(old_key, by_action["role_change"])
            assert is_opaque_old

            # Opaque client-E2EE blob MUST be untouched byte-for-byte
            assert by_action["kick"] == fx["opaque_e2ee_blob"]
    finally:
        engine.dispose()


def _parse_cfbk_chunks(data: bytes) -> tuple[bytes, list[bytes]]:
    """Split a CFBK v1 archive into (header_bytes, [raw_frame_bytes, ...])."""
    header_prefix_len = len(CFBK_MAGIC) + 4 + HYBRID_KEM_CT_LEN + CFBK_SALT_LEN + 4
    header_len = header_prefix_len + CFBK_HEADER_HASH_LEN
    header = data[:header_len]
    pos = header_len
    frames: list[bytes] = []
    while pos < len(data):
        (_is_final, ct_len) = struct.unpack(">BI", data[pos : pos + 5])
        frame_end = pos + 5 + ct_len
        frames.append(data[pos:frame_end])
        pos = frame_end
    return header, frames


def test_pq_backup_roundtrip_and_tamper_resistance(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    pub_path = tmp_path / "backup.pub"
    priv_path = tmp_path / "backup.priv"
    wrong_pub = tmp_path / "wrong.pub"
    wrong_priv = tmp_path / "wrong.priv"
    generate_backup_keypair(wrong_pub, wrong_priv)

    # CLI keygen
    rc_kg = cli_main(["backup-keygen", "--out-pub", str(pub_path), "--out-priv", str(priv_path)])
    assert rc_kg == 0
    assert stat.S_IMODE(priv_path.stat().st_mode) == 0o600
    assert len(pub_path.read_bytes()) == HYBRID_KEM_PUB_LEN
    assert len(priv_path.read_bytes()) == HYBRID_KEM_PRIV_LEN
    capsys.readouterr()

    # Create source SQLite DB, uploads (with symlink), and server_identity.key.enc
    db_sentinel = "SENTINEL_SQLITE_SECRET_VALUE_99481"
    upload_sentinel = b"SENTINEL_UPLOAD_PAYLOAD_BYTES_77312-" * 200  # > 7 KiB for multi-chunk
    server_key_bytes = b"SERVER_KEY_ENC_SENTINEL_" + secrets.token_bytes(128)

    src_db = tmp_path / "src.db"
    conn = sqlite3.connect(str(src_db))
    conn.execute("CREATE TABLE notes (id INTEGER PRIMARY KEY, body TEXT)")
    conn.execute("INSERT INTO notes (body) VALUES (?)", (db_sentinel,))
    conn.commit()
    conn.close()

    uploads_dir = tmp_path / "uploads"
    (uploads_dir / "emojis").mkdir(parents=True)
    file_a = uploads_dir / "attachment_sentinel_name.enc"
    file_b = uploads_dir / "emojis" / "campfire.enc"
    file_a.write_bytes(upload_sentinel)
    file_b.write_bytes(secrets.token_bytes(3000))

    outside_file = tmp_path / "outside_secret.txt"
    outside_file.write_text("MUST_NOT_BE_ARCHIVED")
    symlink_path = uploads_dir / "evil_link.enc"
    symlink_path.symlink_to(outside_file)

    server_key_path = tmp_path / "server_identity.key.enc"
    server_key_path.write_bytes(server_key_bytes)

    # Create backup with small chunk_size=1024 to guarantee multiple chunks for swap test
    archive_path = tmp_path / "campfire.cfbak"
    res = create_pq_backup(
        pub_key_path=pub_path,
        out_path=archive_path,
        database_url=f"sqlite:///{src_db}",
        uploads_dir=uploads_dir,
        server_key_path=server_key_path,
        chunk_size=1024,
    )
    assert res.has_db_dump is True
    assert res.has_server_key is True
    assert res.skipped_symlinks == 1
    assert res.file_count == 4  # db_dump, server_identity.key.enc, 2 regular upload files

    raw_archive = archive_path.read_bytes()
    assert raw_archive.startswith(CFBK_MAGIC)
    assert db_sentinel.encode() not in raw_archive
    assert b"SENTINEL_UPLOAD_PAYLOAD_BYTES" not in raw_archive
    assert b"attachment_sentinel_name" not in raw_archive
    assert b"SERVER_KEY_ENC_SENTINEL_" not in raw_archive
    assert b"MUST_NOT_BE_ARCHIVED" not in raw_archive

    header, frames = _parse_cfbk_chunks(raw_archive)
    assert len(frames) >= 2, "Expected multi-chunk archive for chunk-swap test"

    restore_dir = tmp_path / "restored"

    # Tamper 1: flip 1 byte in header
    bad_hdr = bytearray(raw_archive)
    bad_hdr[20] ^= 0x01
    bad_hdr_path = tmp_path / "bad_hdr.cfbak"
    bad_hdr_path.write_bytes(bytes(bad_hdr))
    with pytest.raises(BackupError):
        restore_pq_backup(
            priv_key_path=priv_path, archive_path=bad_hdr_path, target_dir=restore_dir
        )

    # Tamper 2: flip 1 byte in encrypted chunk payload
    bad_ct = bytearray(raw_archive)
    bad_ct[len(header) + 10] ^= 0x80
    bad_ct_path = tmp_path / "bad_ct.cfbak"
    bad_ct_path.write_bytes(bytes(bad_ct))
    with pytest.raises(BackupError):
        restore_pq_backup(priv_key_path=priv_path, archive_path=bad_ct_path, target_dir=restore_dir)

    # Tamper 3: truncate last chunk
    trunc_path = tmp_path / "trunc.cfbak"
    trunc_path.write_bytes(raw_archive[:-10])
    with pytest.raises(BackupError):
        restore_pq_backup(priv_key_path=priv_path, archive_path=trunc_path, target_dir=restore_dir)

    # Tamper 4: drop final chunk completely
    missing_final_path = tmp_path / "missing_final.cfbak"
    missing_final_path.write_bytes(header + b"".join(frames[:-1]))
    with pytest.raises(BackupError):
        restore_pq_backup(
            priv_key_path=priv_path, archive_path=missing_final_path, target_dir=restore_dir
        )

    # Tamper 5: swap two chunks
    swapped = list(frames)
    swapped[0], swapped[1] = swapped[1], swapped[0]
    swapped_path = tmp_path / "swapped.cfbak"
    swapped_path.write_bytes(header + b"".join(swapped))
    with pytest.raises(BackupError):
        restore_pq_backup(
            priv_key_path=priv_path, archive_path=swapped_path, target_dir=restore_dir
        )

    # Tamper 6: append trailing garbage byte
    trailing_path = tmp_path / "trailing.cfbak"
    trailing_path.write_bytes(raw_archive + b"\x00")
    with pytest.raises(BackupError):
        restore_pq_backup(
            priv_key_path=priv_path, archive_path=trailing_path, target_dir=restore_dir
        )

    # Tamper 7: wrong private key
    with pytest.raises(BackupError):
        restore_pq_backup(
            priv_key_path=wrong_priv, archive_path=archive_path, target_dir=restore_dir
        )

    # Wipe target dir and restore via CLI
    if restore_dir.exists():
        shutil.rmtree(restore_dir)
    rc_restore = cli_main(
        [
            "restore",
            "--priv-key",
            str(priv_path),
            "--in",
            str(archive_path),
            "--target-dir",
            str(restore_dir),
        ]
    )
    assert rc_restore == 0

    # Verify restored DB, uploads, server key match byte-for-byte, and symlink absent
    assert (restore_dir / "server_identity.key.enc").read_bytes() == server_key_bytes
    assert (
        restore_dir / "uploads" / "attachment_sentinel_name.enc"
    ).read_bytes() == upload_sentinel
    assert (restore_dir / "uploads" / "emojis" / "campfire.enc").read_bytes() == file_b.read_bytes()
    assert not (restore_dir / "uploads" / "evil_link.enc").exists()

    rconn = sqlite3.connect(str(restore_dir / "db_dump"))
    try:
        rows = rconn.execute("SELECT body FROM notes").fetchall()
        assert rows == [(db_sentinel,)]
    finally:
        rconn.close()


def _encrypt_custom_tar(pub_bytes: bytes, archive_path: Path, build_tar_fn) -> None:
    buf = io.BytesIO()
    with tarfile.open(fileobj=buf, mode="w:gz") as tar:
        build_tar_fn(tar)
    buf.seek(0)
    encrypt_stream_to_cfbk(pub_bytes, buf, archive_path)


def test_restore_rejects_malicious_tar_entries(tmp_path: Path) -> None:
    pub_path = tmp_path / "b.pub"
    priv_path = tmp_path / "b.priv"
    generate_backup_keypair(pub_path, priv_path)
    pub_bytes = pub_path.read_bytes()

    payload_bytes = b"owned"
    valid_manifest = json.dumps(
        {
            "schema_version": 1,
            "created_at": datetime.now(UTC).isoformat(),
            "server_version": "1.0.0",
            "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
            "files": {
                "good.txt": {
                    "size": len(payload_bytes),
                    "sha384": hashlib.sha384(payload_bytes).hexdigest(),
                }
            },
        }
    ).encode("utf-8")

    def _add_bytes(tar: tarfile.TarFile, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    # 1. Path traversal (..)
    arc_trav = tmp_path / "trav.cfbak"
    _encrypt_custom_tar(
        pub_bytes,
        arc_trav,
        lambda t: (
            _add_bytes(t, "manifest.json", valid_manifest),
            _add_bytes(t, "../escape.txt", b"bad"),
        ),
    )
    target = tmp_path / "safe_target"
    with pytest.raises(BackupError, match="forbidden path segment|escapes"):
        restore_pq_backup(priv_key_path=priv_path, archive_path=arc_trav, target_dir=target)
    assert not (tmp_path / "escape.txt").exists()

    # 2. Absolute path
    arc_abs = tmp_path / "abs.cfbak"
    _encrypt_custom_tar(
        pub_bytes,
        arc_abs,
        lambda t: (
            _add_bytes(t, "manifest.json", valid_manifest),
            _add_bytes(t, "/etc/evil.txt", b"bad"),
        ),
    )
    with pytest.raises(BackupError, match="absolute path"):
        restore_pq_backup(priv_key_path=priv_path, archive_path=arc_abs, target_dir=target)

    # 3. Symlink entry
    arc_sym = tmp_path / "sym.cfbak"

    def _build_sym(t: tarfile.TarFile) -> None:
        _add_bytes(t, "manifest.json", valid_manifest)
        sym = tarfile.TarInfo(name="uploads/link")
        sym.type = tarfile.SYMTYPE
        sym.linkname = "/etc/passwd"
        t.addfile(sym)

    _encrypt_custom_tar(pub_bytes, arc_sym, _build_sym)
    with pytest.raises(BackupError, match="forbidden link"):
        restore_pq_backup(priv_key_path=priv_path, archive_path=arc_sym, target_dir=target)

    # 4. Manifest SHA-384 digest mismatch
    arc_badhash = tmp_path / "badhash.cfbak"
    _encrypt_custom_tar(
        pub_bytes,
        arc_badhash,
        lambda t: (
            _add_bytes(t, "manifest.json", valid_manifest),
            _add_bytes(t, "good.txt", b"TAMPR"),
        ),
    )
    with pytest.raises(BackupError, match="SHA-384 digest mismatch"):
        restore_pq_backup(priv_key_path=priv_path, archive_path=arc_badhash, target_dir=target)


def test_docker_compose_hardening_and_ip_script_offline() -> None:
    compose_path = REPO_ROOT / "docker-compose.yml"
    compose_text = compose_path.read_text(encoding="utf-8")
    assert compose_text.count("no-new-privileges:true") == 5
    assert "read_only: true" in compose_text
    assert "- /tmp:noexec,nosuid,nodev" in compose_text  # noqa: S108
    assert "HOME: /tmp" in compose_text  # noqa: S108

    # Validate via docker compose if available in environment
    docker_bin = shutil.which("docker")
    if docker_bin is not None:
        env = os.environ.copy()
        env.setdefault("CAMPFIRE_DOMAIN", "campfire.example.test")
        env.setdefault("POSTGRES_PASSWORD", "test-pg-pass")
        env.setdefault("CAMPFIRE_SECRET_KEY", "ab" * 32)
        env.setdefault("CAMPFIRE_LIVEKIT_API_KEY", "lktestkey")
        env.setdefault("CAMPFIRE_LIVEKIT_API_SECRET", "lktestsecret-1234567890")
        proc = subprocess.run(  # noqa: S603
            [docker_bin, "compose", "-f", str(compose_path), "config", "-q"],
            env=env,
            capture_output=True,
            text=True,
            check=False,
        )
        assert proc.returncode == 0, f"docker compose config failed: {proc.stderr}"

    # Verify detect_external_ip.sh exits 0 cleanly in offline mode without mutating files
    script_path = REPO_ROOT / "scripts" / "detect_external_ip.sh"
    bash_bin = shutil.which("bash")
    assert bash_bin is not None
    env = os.environ.copy()
    env["CAMPFIRE_OFFLINE"] = "1"
    ip_proc = subprocess.run(  # noqa: S603
        [bash_bin, str(script_path)],
        env=env,
        capture_output=True,
        text=True,
        check=False,
    )
    assert ip_proc.returncode == 0, ip_proc.stderr
    assert "Campfire Network Address Detection" in ip_proc.stdout
    assert "livekit.yaml" in ip_proc.stdout


def test_rotation_missing_key_and_preserve_tmp_on_replace_failure(tmp_path: Path) -> None:
    old_key = secrets.token_bytes(32)
    new_key = secrets.token_bytes(32)
    fx = _seed_rotation_fixture(tmp_path, old_key)
    db_url = str(fx["db_url"])
    key_path: Path = fx["server_key_path"]  # type: ignore[assignment]

    # 1. Explicit missing server_key_path must raise RotationError loudly
    missing_key_path = tmp_path / "does_not_exist.key.enc"
    with pytest.raises(RotationError, match="Server identity key not found"):
        rotate_server_secret_key(
            old_key_bytes=old_key,
            new_key_bytes=new_key,
            database_url=db_url,
            server_key_path=missing_key_path,
        )

    # 2. If os.replace fails after DB commit, tmp_key_path MUST be preserved (mode 0600,
    #    decryptable under new_key) instead of being deleted by finally.
    with (
        patch("campfire_server.security.rotation.os.replace", side_effect=OSError("EXDEV")),
        pytest.raises(RotationError, match="preserved at"),
    ):
        rotate_server_secret_key(
            old_key_bytes=old_key,
            new_key_bytes=new_key,
            database_url=db_url,
            server_key_path=key_path,
        )

    leftovers = list(tmp_path.glob("*.rot.*.tmp"))
    assert len(leftovers) == 1, f"Expected preserved rotated key temp file, got {leftovers}"
    preserved = leftovers[0]
    assert stat.S_IMODE(preserved.stat().st_mode) == 0o600
    assert (
        decrypt_server_secret(new_key, SERVER_IDENTITY_PURPOSE, preserved.read_bytes())
        == fx["sig_priv"]
    )
    assert key_path.read_bytes() == fx["orig_server_key_enc"]


def test_restore_size_bounds_and_target_file_rejection(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    pub_path = tmp_path / "b.pub"
    priv_path = tmp_path / "b.priv"
    generate_backup_keypair(pub_path, priv_path)
    pub_bytes = pub_path.read_bytes()

    payload_bytes = b"0123456789" * 4  # 40 bytes
    good_manifest = json.dumps(
        {
            "schema_version": 1,
            "created_at": datetime.now(UTC).isoformat(),
            "server_version": "1.0.0",
            "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
            "files": {
                "data.bin": {
                    "size": len(payload_bytes),
                    "sha384": hashlib.sha384(payload_bytes).hexdigest(),
                }
            },
        }
    ).encode("utf-8")

    mismatch_manifest = json.dumps(
        {
            "schema_version": 1,
            "created_at": datetime.now(UTC).isoformat(),
            "server_version": "1.0.0",
            "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
            "files": {
                "data.bin": {
                    "size": 5,  # Smaller than tar member size (40)
                    "sha384": hashlib.sha384(payload_bytes[:5]).hexdigest(),
                }
            },
        }
    ).encode("utf-8")

    def _add(tar: tarfile.TarFile, name: str, data: bytes) -> None:
        info = tarfile.TarInfo(name=name)
        info.size = len(data)
        tar.addfile(info, io.BytesIO(data))

    arc_good = tmp_path / "good.cfbak"
    _encrypt_custom_tar(
        pub_bytes,
        arc_good,
        lambda t: (_add(t, "manifest.json", good_manifest), _add(t, "data.bin", payload_bytes)),
    )

    arc_mismatch = tmp_path / "mismatch.cfbak"
    _encrypt_custom_tar(
        pub_bytes,
        arc_mismatch,
        lambda t: (_add(t, "manifest.json", mismatch_manifest), _add(t, "data.bin", payload_bytes)),
    )

    # 1. Existing regular file as target_dir raises BackupError (not raw FileExistsError)
    file_target = tmp_path / "not_a_dir"
    file_target.write_text("blocker")
    with pytest.raises(BackupError, match="not a directory"):
        restore_pq_backup(priv_key_path=priv_path, archive_path=arc_good, target_dir=file_target)

    # 2. Manifest size smaller than tar member size is rejected BEFORE writing file
    safe_target = tmp_path / "safe_out"
    with pytest.raises(BackupError, match="manifest expects 5, tar entry has 40"):
        restore_pq_backup(
            priv_key_path=priv_path, archive_path=arc_mismatch, target_dir=safe_target
        )
    assert not (safe_target / "data.bin").exists()

    # 3. Decrypted payload exceeding MAX_ENCRYPTED_PAYLOAD_BYTES aborts mid-stream
    monkeypatch.setattr(
        "campfire_server.security.pq_backup.MAX_ENCRYPTED_PAYLOAD_BYTES",
        10,
    )
    with pytest.raises(BackupError, match="exceeds maximum allowed size"):
        restore_pq_backup(priv_key_path=priv_path, archive_path=arc_good, target_dir=safe_target)

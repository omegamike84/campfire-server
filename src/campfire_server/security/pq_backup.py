"""Offline Hybrid ``X25519 + ML-KEM-768`` encrypted backup & restore (``CFBK`` v1).

Container wire format (``CFBK`` v1):
- Header:
    magic        : ``b"CFBK\\x01\\x00"`` (6 bytes)
    kem_ct_len   : uint32 BE (must equal ``HYBRID_KEM_CT_LEN`` = 1120)
    kem_ct       : 1120 bytes (X25519 ephemeral pub || ML-KEM-768 ciphertext)
    salt         : 32 random bytes
    chunk_size   : uint32 BE (default 1 MiB)
    header_hash  : 48 bytes ``SHA-384(header_prefix)``
  where ``header_prefix = magic || be32(kem_ct_len) || kem_ct || salt || be32(chunk_size)``.
- Key derivation:
    ``DEK = HKDF-SHA384(ikm=shared_secret, salt=salt,
                        info=b"campfire-pq-backup-v1|" + header_prefix, length=32)``
- Chunks (streaming ``AES-256-GCM``):
    frame = ``be8(is_final) || be32(len(ct)) || ct``
    nonce = ``be64(chunk_index) || b"\\x00\\x00\\x00\\x00"``  (unique per fresh DEK)
    aad   = ``header_prefix || be64(chunk_index) || be8(is_final)``

Because the final chunk carries ``is_final = 1`` inside the AEAD AAD and the reader
rejects both missing ``is_final`` and any trailing bytes after ``is_final``,
tampering, reordering, duplication, truncation, and trailing-garbage injection are
all cryptographically rejected.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import shutil
import sqlite3
import stat
import struct
import subprocess
import sys
import tarfile
import tempfile
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path, PurePosixPath
from typing import BinaryIO, Final
from urllib.parse import unquote, urlparse

from campfire_server import __version__
from campfire_server.pqc import (
    AES256GCM_TAG_LEN,
    HYBRID_KEM_CT_LEN,
    HYBRID_KEM_PRIV_LEN,
    HYBRID_KEM_PUB_LEN,
    PQC_SUITE_VERSION,
    PqcDecryptionError,
    aead_decrypt,
    aead_encrypt,
    hkdf_sha384,
    kem_decapsulate,
    kem_encapsulate,
    kem_keygen,
    kem_public_from_private,
)

CFBK_MAGIC: Final[bytes] = b"CFBK\x01\x00"
CFBK_SCHEMA_VERSION: Final[int] = 1
CFBK_SALT_LEN: Final[int] = 32
CFBK_HEADER_HASH_LEN: Final[int] = 48
DEFAULT_CHUNK_SIZE: Final[int] = 1024 * 1024  # 1 MiB
MIN_CHUNK_SIZE: Final[int] = 1024
MAX_CHUNK_SIZE: Final[int] = 64 * 1024 * 1024
CFBK_KEY_INFO_PREFIX: Final[bytes] = b"campfire-pq-backup-v1|"
MANIFEST_NAME: Final[str] = "manifest.json"
_MAX_MANIFEST_BYTES: Final[int] = 16 * 1024 * 1024
MAX_FILE_BYTES: Final[int] = 8 * 1024 * 1024 * 1024  # 8 GiB per file
MAX_BACKUP_FILES: Final[int] = 100_000
MAX_TOTAL_RESTORE_BYTES: Final[int] = 16 * 1024 * 1024 * 1024  # 16 GiB total
MAX_ENCRYPTED_PAYLOAD_BYTES: Final[int] = MAX_TOTAL_RESTORE_BYTES
_COPY_BUF_SIZE: Final[int] = 256 * 1024


class BackupError(RuntimeError):
    """Raised on PQ backup creation, verification, or restore failure."""


@dataclass(frozen=True, slots=True)
class BackupResult:
    """Metadata returned by ``create_pq_backup`` (contains zero secrets)."""

    archive_path: Path
    archive_bytes: int
    file_count: int
    skipped_symlinks: int
    has_db_dump: bool
    has_server_key: bool
    manifest_sha384: str


@dataclass(frozen=True, slots=True)
class RestoreResult:
    """Metadata returned by ``restore_pq_backup`` (contains zero secrets)."""

    target_dir: Path
    file_count: int
    total_bytes: int
    server_version: str
    pqc_suite_version: str
    created_at: str


def _atomic_write_bytes(path: Path, data: bytes, *, mode: int) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = path.with_name(f".{path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(tmp_path, mode)
        os.replace(tmp_path, path)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise


def _read_exact(stream: BinaryIO, n: int) -> bytes:
    buf = bytearray()
    while len(buf) < n:
        chunk = stream.read(n - len(buf))
        if not chunk:
            raise BackupError(f"Unexpected EOF in CFBK archive (needed {n}, got {len(buf)})")
        buf.extend(chunk)
    return bytes(buf)


def _derive_backup_dek(shared_secret: bytes, salt: bytes, header_prefix: bytes) -> bytes:
    return hkdf_sha384(
        ikm=shared_secret,
        salt=salt,
        info=CFBK_KEY_INFO_PREFIX + header_prefix,
        length=32,
    )


def _chunk_nonce(chunk_index: int) -> bytes:
    return struct.pack(">Q", chunk_index) + b"\x00\x00\x00\x00"


def _chunk_aad(header_prefix: bytes, chunk_index: int, is_final: bool) -> bytes:
    return header_prefix + struct.pack(">QB", chunk_index, 1 if is_final else 0)


def _sha384_file(path: Path) -> tuple[int, str]:
    hasher = hashlib.sha384()
    total = 0
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_COPY_BUF_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    return total, hasher.hexdigest()


# ---------------------------------------------------------------------------
# Keypair generation
# ---------------------------------------------------------------------------


def generate_backup_keypair(pub_path: Path, priv_path: Path) -> tuple[Path, Path]:
    """Generate an offline Hybrid ``X25519 + ML-KEM-768`` backup keypair.

    The private key is written atomically with permissions ``0o600`` and never logged.
    """
    kp = kem_keygen()
    _atomic_write_bytes(pub_path, kp.public_key, mode=0o644)
    _atomic_write_bytes(priv_path, kp.private_key, mode=0o600)
    return pub_path, priv_path


def _load_pub_key(pub_key_path: Path) -> bytes:
    if not pub_key_path.exists():
        raise BackupError(f"Backup public key not found: '{pub_key_path}'")
    pub = pub_key_path.read_bytes()
    if len(pub) != HYBRID_KEM_PUB_LEN:
        raise BackupError(
            f"Invalid backup public key length ({len(pub)} bytes, expected {HYBRID_KEM_PUB_LEN})"
        )
    return pub


def _load_priv_key(priv_key_path: Path) -> bytes:
    if not priv_key_path.exists():
        raise BackupError(f"Backup private key not found: '{priv_key_path}'")
    mode = os.stat(priv_key_path).st_mode
    if (mode & 0o077) != 0:
        print(
            f"Warning: backup private key '{priv_key_path}' has overly permissive mode "
            f"{oct(stat.S_IMODE(mode))}; recommend chmod 600.",
            file=sys.stderr,
        )
    priv = priv_key_path.read_bytes()
    if len(priv) != HYBRID_KEM_PRIV_LEN:
        raise BackupError(
            f"Invalid backup private key length ({len(priv)} bytes, expected {HYBRID_KEM_PRIV_LEN})"
        )
    return priv


# ---------------------------------------------------------------------------
# Low-level CFBK v1 streaming encryption & decryption
# ---------------------------------------------------------------------------


def encrypt_stream_to_cfbk(
    pub_key_bytes: bytes,
    in_stream: BinaryIO,
    out_path: Path,
    *,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> None:
    """Encrypt ``in_stream`` into a ``CFBK`` v1 archive at ``out_path`` atomically."""
    if len(pub_key_bytes) != HYBRID_KEM_PUB_LEN:
        raise BackupError(
            f"Invalid backup public key length ({len(pub_key_bytes)} bytes, "
            f"expected {HYBRID_KEM_PUB_LEN})"
        )
    if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
        raise BackupError(
            f"chunk_size must be in [{MIN_CHUNK_SIZE}, {MAX_CHUNK_SIZE}], got {chunk_size}"
        )

    kem_ct, shared_secret = kem_encapsulate(pub_key_bytes)
    salt = os.urandom(CFBK_SALT_LEN)
    header_prefix = (
        CFBK_MAGIC + struct.pack(">I", len(kem_ct)) + kem_ct + salt + struct.pack(">I", chunk_size)
    )
    header_hash = hashlib.sha384(header_prefix).digest()
    dek = _derive_backup_dek(shared_secret, salt, header_prefix)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_out = out_path.with_name(f".{out_path.name}.{secrets.token_hex(6)}.tmp")
    fd = os.open(tmp_out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "wb") as out_fh:
            out_fh.write(header_prefix)
            out_fh.write(header_hash)

            chunk_index = 0
            current = in_stream.read(chunk_size)
            while True:
                nxt = in_stream.read(chunk_size)
                is_final = len(nxt) == 0
                ct = aead_encrypt(
                    dek,
                    _chunk_nonce(chunk_index),
                    current,
                    _chunk_aad(header_prefix, chunk_index, is_final),
                )
                out_fh.write(struct.pack(">BI", 1 if is_final else 0, len(ct)))
                out_fh.write(ct)
                if is_final:
                    break
                current = nxt
                chunk_index += 1

            out_fh.flush()
            os.fsync(out_fh.fileno())
        os.replace(tmp_out, out_path)
    except Exception:
        tmp_out.unlink(missing_ok=True)
        raise


def decrypt_cfbk_to_stream(
    priv_key_bytes: bytes,
    archive_path: Path,
    out_stream: BinaryIO,
    *,
    max_plaintext_bytes: int = MAX_ENCRYPTED_PAYLOAD_BYTES,
) -> None:
    """Decrypt and authenticate a ``CFBK`` v1 archive into ``out_stream``."""
    if len(priv_key_bytes) != HYBRID_KEM_PRIV_LEN:
        raise BackupError(
            f"Invalid backup private key length ({len(priv_key_bytes)} bytes, "
            f"expected {HYBRID_KEM_PRIV_LEN})"
        )
    if not archive_path.exists():
        raise BackupError(f"Backup archive not found: '{archive_path}'")

    dk_kem_pub = kem_public_from_private(priv_key_bytes)

    with archive_path.open("rb") as in_fh:
        magic = _read_exact(in_fh, len(CFBK_MAGIC))
        if magic != CFBK_MAGIC:
            raise BackupError("Invalid CFBK archive magic or version")

        (kem_ct_len,) = struct.unpack(">I", _read_exact(in_fh, 4))
        if kem_ct_len != HYBRID_KEM_CT_LEN:
            raise BackupError(
                f"Invalid CFBK KEM ciphertext length ({kem_ct_len}, expected {HYBRID_KEM_CT_LEN})"
            )

        kem_ct = _read_exact(in_fh, kem_ct_len)
        salt = _read_exact(in_fh, CFBK_SALT_LEN)
        chunk_size_bytes = _read_exact(in_fh, 4)
        (chunk_size,) = struct.unpack(">I", chunk_size_bytes)
        if not (MIN_CHUNK_SIZE <= chunk_size <= MAX_CHUNK_SIZE):
            raise BackupError(f"Invalid CFBK chunk_size: {chunk_size}")

        header_prefix = magic + struct.pack(">I", kem_ct_len) + kem_ct + salt + chunk_size_bytes
        stored_header_hash = _read_exact(in_fh, CFBK_HEADER_HASH_LEN)
        expected_header_hash = hashlib.sha384(header_prefix).digest()
        if not hmac.compare_digest(stored_header_hash, expected_header_hash):
            raise BackupError("CFBK header integrity check failed (corrupted or tampered header)")

        try:
            shared_secret = kem_decapsulate(priv_key_bytes, kem_ct, dk_kem_pub)
        except Exception as exc:
            raise BackupError("CFBK hybrid KEM decapsulation failed") from exc

        dek = _derive_backup_dek(shared_secret, salt, header_prefix)

        chunk_index = 0
        seen_final = False
        total_written = 0
        while True:
            frame_hdr = in_fh.read(5)
            if not frame_hdr:
                break
            if len(frame_hdr) != 5:
                raise BackupError("Truncated CFBK chunk header")
            is_final_byte, ct_len = struct.unpack(">BI", frame_hdr)
            if is_final_byte not in (0, 1):
                raise BackupError(f"Invalid CFBK is_final flag: {is_final_byte}")
            if ct_len < AES256GCM_TAG_LEN or ct_len > chunk_size + AES256GCM_TAG_LEN:
                raise BackupError(f"Invalid CFBK chunk length: {ct_len}")

            ct = _read_exact(in_fh, ct_len)
            is_final = is_final_byte == 1
            try:
                plaintext = aead_decrypt(
                    dek,
                    _chunk_nonce(chunk_index),
                    ct,
                    _chunk_aad(header_prefix, chunk_index, is_final),
                )
            except PqcDecryptionError as exc:
                raise BackupError(
                    f"CFBK chunk {chunk_index} authentication failed "
                    "(wrong key, tampered, swapped, or truncated archive)"
                ) from exc

            total_written += len(plaintext)
            if total_written > max_plaintext_bytes:
                raise BackupError(
                    f"Decrypted CFBK payload exceeds maximum allowed size ({max_plaintext_bytes} B)"
                )
            out_stream.write(plaintext)
            if is_final:
                trailing = in_fh.read(1)
                if trailing:
                    raise BackupError("Trailing garbage detected after final CFBK chunk")
                seen_final = True
                break
            chunk_index += 1

        if not seen_final:
            raise BackupError("Truncated CFBK archive: missing final chunk marker")


# ---------------------------------------------------------------------------
# Database snapshot helpers
# ---------------------------------------------------------------------------


def _sqlite_path_from_url(database_url: str) -> Path | None:
    cleaned = database_url
    if cleaned.startswith("sqlite+aiosqlite:///"):
        raw = cleaned.removeprefix("sqlite+aiosqlite:///")
    elif cleaned.startswith("sqlite:///"):
        raw = cleaned.removeprefix("sqlite:///")
    else:
        return None
    if raw == ":memory:" or not raw:
        raise BackupError("Cannot back up an in-memory SQLite database")
    return Path(unquote(raw))


def _dump_database(database_url: str, dest_path: Path) -> None:
    sqlite_path = _sqlite_path_from_url(database_url)
    if sqlite_path is not None:
        if not sqlite_path.exists():
            raise BackupError(f"SQLite database file not found: '{sqlite_path}'")
        src_conn = sqlite3.connect(f"file:{sqlite_path}?mode=ro", uri=True)
        dst_conn = sqlite3.connect(str(dest_path))
        try:
            src_conn.backup(dst_conn)
        finally:
            dst_conn.close()
            src_conn.close()
        os.chmod(dest_path, 0o600)
        return

    parsed = urlparse(database_url)
    if parsed.scheme.startswith("postgresql") or parsed.scheme.startswith("postgres"):
        pg_dump_bin = shutil.which("pg_dump")
        if pg_dump_bin is None:
            raise BackupError(
                "pg_dump binary not found on PATH; pass --db-dump <path> "
                "or install postgresql-client"
            )
        pg_url = database_url.replace("postgresql+psycopg://", "postgresql://", 1)
        pg_url = pg_url.replace("postgresql+psycopg_async://", "postgresql://", 1)
        pg_parsed = urlparse(pg_url)
        env = os.environ.copy()
        if pg_parsed.password is not None:
            env["PGPASSWORD"] = unquote(pg_parsed.password)
        cmd = [
            pg_dump_bin,
            "--format=custom",
            "--no-owner",
            "--no-privileges",
            "--file",
            str(dest_path),
        ]
        if pg_parsed.hostname:
            cmd.extend(["--host", pg_parsed.hostname])
        if pg_parsed.port:
            cmd.extend(["--port", str(pg_parsed.port)])
        if pg_parsed.username:
            cmd.extend(["--username", unquote(pg_parsed.username)])
        db_name = pg_parsed.path.lstrip("/")
        if db_name:
            cmd.extend(["--dbname", unquote(db_name)])
        result = subprocess.run(cmd, env=env, capture_output=True, text=True, check=False)  # noqa: S603
        if result.returncode != 0:
            raise BackupError(f"pg_dump failed (exit {result.returncode}): {result.stderr.strip()}")
        os.chmod(dest_path, 0o600)
        return

    raise BackupError(f"Unsupported database URL scheme for backup: '{parsed.scheme}'")


# ---------------------------------------------------------------------------
# High-level backup & restore
# ---------------------------------------------------------------------------


def create_pq_backup(
    *,
    pub_key_path: Path,
    out_path: Path,
    db_dump_path: Path | None = None,
    database_url: str | None = None,
    uploads_dir: Path | None = None,
    server_key_path: Path | None = None,
    chunk_size: int = DEFAULT_CHUNK_SIZE,
) -> BackupResult:
    """Create an offline ``X25519 + ML-KEM-768`` encrypted ``CFBK`` v1 backup archive."""
    pub_key_bytes = _load_pub_key(pub_key_path)

    with tempfile.TemporaryDirectory(prefix="campfire-backup-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        os.chmod(tmp_dir, 0o700)

        entries: list[tuple[str, Path]] = []
        has_db_dump = False
        has_server_key = False
        skipped_symlinks = 0

        # 1. Database dump
        if db_dump_path is not None:
            if not db_dump_path.exists() or db_dump_path.is_symlink() or not db_dump_path.is_file():
                raise BackupError(f"Invalid db_dump_path: '{db_dump_path}'")
            entries.append(("db_dump", db_dump_path))
            has_db_dump = True
        elif database_url:
            staged_dump = tmp_dir / "db_dump"
            _dump_database(database_url, staged_dump)
            entries.append(("db_dump", staged_dump))
            has_db_dump = True

        # 2. Server identity key (encrypted blob)
        if server_key_path is not None and server_key_path.exists():
            if server_key_path.is_symlink() or not server_key_path.is_file():
                raise BackupError(f"server_key_path must be a regular file: '{server_key_path}'")
            entries.append(("server_identity.key.enc", server_key_path))
            has_server_key = True

        # 3. Encrypted uploads directory (strictly skip symlinks & non-regular files)
        if uploads_dir is not None and uploads_dir.exists():
            if uploads_dir.is_symlink():
                raise BackupError(f"uploads_dir must not be a symlink: '{uploads_dir}'")
            for root, dirnames, filenames in os.walk(uploads_dir, followlinks=False):
                root_path = Path(root)
                kept_dirs: list[str] = []
                for dname in sorted(dirnames):
                    dpath = root_path / dname
                    if dpath.is_symlink():
                        skipped_symlinks += 1
                        continue
                    kept_dirs.append(dname)
                dirnames[:] = kept_dirs

                for fname in sorted(filenames):
                    fpath = root_path / fname
                    try:
                        st = os.lstat(fpath)
                    except OSError:
                        continue
                    if stat.S_ISLNK(st.st_mode):
                        skipped_symlinks += 1
                        continue
                    if not stat.S_ISREG(st.st_mode):
                        continue
                    rel = fpath.relative_to(uploads_dir).as_posix()
                    entries.append((f"uploads/{rel}", fpath))

        # 4. Build manifest.json with per-file SHA-384 digests
        files_meta: dict[str, dict[str, object]] = {}
        for arc_name, src_path in entries:
            size, digest = _sha384_file(src_path)
            files_meta[arc_name] = {"size": size, "sha384": digest}

        manifest = {
            "schema_version": CFBK_SCHEMA_VERSION,
            "created_at": datetime.now(UTC).isoformat(),
            "server_version": __version__,
            "pqc_suite_version": PQC_SUITE_VERSION,
            "files": files_meta,
        }
        manifest_bytes = json.dumps(manifest, indent=2, sort_keys=True).encode("utf-8")
        manifest_path = tmp_dir / MANIFEST_NAME
        _atomic_write_bytes(manifest_path, manifest_bytes, mode=0o600)
        manifest_sha384 = hashlib.sha384(manifest_bytes).hexdigest()

        # 5. Stage tar.gz payload and encrypt to CFBK v1 container
        staged_tar = tmp_dir / "payload.tar.gz"
        with tarfile.open(staged_tar, mode="w:gz", format=tarfile.PAX_FORMAT) as tar:
            tar.add(manifest_path, arcname=MANIFEST_NAME, recursive=False)
            for arc_name, src_path in entries:
                tar.add(src_path, arcname=arc_name, recursive=False)
        os.chmod(staged_tar, 0o600)

        with staged_tar.open("rb") as tar_fh:
            encrypt_stream_to_cfbk(pub_key_bytes, tar_fh, out_path, chunk_size=chunk_size)

    return BackupResult(
        archive_path=out_path,
        archive_bytes=out_path.stat().st_size,
        file_count=len(entries),
        skipped_symlinks=skipped_symlinks,
        has_db_dump=has_db_dump,
        has_server_key=has_server_key,
        manifest_sha384=manifest_sha384,
    )


def _validate_tar_member_name(name: str) -> str:
    if "\x00" in name:
        raise BackupError(f"Tar entry contains NUL byte: {name!r}")
    if "\\" in name:
        raise BackupError(f"Tar entry contains backslash: {name!r}")
    if name.startswith("/") or PurePosixPath(name).is_absolute():
        raise BackupError(f"Tar entry uses absolute path: {name!r}")
    if len(name) >= 2 and name[1] == ":" and name[0].isalpha():
        raise BackupError(f"Tar entry uses drive-letter path: {name!r}")
    pure = PurePosixPath(name)
    parts = pure.parts
    if not parts:
        raise BackupError(f"Invalid empty tar entry name: {name!r}")
    for part in parts:
        if part in ("..", ""):
            raise BackupError(f"Tar entry contains forbidden path segment: {name!r}")
    normalized = "/".join(p for p in parts if p != ".")
    if not normalized:
        raise BackupError(f"Tar entry resolves to empty path: {name!r}")
    return normalized


def _validate_tar_member(member: tarfile.TarInfo) -> str | None:
    if member.issym() or member.islnk():
        raise BackupError(f"Tar archive contains forbidden link entry: {member.name!r}")
    if member.isfifo() or member.isdev() or member.isblk() or member.ischr():
        raise BackupError(f"Tar archive contains forbidden special file: {member.name!r}")
    if member.isdir():
        if member.name in (".", "./"):
            return None
        return _validate_tar_member_name(member.name)
    if not member.isfile():
        raise BackupError(f"Tar archive contains unsupported entry type: {member.name!r}")
    return _validate_tar_member_name(member.name)


def restore_pq_backup(
    *,
    priv_key_path: Path,
    archive_path: Path,
    target_dir: Path,
) -> RestoreResult:
    """Decrypt, strictly validate, and restore a ``CFBK`` v1 backup into ``target_dir``."""
    priv_key_bytes = _load_priv_key(priv_key_path)
    if target_dir.exists() and not target_dir.is_dir():
        raise BackupError(f"Restore target_dir exists and is not a directory: '{target_dir}'")
    target_dir.mkdir(parents=True, exist_ok=True)
    target_root = target_dir.resolve()

    with tempfile.TemporaryDirectory(prefix="campfire-restore-") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        os.chmod(tmp_dir, 0o700)
        staged_tar = tmp_dir / "payload.tar.gz"

        fd = os.open(staged_tar, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as tar_out:
            decrypt_cfbk_to_stream(
                priv_key_bytes,
                archive_path,
                tar_out,
                max_plaintext_bytes=MAX_ENCRYPTED_PAYLOAD_BYTES,
            )

        try:
            with tarfile.open(staged_tar, mode="r:gz") as tar:
                members = tar.getmembers()
                if len(members) > MAX_BACKUP_FILES + 1:
                    raise BackupError(
                        f"Backup archive exceeds maximum entry count ({MAX_BACKUP_FILES})"
                    )
                seen_files: dict[str, tarfile.TarInfo] = {}
                validated_dirs: list[str] = []

                for member in members:
                    rel_name = _validate_tar_member(member)
                    if rel_name is None:
                        continue
                    dest = (target_root / rel_name).resolve()
                    if not dest.is_relative_to(target_root) or dest == target_root:
                        raise BackupError(f"Tar entry escapes target directory: {member.name!r}")
                    if member.isdir():
                        validated_dirs.append(rel_name)
                    else:
                        if rel_name in seen_files:
                            raise BackupError(f"Duplicate tar file entry: {rel_name!r}")
                        seen_files[rel_name] = member

                if MANIFEST_NAME not in seen_files:
                    raise BackupError("Backup archive is missing required manifest.json")

                manifest_member = seen_files[MANIFEST_NAME]
                if manifest_member.size > _MAX_MANIFEST_BYTES:
                    raise BackupError("manifest.json exceeds maximum allowed size")
                mf_fh = tar.extractfile(manifest_member)
                if mf_fh is None:
                    raise BackupError("Unable to read manifest.json from backup archive")
                try:
                    manifest_raw = mf_fh.read(_MAX_MANIFEST_BYTES + 1)
                    if len(manifest_raw) > _MAX_MANIFEST_BYTES:
                        raise BackupError("manifest.json exceeds maximum allowed size")
                    manifest = json.loads(manifest_raw.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError) as exc:
                    raise BackupError(f"Invalid manifest.json: {exc}") from exc

                if not isinstance(manifest, dict):
                    raise BackupError("manifest.json must be a JSON object")
                if manifest.get("schema_version") != CFBK_SCHEMA_VERSION:
                    raise BackupError(
                        f"Unsupported backup schema_version: {manifest.get('schema_version')!r}"
                    )
                manifest_files = manifest.get("files")
                if not isinstance(manifest_files, dict):
                    raise BackupError("manifest.json 'files' field must be an object")
                if len(manifest_files) > MAX_BACKUP_FILES:
                    raise BackupError(
                        f"manifest.json exceeds maximum file count ({MAX_BACKUP_FILES})"
                    )

                # Verify archive file set matches manifest exactly (no missing or unexpected files).
                expected_paths = set(manifest_files.keys())
                for exp in expected_paths:
                    if not isinstance(exp, str):
                        raise BackupError("manifest.json file key must be a string")
                    _validate_tar_member_name(exp)
                actual_paths = set(seen_files.keys()) - {MANIFEST_NAME}
                missing = expected_paths - actual_paths
                if missing:
                    raise BackupError(
                        f"Backup archive is missing files from manifest: {sorted(missing)}"
                    )
                extra = actual_paths - expected_paths
                if extra:
                    raise BackupError(f"Backup archive contains unlisted files: {sorted(extra)}")

                # Create validated directories safely.
                for rel_dir in validated_dirs:
                    dest_dir = (target_root / rel_dir).resolve()
                    if not dest_dir.is_relative_to(target_root):
                        raise BackupError(f"Directory entry escapes target directory: {rel_dir!r}")
                    dest_dir.mkdir(parents=True, exist_ok=True)

                # Extract regular files safely and verify exact size + SHA-384 digest.
                total_bytes = 0
                expected_total_bytes = 0
                for rel_name in sorted(expected_paths):
                    meta = manifest_files[rel_name]
                    if not isinstance(meta, dict):
                        raise BackupError(f"Invalid manifest metadata for {rel_name!r}")
                    expected_size = meta.get("size")
                    expected_sha384 = meta.get("sha384")
                    if not isinstance(expected_size, int) or isinstance(expected_size, bool):
                        raise BackupError(f"Invalid manifest size for {rel_name!r}")
                    if expected_size < 0 or expected_size > MAX_FILE_BYTES:
                        raise BackupError(
                            f"Manifest size out of bounds for {rel_name!r}: {expected_size}"
                        )
                    expected_total_bytes += expected_size
                    if expected_total_bytes > MAX_TOTAL_RESTORE_BYTES:
                        raise BackupError(
                            f"Backup archive exceeds maximum total restore size "
                            f"({MAX_TOTAL_RESTORE_BYTES} B)"
                        )
                    if not isinstance(expected_sha384, str) or len(expected_sha384) != 96:
                        raise BackupError(f"Invalid manifest sha384 for {rel_name!r}")

                    member = seen_files[rel_name]
                    if member.size != expected_size:
                        raise BackupError(
                            f"Size mismatch for {rel_name!r}: "
                            f"manifest expects {expected_size}, tar entry has {member.size}"
                        )
                    src_fh = tar.extractfile(member)
                    if src_fh is None:
                        raise BackupError(f"Unable to extract {rel_name!r}")

                    dest = (target_root / rel_name).resolve()
                    if not dest.is_relative_to(target_root):
                        raise BackupError(f"File entry escapes target directory: {rel_name!r}")
                    dest.parent.mkdir(parents=True, exist_ok=True)

                    hasher = hashlib.sha384()
                    written = 0
                    tmp_dest = dest.with_name(f".{dest.name}.{secrets.token_hex(6)}.tmp")
                    out_fd = os.open(tmp_dest, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                    try:
                        with os.fdopen(out_fd, "wb") as out_fh:
                            while True:
                                chunk = src_fh.read(_COPY_BUF_SIZE)
                                if not chunk:
                                    break
                                if written + len(chunk) > expected_size:
                                    raise BackupError(
                                        f"Extracted stream exceeds declared size for {rel_name!r} "
                                        f"({expected_size} B)"
                                    )
                                if total_bytes + written + len(chunk) > MAX_TOTAL_RESTORE_BYTES:
                                    raise BackupError(
                                        f"Backup restore exceeds maximum total size "
                                        f"({MAX_TOTAL_RESTORE_BYTES} B)"
                                    )
                                hasher.update(chunk)
                                out_fh.write(chunk)
                                written += len(chunk)
                            out_fh.flush()
                            os.fsync(out_fh.fileno())
                        if written != expected_size:
                            raise BackupError(
                                f"Size mismatch for {rel_name!r}: "
                                f"expected {expected_size}, got {written}"
                            )
                        actual_sha384 = hasher.hexdigest()
                        if not hmac.compare_digest(actual_sha384, expected_sha384.lower()):
                            raise BackupError(f"SHA-384 digest mismatch for {rel_name!r}")
                        os.replace(tmp_dest, dest)
                    except Exception:
                        tmp_dest.unlink(missing_ok=True)
                        raise

                    total_bytes += written

                # Also write manifest.json for audit/inspection after full verification.
                manifest_dest = (target_root / MANIFEST_NAME).resolve()
                _atomic_write_bytes(manifest_dest, manifest_raw, mode=0o600)
        except (tarfile.TarError, OSError) as exc:
            raise BackupError(f"Decrypted payload is not a valid tar.gz archive: {exc}") from exc

    return RestoreResult(
        target_dir=target_root,
        file_count=len(expected_paths),
        total_bytes=total_bytes,
        server_version=str(manifest.get("server_version", "")),
        pqc_suite_version=str(manifest.get("pqc_suite_version", "")),
        created_at=str(manifest.get("created_at", "")),
    )

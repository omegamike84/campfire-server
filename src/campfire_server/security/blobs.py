"""Shared streaming encrypted blob upload/download helpers with SHA-384 verification."""

from __future__ import annotations

import asyncio
import hashlib
import json
import os
import re
import shutil
from collections.abc import Iterator
from pathlib import Path
from typing import Any, Final

from fastapi import HTTPException, Request, status

from campfire_server.routers.attachments import (
    _DOWNLOAD_SECURITY_HEADERS,
    STREAM_CHUNK_BYTES,
    UPLOAD_WRITE_BUFFER_BYTES,
    _flush_and_fsync,
    _open_temp_upload_file,
    _parse_content_length,
    _safe_unlink_path,
    resolve_safe_upload_path,
    safe_unlink_upload,
)

DOWNLOAD_SECURITY_HEADERS: Final[dict[str, str]] = dict(_DOWNLOAD_SECURITY_HEADERS)
HEX_SHA384_RE: Final[re.Pattern[str]] = re.compile(r"^[0-9a-fA-F]{96}$")
MIN_FREE_DISK_RESERVE_BYTES: Final[int] = 64 * 1024 * 1024  # 64 MiB safety margin


def normalize_sha384_hex(value: str, field_name: str = "sha384") -> str:
    """Validate and lowercase a 96-character hexadecimal SHA-384 digest string."""
    stripped = value.strip()
    if not HEX_SHA384_RE.fullmatch(stripped):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must be a 96-character hex SHA-384 digest",
        )
    return stripped.lower()


def validate_json_bounds(
    value: Any,
    *,
    field_name: str,
    max_bytes: int = 4096,
    max_depth: int = 4,
) -> dict[str, Any]:
    """Ensure a JSON object payload fits within strict byte-size and nesting bounds."""
    if not isinstance(value, dict):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must be a JSON object",
        )

    def _check_depth(node: Any, depth: int) -> None:
        if depth > max_depth:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{field_name} nesting depth exceeds {max_depth}",
            )
        if isinstance(node, dict):
            for v in node.values():
                _check_depth(v, depth + 1)
        elif isinstance(node, list):
            for v in node:
                _check_depth(v, depth + 1)

    _check_depth(value, 1)
    encoded = json.dumps(value, separators=(",", ":"), sort_keys=True).encode("utf-8")
    if len(encoded) > max_bytes:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} serialized size exceeds {max_bytes} bytes",
        )
    return value


def build_download_headers(filename: str) -> dict[str, str]:
    """Return strict attachment download security headers matching ``attachments.py``."""
    headers = dict(DOWNLOAD_SECURITY_HEADERS)
    headers["Content-Disposition"] = f'attachment; filename="{filename}"'
    return headers


def iter_file_chunks(path: Path) -> Iterator[bytes]:
    """Yield file contents in ``STREAM_CHUNK_BYTES`` chunks."""
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            yield chunk


def _ensure_free_disk_space(
    uploads_dir: Path,
    incoming_bytes: int = 0,
    min_free_bytes: int = MIN_FREE_DISK_RESERVE_BYTES,
) -> None:
    """Verify ``uploads_dir`` filesystem retains ``min_free_bytes`` after ``incoming_bytes``."""
    base_dir = uploads_dir.resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    usage = shutil.disk_usage(base_dir)
    required = max(0, incoming_bytes) + min_free_bytes
    if usage.free < required:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail="Insufficient server disk space to store upload",
        )


def _atomic_install(tmp_path: Path, target_path: Path) -> None:
    target_path.parent.mkdir(parents=True, exist_ok=True)
    os.replace(tmp_path, target_path)


async def stream_request_to_verified_blob(
    request: Request,
    uploads_dir: Path,
    rel_path: str,
    *,
    max_bytes: int,
    expected_sha384: str,
    max_quota_remaining: int | None = None,
    exceeded_label: str = "Blob",
    quota_detail: str = "User storage quota exceeded",
) -> int:
    """Stream raw request body to ``uploads_dir/rel_path`` with SHA-384 verification.

    Callers should release their DB session (``await db.close()``) before calling this.
    Writes to a ``0o600`` temp file with ``O_NOFOLLOW``, enforces ``max_bytes`` (``413``)
    and optional ``max_quota_remaining`` (``507``) both up-front and mid-stream, verifies
    the streamed SHA-384 digest (``422`` on mismatch), calls ``fsync``, and atomically
    replaces the target path via ``os.replace``.
    """
    target_path = resolve_safe_upload_path(uploads_dir, rel_path)
    if target_path is None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid upload storage path",
        )

    content_length = _parse_content_length(request)
    if content_length is not None:
        if content_length > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"{exceeded_label} exceeds maximum allowed size ({max_bytes} bytes)",
            )
        if max_quota_remaining is not None and content_length > max_quota_remaining:
            raise HTTPException(
                status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                detail=quota_detail,
            )

    if max_quota_remaining is not None and max_quota_remaining <= 0:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail=quota_detail,
        )

    await asyncio.to_thread(
        _ensure_free_disk_space,
        uploads_dir,
        content_length if content_length is not None else 0,
    )

    tmp_path, handle = await asyncio.to_thread(_open_temp_upload_file, uploads_dir)
    total_bytes = 0
    write_buf = bytearray()
    hasher = hashlib.sha384()
    expected_lower = expected_sha384.lower()
    installed = False
    try:
        try:
            async for incoming in request.stream():
                if not incoming:
                    continue
                offset = 0
                incoming_len = len(incoming)
                while offset < incoming_len:
                    chunk = incoming[offset : offset + STREAM_CHUNK_BYTES]
                    offset += len(chunk)
                    next_total = total_bytes + len(chunk)
                    if next_total > max_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                            detail=(
                                f"{exceeded_label} exceeds maximum allowed size ({max_bytes} bytes)"
                            ),
                        )
                    if max_quota_remaining is not None and next_total > max_quota_remaining:
                        raise HTTPException(
                            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                            detail=quota_detail,
                        )
                    hasher.update(chunk)
                    write_buf.extend(chunk)
                    total_bytes = next_total
                    if len(write_buf) >= UPLOAD_WRITE_BUFFER_BYTES:
                        await asyncio.to_thread(handle.write, bytes(write_buf))
                        write_buf.clear()

            if total_bytes == 0:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"{exceeded_label} body must not be empty",
                )
            if write_buf:
                await asyncio.to_thread(handle.write, bytes(write_buf))
                write_buf.clear()
            await asyncio.to_thread(_flush_and_fsync, handle)
        finally:
            await asyncio.to_thread(handle.close)

        computed_sha384 = hasher.hexdigest().lower()
        if computed_sha384 != expected_lower:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{exceeded_label} SHA-384 digest does not match expected digest",
            )

        await asyncio.to_thread(_atomic_install, tmp_path, target_path)
        installed = True
    finally:
        if not installed:
            await asyncio.to_thread(_safe_unlink_path, tmp_path)

    return total_bytes


__all__ = [
    "DOWNLOAD_SECURITY_HEADERS",
    "HEX_SHA384_RE",
    "MIN_FREE_DISK_RESERVE_BYTES",
    "build_download_headers",
    "iter_file_chunks",
    "normalize_sha384_hex",
    "resolve_safe_upload_path",
    "safe_unlink_upload",
    "stream_request_to_verified_blob",
    "validate_json_bounds",
]

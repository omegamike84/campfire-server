"""Zero-knowledge streaming encrypted attachment endpoints.

Encrypted blobs are streamed directly to ``<uploads_dir>/<uuid>.enc`` (and optional
``<uploads_dir>/<uuid>.preview.enc``) in 64 KiB chunks with ``0600`` permissions.
The server never accepts, stores, inspects, or logs plaintext filenames, MIME types,
or file contents.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
import logging
import os
import shutil
import uuid
from collections import defaultdict
from collections.abc import AsyncIterator, Iterator
from datetime import UTC, datetime
from pathlib import Path
from typing import BinaryIO, Final
from uuid import UUID

from fastapi import APIRouter, Depends, Header, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse
from pydantic import BaseModel
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Attachment,
    CustomAvatarAsset,
    HearthTrace,
    Message,
    ServerSettings,
    User,
    format_user_handle,
)
from campfire_server.federation.service import (
    check_dm_domain_allowed,
    get_active_guest_grant,
    signed_s2s_stream,
)
from campfire_server.federation.transport import (
    FEDERATION_MAX_STREAM_BYTES,
    FederationStreamResponse,
    FederationTransportError,
)
from campfire_server.routers.channels import ensure_channel_access
from campfire_server.routers.friends import ensure_dm_not_blocked
from campfire_server.routers.schemas import AttachmentSummary
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    check_moderation_hierarchy,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit, acheck_weighted_rate_limit

logger = logging.getLogger("campfire_server.routers.attachments")

router = APIRouter(prefix="/api/v1", tags=["attachments"])

STREAM_CHUNK_BYTES: Final[int] = 64 * 1024  # 64 KiB streaming chunk size
UPLOAD_WRITE_BUFFER_BYTES: Final[int] = 256 * 1024  # 256 KiB coalesced write buffer
DEFAULT_MAX_UPLOAD_BYTES: Final[int] = 50 * 1024 * 1024  # 50 MiB
DEFAULT_USER_QUOTA_BYTES: Final[int] = 2 * 1024 * 1024 * 1024  # 2 GiB
MAX_PREVIEW_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MiB encrypted thumbnail cap
MAX_ATTACHMENTS_PER_MESSAGE: Final[int] = 10
DEFAULT_FED_CACHE_MAX_BYTES: Final[int] = 256 * 1024 * 1024  # 256 MiB LRU disk cache
FED_PROXY_BYTES_LIMIT_PER_MIN: Final[int] = 100 * 1024 * 1024  # 100 MiB/min/user

_DOWNLOAD_SECURITY_HEADERS: Final[dict[str, str]] = {
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'",
    "Cache-Control": "private, no-store",
}


class AttachmentPublic(BaseModel):
    """Opaque encrypted attachment metadata returned on upload and preview endpoints."""

    attachment_id: UUID
    channel_id: UUID
    ciphertext_byte_size: int
    has_preview: bool
    created_at: datetime


def _attachment_to_public(row: Attachment) -> AttachmentPublic:
    return AttachmentPublic(
        attachment_id=row.id,
        channel_id=row.channel_id,
        ciphertext_byte_size=row.ciphertext_byte_size,
        has_preview=bool(row.preview_uuid_path or row.origin_has_preview),
        created_at=row.created_at,
    )


def resolve_safe_upload_path(uploads_dir: Path, stored_path: str) -> Path | None:
    """Resolve ``stored_path`` strictly inside ``uploads_dir``; return ``None`` if unsafe."""
    if not stored_path:
        return None
    base_dir = uploads_dir.resolve()
    raw = Path(stored_path)
    if ".." in raw.parts:
        logger.warning(
            "refusing attachment path traversal attempt",
            extra={"stored_path": stored_path},
        )
        return None
    joined = raw if raw.is_absolute() else (base_dir / raw)
    if joined.is_symlink():
        logger.warning(
            "refusing symlinked attachment path",
            extra={"stored_path": stored_path},
        )
        return None
    candidate = joined.resolve()
    if candidate == base_dir or not candidate.is_relative_to(base_dir):
        logger.warning(
            "refusing attachment path outside uploads_dir",
            extra={"stored_path": stored_path},
        )
        return None
    return candidate


def safe_unlink_upload(uploads_dir: Path, stored_path: str | None) -> bool:
    """Safely remove an encrypted upload file strictly inside ``uploads_dir``.

    Returns ``True`` if a file existed and was unlinked, otherwise ``False``.
    """
    if not stored_path:
        return False
    candidate = resolve_safe_upload_path(uploads_dir, stored_path)
    if candidate is None:
        return False
    try:
        if candidate.is_file():
            candidate.unlink()
            return True
        return False
    except FileNotFoundError:
        return False
    except OSError as exc:
        logger.warning(
            "failed to unlink encrypted attachment blob",
            extra={"error": type(exc).__name__},
        )
        return False


def _iter_file_chunks(path: Path) -> Iterator[bytes]:
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(STREAM_CHUNK_BYTES)
            if not chunk:
                break
            yield chunk


async def _iter_s2s_stream_and_close(stream_resp: FederationStreamResponse) -> AsyncIterator[bytes]:
    try:
        async for chunk in stream_resp.iter_bytes():
            yield chunk
    finally:
        await stream_resp.aclose()


def _parse_content_length(request: Request) -> int | None:
    raw = request.headers.get("content-length")
    if raw is None:
        return None
    try:
        value = int(raw.strip())
    except ValueError:
        return None
    if value < 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid Content-Length header",
        )
    return value


def _parse_requested_attachment_id(
    header_value: str | None,
    query_value: str | None,
) -> UUID:
    header_raw = header_value.strip() if header_value is not None else None
    query_raw = query_value.strip() if query_value is not None else None
    if header_raw == "":
        header_raw = None
    if query_raw == "":
        query_raw = None

    if header_raw is None and query_raw is None:
        return uuid.uuid4()

    parsed_header: UUID | None = None
    parsed_query: UUID | None = None
    if header_raw is not None:
        try:
            parsed_header = UUID(header_raw)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid X-Attachment-Id UUID",
            ) from exc
    if query_raw is not None:
        try:
            parsed_query = UUID(query_raw)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Invalid attachment_id UUID",
            ) from exc
    if parsed_header is not None and parsed_query is not None and parsed_header != parsed_query:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="X-Attachment-Id header and attachment_id query parameter must match",
        )
    return parsed_header or parsed_query  # type: ignore[return-value]


async def get_upload_limits(db: AsyncSession) -> tuple[int, int]:
    """Return ``(max_upload_bytes, user_quota_bytes)`` from server settings or defaults."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        return DEFAULT_MAX_UPLOAD_BYTES, DEFAULT_USER_QUOTA_BYTES
    return int(server_cfg.max_upload_bytes), int(server_cfg.user_quota_bytes)


async def _get_limits(db: AsyncSession) -> tuple[int, int]:
    return await get_upload_limits(db)


async def get_user_used_bytes(
    db: AsyncSession,
    user_id: UUID,
    *,
    exclude_avatar_asset_id: UUID | None = None,
    exclude_trace_id: UUID | None = None,
) -> int:
    """Return total stored & reserved ciphertext bytes across attachments, avatars, and traces."""
    att_total = (
        await db.execute(
            select(func.coalesce(func.sum(Attachment.ciphertext_byte_size), 0)).where(
                Attachment.uploader_id == user_id
            )
        )
    ).scalar_one()
    asset_stmt = select(func.coalesce(func.sum(CustomAvatarAsset.ciphertext_byte_size), 0)).where(
        CustomAvatarAsset.owner_id == user_id
    )
    if exclude_avatar_asset_id is not None:
        asset_stmt = asset_stmt.where(CustomAvatarAsset.id != exclude_avatar_asset_id)
    asset_total = (await db.execute(asset_stmt)).scalar_one()
    trace_stmt = select(func.coalesce(func.sum(HearthTrace.ciphertext_byte_size), 0)).where(
        HearthTrace.author_id == user_id
    )
    pending_trace_stmt = select(func.coalesce(func.sum(HearthTrace.expected_blob_bytes), 0)).where(
        HearthTrace.author_id == user_id,
        HearthTrace.blob_uploaded.is_(False),
        HearthTrace.expires_at > datetime.now(UTC),
    )
    if exclude_trace_id is not None:
        trace_stmt = trace_stmt.where(HearthTrace.id != exclude_trace_id)
        pending_trace_stmt = pending_trace_stmt.where(HearthTrace.id != exclude_trace_id)
    trace_total = (await db.execute(trace_stmt)).scalar_one()
    pending_trace_total = (await db.execute(pending_trace_stmt)).scalar_one()
    return (
        int(att_total or 0)
        + int(asset_total or 0)
        + int(trace_total or 0)
        + int(pending_trace_total or 0)
    )


async def _get_user_used_bytes(db: AsyncSession, user_id: UUID) -> int:
    return await get_user_used_bytes(db, user_id)


def _open_temp_upload_file(uploads_dir: Path) -> tuple[Path, BinaryIO]:
    base_dir = uploads_dir.resolve()
    base_dir.mkdir(parents=True, exist_ok=True)
    tmp_path = base_dir / f".tmp-{uuid.uuid4()}"
    open_flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, open_flags, 0o600)
    return tmp_path, os.fdopen(fd, "wb")


def _flush_and_fsync(handle: BinaryIO) -> None:
    handle.flush()
    os.fsync(handle.fileno())


def _fed_cache_dir(uploads_dir: Path) -> Path:
    d = uploads_dir / "fed_cache"
    d.mkdir(parents=True, exist_ok=True)
    return d


def _fed_cache_key_prefix(origin_domain: str, attachment_id: UUID, *, preview: bool) -> str:
    tag = "p" if preview else "b"
    raw = f"{origin_domain.strip().lower()}|{attachment_id}|{tag}".encode()
    return hashlib.sha256(raw).hexdigest()[:32]


def _fed_cache_lookup(uploads_dir: Path, key_prefix: str) -> Path | None:
    cache_dir = uploads_dir / "fed_cache"
    if not cache_dir.is_dir():
        return None
    for cand in cache_dir.glob(f"{key_prefix}_*.enc"):
        if cand.is_file():
            with contextlib.suppress(OSError):
                os.utime(cand, None)
            return cand
    return None


def _fed_cache_evict_lru(cache_dir: Path, max_bytes: int) -> None:
    if max_bytes <= 0 or not cache_dir.is_dir():
        return
    entries: list[tuple[float, int, Path]] = []
    total = 0
    for p in cache_dir.glob("*.enc"):
        try:
            st = p.stat()
        except OSError:
            continue
        if p.name.endswith(".tmp"):
            continue
        entries.append((st.st_mtime, st.st_size, p))
        total += st.st_size
    if total <= max_bytes:
        return
    entries.sort(key=lambda item: item[0])
    for _mtime, sz, p in entries:
        if total <= max_bytes:
            break
        try:
            p.unlink(missing_ok=True)
            total -= sz
        except OSError:
            continue


async def _fetch_and_cache_fed_blob(
    stream_resp: FederationStreamResponse,
    uploads_dir: Path,
    key_prefix: str,
    *,
    expected_max_bytes: int,
    cache_max_bytes: int,
) -> Path:
    cache_dir = await asyncio.to_thread(_fed_cache_dir, uploads_dir)
    expected_sha = (stream_resp.headers.get("x-campfire-blob-sha384") or "").strip().lower()
    if expected_sha and (
        len(expected_sha) != 96 or any(c not in "0123456789abcdef" for c in expected_sha)
    ):
        expected_sha = ""
    tmp_path = cache_dir / f".{key_prefix}_{uuid.uuid4().hex}.tmp"
    hasher = hashlib.sha384()
    total = 0
    buf = bytearray()
    handle = await asyncio.to_thread(
        lambda: os.fdopen(
            os.open(str(tmp_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb"
        )
    )
    try:
        try:
            async for chunk in stream_resp.iter_bytes():
                if not chunk:
                    continue
                total += len(chunk)
                if total > expected_max_bytes:
                    raise HTTPException(
                        status_code=status.HTTP_502_BAD_GATEWAY,
                        detail="Remote attachment exceeded expected size limit",
                    )
                hasher.update(chunk)
                buf.extend(chunk)
                if len(buf) >= UPLOAD_WRITE_BUFFER_BYTES:
                    await asyncio.to_thread(handle.write, bytes(buf))
                    buf.clear()
            if buf:
                await asyncio.to_thread(handle.write, bytes(buf))
                buf.clear()
            await asyncio.to_thread(_flush_and_fsync, handle)
        finally:
            await asyncio.to_thread(handle.close)
            await stream_resp.aclose()
        actual_sha = hasher.hexdigest()
        if expected_sha and actual_sha != expected_sha:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Remote attachment checksum mismatch",
            )
        final_path = cache_dir / f"{key_prefix}_{actual_sha}.enc"
        await asyncio.to_thread(os.replace, tmp_path, final_path)
        await asyncio.to_thread(_fed_cache_evict_lru, cache_dir, cache_max_bytes)
        return final_path
    except BaseException:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise


def _stream_ensure_free_disk(uploads_dir: Path, required_bytes: int) -> None:
    try:
        usage = shutil.disk_usage(uploads_dir)
    except OSError:
        return
    if usage.free < required_bytes:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail="Insufficient server disk space for upload",
        )


def _safe_unlink_path(path: Path) -> None:
    path.unlink(missing_ok=True)


async def _stream_request_to_temp_file(
    request: Request,
    uploads_dir: Path,
    *,
    max_bytes: int,
    max_quota_remaining: int,
    exceeded_label: str,
) -> tuple[Path, int]:
    """Stream raw request body in 64 KiB chunks to a ``0600`` temp file inside ``uploads_dir``.

    Enforces ``max_bytes`` (``413``) and ``max_quota_remaining`` (``507``) both on
    ``Content-Length`` fast-fail and strictly mid-stream per chunk, unlinking the temp
    file on any error. All blocking disk operations are offloaded via ``asyncio.to_thread``.
    """
    content_length = _parse_content_length(request)
    if content_length is not None:
        if content_length > max_bytes:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"{exceeded_label} exceeds maximum allowed size ({max_bytes} bytes)",
            )
        if content_length > max_quota_remaining:
            raise HTTPException(
                status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                detail="User attachment storage quota exceeded",
            )

    if max_quota_remaining <= 0:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail="User attachment storage quota exceeded",
        )

    await asyncio.to_thread(
        _stream_ensure_free_disk, uploads_dir, content_length or STREAM_CHUNK_BYTES
    )
    tmp_path, handle = await asyncio.to_thread(_open_temp_upload_file, uploads_dir)
    total_bytes = 0
    write_buf = bytearray()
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
                    if next_total > max_quota_remaining:
                        raise HTTPException(
                            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                            detail="User attachment storage quota exceeded",
                        )
                    write_buf.extend(chunk)
                    total_bytes = next_total
                    if len(write_buf) >= UPLOAD_WRITE_BUFFER_BYTES:
                        await asyncio.to_thread(handle.write, bytes(write_buf))
                        write_buf.clear()

            if total_bytes == 0:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Attachment body must not be empty",
                )
            if write_buf:
                await asyncio.to_thread(handle.write, bytes(write_buf))
                write_buf.clear()
            await asyncio.to_thread(_flush_and_fsync, handle)
        finally:
            await asyncio.to_thread(handle.close)
    except BaseException:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise

    return tmp_path, total_bytes


async def _ensure_not_kicked(request: Request, channel_id: UUID, user_id: UUID) -> None:
    room_state = getattr(request.app.state, "room_state", None)
    if room_state is not None and await room_state.ais_kicked_excluded(channel_id, user_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="You were recently kicked from this channel and cannot access attachments yet",
        )


async def load_attachments_by_message_ids(
    db: AsyncSession,
    message_ids: list[UUID],
) -> dict[UUID, list[AttachmentSummary]]:
    """Batch-load opaque attachment summaries for ``message_ids`` in a single IN query."""
    if not message_ids:
        return {}
    rows = (
        await db.execute(
            select(Attachment)
            .where(Attachment.message_id.in_(message_ids))
            .order_by(Attachment.created_at.asc(), Attachment.id.asc())
        )
    ).scalars().all()
    grouped: dict[UUID, list[AttachmentSummary]] = defaultdict(list)
    for row in rows:
        if row.message_id is None:
            continue
        grouped[row.message_id].append(
            AttachmentSummary(
                attachment_id=row.id,
                ciphertext_byte_size=row.ciphertext_byte_size,
                has_preview=bool(row.preview_uuid_path or row.origin_has_preview),
                origin_domain=row.origin_domain,
            )
        )
    return dict(grouped)


@router.post(
    "/channels/{channel_id}/attachments",
    response_model=AttachmentPublic,
    status_code=status.HTTP_201_CREATED,
)
async def upload_attachment(
    channel_id: UUID,
    request: Request,
    attachment_id: str | None = Query(default=None),
    x_attachment_id: str | None = Header(default=None, alias="X-Attachment-Id"),
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AttachmentPublic:
    await acheck_rate_limit(
        request,
        "attachment_upload",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to upload attachments",
        )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    target_channel_id = channel.id
    await _ensure_not_kicked(request, target_channel_id, auth.user.id)

    att_id = _parse_requested_attachment_id(x_attachment_id, attachment_id)
    existing = await db.get(Attachment, att_id)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Attachment ID already exists",
        )

    max_upload_bytes, user_quota_bytes = await _get_limits(db)
    used_bytes = await _get_user_used_bytes(db, auth.user.id)
    quota_remaining = max(0, user_quota_bytes - used_bytes)
    uploader_id = auth.user.id
    # Release DB connection back to pool before potentially slow streaming upload.
    await db.close()

    cfg: Settings = request.app.state.settings
    tmp_path, total_bytes = await _stream_request_to_temp_file(
        request,
        cfg.uploads_dir,
        max_bytes=max_upload_bytes,
        max_quota_remaining=quota_remaining,
        exceeded_label="Attachment",
    )

    rel_path = f"{att_id}.enc"
    target_path = resolve_safe_upload_path(cfg.uploads_dir, rel_path)
    if target_path is None:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid attachment storage path",
        )

    # Serialize quota checks per user with FOR UPDATE inside the final commit transaction.
    await db.execute(select(User.id).where(User.id == uploader_id).with_for_update())
    used_now = await _get_user_used_bytes(db, uploader_id)
    if used_now + total_bytes > user_quota_bytes:
        await db.rollback()
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail="User attachment storage quota exceeded",
        )

    await asyncio.to_thread(os.replace, tmp_path, target_path)
    row = Attachment(
        id=att_id,
        message_id=None,
        channel_id=target_channel_id,
        uploader_id=uploader_id,
        storage_uuid_path=rel_path,
        preview_uuid_path=None,
        ciphertext_byte_size=total_bytes,
    )
    db.add(row)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        await asyncio.to_thread(_safe_unlink_path, target_path)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Attachment ID already exists",
        ) from exc
    except Exception:
        await db.rollback()
        await asyncio.to_thread(_safe_unlink_path, target_path)
        raise

    await db.refresh(row)
    return _attachment_to_public(row)


@router.post(
    "/attachments/{attachment_id}/preview",
    response_model=AttachmentPublic,
    status_code=status.HTTP_201_CREATED,
)
async def upload_attachment_preview(
    attachment_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AttachmentPublic:
    await acheck_rate_limit(
        request,
        "attachment_preview_upload",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    row = await db.get(Attachment, attachment_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment not found",
        )
    channel = await ensure_channel_access(
        db, row.channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if (
        (auth.role == "guest" or auth.user.is_remote)
        and await get_active_guest_grant(db, auth.user.id, channel.id) is None
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active guest grant required to upload attachment previews",
        )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    await _ensure_not_kicked(request, channel.id, auth.user.id)
    if row.uploader_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the attachment uploader may upload its preview",
        )
    if row.message_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot overwrite preview after attachment is linked to a message",
        )

    cfg: Settings = request.app.state.settings
    max_upload_bytes, user_quota_bytes = await _get_limits(db)
    preview_cap = min(MAX_PREVIEW_BYTES, max_upload_bytes)
    row_id = row.id
    uploader_id = auth.user.id
    old_preview_rel = row.preview_uuid_path

    existing_preview_bytes = 0
    had_preview = bool(old_preview_rel)
    if old_preview_rel:
        old_preview = resolve_safe_upload_path(cfg.uploads_dir, old_preview_rel)
        if old_preview is not None and old_preview.is_file():
            existing_preview_bytes = (await asyncio.to_thread(old_preview.stat)).st_size

    await db.execute(select(User.id).where(User.id == uploader_id).with_for_update())
    used_bytes = await _get_user_used_bytes(db, uploader_id)
    quota_remaining = max(0, user_quota_bytes - max(0, used_bytes - existing_preview_bytes))
    # Release DB connection back to pool before streaming preview bytes.
    await db.close()

    tmp_path, total_bytes = await _stream_request_to_temp_file(
        request,
        cfg.uploads_dir,
        max_bytes=preview_cap,
        max_quota_remaining=quota_remaining,
        exceeded_label="Attachment preview",
    )

    rel_path = f"{row_id}.preview.enc"
    target_path = resolve_safe_upload_path(cfg.uploads_dir, rel_path)
    if target_path is None:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Invalid attachment preview storage path",
        )

    await db.execute(select(User.id).where(User.id == uploader_id).with_for_update())
    row = await db.get(Attachment, row_id)
    if row is None:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment not found",
        )
    if row.uploader_id != uploader_id:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the attachment uploader may upload its preview",
        )
    if row.message_id is not None:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Cannot overwrite preview after attachment is linked to a message",
        )

    old_preview_rel = row.preview_uuid_path
    existing_preview_bytes = 0
    had_preview = bool(old_preview_rel)
    if old_preview_rel:
        old_preview = resolve_safe_upload_path(cfg.uploads_dir, old_preview_rel)
        if old_preview is not None and old_preview.is_file():
            existing_preview_bytes = (await asyncio.to_thread(old_preview.stat)).st_size

    used_now = await _get_user_used_bytes(db, uploader_id)
    effective_used = max(0, used_now - existing_preview_bytes)
    if effective_used + total_bytes > user_quota_bytes:
        await asyncio.to_thread(_safe_unlink_path, tmp_path)
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail="User attachment storage quota exceeded",
        )

    await asyncio.to_thread(os.replace, tmp_path, target_path)
    row.preview_uuid_path = rel_path
    row.ciphertext_byte_size = max(0, row.ciphertext_byte_size - existing_preview_bytes) + (
        total_bytes
    )
    try:
        await db.commit()
    except Exception:
        await db.rollback()
        if not had_preview:
            await asyncio.to_thread(_safe_unlink_path, target_path)
        raise

    await db.refresh(row)
    return _attachment_to_public(row)


@router.get("/attachments/{attachment_id}")
async def download_attachment(
    attachment_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    row = await db.get(Attachment, attachment_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment not found",
        )
    channel = await ensure_channel_access(
        db, row.channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to download attachments",
            )
        if row.message_id is None:
            if row.uploader_id != auth.user.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Attachment is not available to guest",
                )
        else:
            msg = await db.get(Message, row.message_id)
            if msg is None or int(msg.epoch) < int(grant.min_epoch):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Attachment belongs to an epoch before guest grant min_epoch",
                )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    await _ensure_not_kicked(request, channel.id, auth.user.id)

    if row.origin_domain is not None:
        if row.message_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Attachment not found",
            )
        origin_domain = row.origin_domain.strip().lower()
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is None or not server_cfg.federation_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="federation_disabled",
            )
        uploader_user = await db.get(User, row.uploader_id) if row.uploader_id else None
        peer_handle_opt = (
            format_user_handle(uploader_user)
            if uploader_user and uploader_user.is_remote
            else None
        )
        allowed, deny_reason = await check_dm_domain_allowed(
            db,
            origin_domain,
            local_user_id=auth.user.id if channel.type == "dm" else None,
            peer_handle=peer_handle_opt if channel.type == "dm" else None,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=deny_reason or "federation_denied",
            )
        ch_id = channel.id
        proxy_max = min(int(row.ciphertext_byte_size) + 1024, FEDERATION_MAX_STREAM_BYTES)
        cfg: Settings = request.app.state.settings
        cache_max = int(getattr(cfg, "fed_cache_max_bytes", DEFAULT_FED_CACHE_MAX_BYTES))
        key_prefix = _fed_cache_key_prefix(origin_domain, attachment_id, preview=False)
        cached_path = await asyncio.to_thread(_fed_cache_lookup, cfg.uploads_dir, key_prefix)
        if cached_path is not None:
            await db.close()
            return FileResponse(
                cached_path,
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": f'attachment; filename="{attachment_id}.enc"',
                    **_DOWNLOAD_SECURITY_HEADERS,
                },
            )
        await acheck_weighted_rate_limit(
            request,
            "fed_attach_proxy_bytes",
            weight=max(1, int(row.ciphertext_byte_size)),
            limit=FED_PROXY_BYTES_LIMIT_PER_MIN,
            window_seconds=60,
            extra_key=str(auth.user.id),
        )
        await db.close()
        session_factory = getattr(request.app.state, "db_session_factory", None)
        if session_factory is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database session factory unavailable",
            )
        try:
            async with session_factory() as s2s_db:
                stream_resp = await signed_s2s_stream(
                    request.app.state,
                    s2s_db,
                    target_domain=origin_domain,
                    method="GET",
                    endpoint_path=f"/api/v1/federation/dm/{ch_id}/attachments/{attachment_id}",
                    max_bytes=proxy_max,
                )
        except FederationTransportError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed fetching remote attachment blob: {type(exc).__name__}",
            ) from exc
        if stream_resp.status_code != 200:
            code = stream_resp.status_code
            await stream_resp.aclose()
            if code == 404:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Remote attachment blob not found",
                )
            if code == 403:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Remote peer denied attachment download",
                )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Remote attachment fetch returned HTTP {code}",
            )
        cached_file = await _fetch_and_cache_fed_blob(
            stream_resp,
            cfg.uploads_dir,
            key_prefix,
            expected_max_bytes=proxy_max,
            cache_max_bytes=cache_max,
        )
        return FileResponse(
            cached_file,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{attachment_id}.enc"',
                **_DOWNLOAD_SECURITY_HEADERS,
            },
        )

    cfg = request.app.state.settings
    blob_path = resolve_safe_upload_path(cfg.uploads_dir, row.storage_uuid_path)
    if blob_path is None or not blob_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment blob not found",
        )
    await db.close()
    return FileResponse(
        blob_path,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{attachment_id}.enc"',
            **_DOWNLOAD_SECURITY_HEADERS,
        },
    )


@router.get("/attachments/{attachment_id}/preview")
async def download_attachment_preview(
    attachment_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    row = await db.get(Attachment, attachment_id)
    if row is None or not (row.preview_uuid_path or row.origin_has_preview):
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment preview not found",
        )
    channel = await ensure_channel_access(
        db, row.channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if auth.role == "guest" or auth.user.is_remote:
        grant = await get_active_guest_grant(db, auth.user.id, channel.id)
        if grant is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Active guest grant required to download attachment previews",
            )
        if row.message_id is None:
            if row.uploader_id != auth.user.id:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Attachment preview is not available to guest",
                )
        else:
            msg = await db.get(Message, row.message_id)
            if msg is None or int(msg.epoch) < int(grant.min_epoch):
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Attachment preview belongs to an epoch before guest grant min_epoch",
                )
    await ensure_dm_not_blocked(db, channel, auth.user.id)
    await _ensure_not_kicked(request, channel.id, auth.user.id)

    if row.origin_domain is not None:
        if row.message_id is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Attachment preview not found",
            )
        origin_domain = row.origin_domain.strip().lower()
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is None or not server_cfg.federation_enabled:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="federation_disabled",
            )
        uploader_user = await db.get(User, row.uploader_id) if row.uploader_id else None
        peer_handle_opt = (
            format_user_handle(uploader_user)
            if uploader_user and uploader_user.is_remote
            else None
        )
        allowed, deny_reason = await check_dm_domain_allowed(
            db,
            origin_domain,
            local_user_id=auth.user.id if channel.type == "dm" else None,
            peer_handle=peer_handle_opt if channel.type == "dm" else None,
        )
        if not allowed:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=deny_reason or "federation_denied",
            )
        ch_id = channel.id
        cfg: Settings = request.app.state.settings
        cache_max = int(getattr(cfg, "fed_cache_max_bytes", DEFAULT_FED_CACHE_MAX_BYTES))
        key_prefix = _fed_cache_key_prefix(origin_domain, attachment_id, preview=True)
        cached_path = await asyncio.to_thread(_fed_cache_lookup, cfg.uploads_dir, key_prefix)
        if cached_path is not None:
            await db.close()
            return FileResponse(
                cached_path,
                media_type="application/octet-stream",
                headers={
                    "Content-Disposition": f'attachment; filename="{attachment_id}.preview.enc"',
                    **_DOWNLOAD_SECURITY_HEADERS,
                },
            )
        await acheck_weighted_rate_limit(
            request,
            "fed_attach_proxy_bytes",
            weight=max(1, min(int(row.ciphertext_byte_size), MAX_PREVIEW_BYTES)),
            limit=FED_PROXY_BYTES_LIMIT_PER_MIN,
            window_seconds=60,
            extra_key=str(auth.user.id),
        )
        await db.close()
        session_factory = getattr(request.app.state, "db_session_factory", None)
        if session_factory is None:
            raise HTTPException(
                status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                detail="Database session factory unavailable",
            )
        try:
            async with session_factory() as s2s_db:
                stream_resp = await signed_s2s_stream(
                    request.app.state,
                    s2s_db,
                    target_domain=origin_domain,
                    method="GET",
                    endpoint_path=(
                        f"/api/v1/federation/dm/{ch_id}/attachments/{attachment_id}/preview"
                    ),
                    max_bytes=MAX_PREVIEW_BYTES,
                )
        except FederationTransportError as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Failed fetching remote attachment preview: {type(exc).__name__}",
            ) from exc
        if stream_resp.status_code != 200:
            code = stream_resp.status_code
            await stream_resp.aclose()
            if code == 404:
                raise HTTPException(
                    status_code=status.HTTP_404_NOT_FOUND,
                    detail="Remote attachment preview not found",
                )
            if code == 403:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Remote peer denied attachment preview download",
                )
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail=f"Remote attachment preview fetch returned HTTP {code}",
            )
        cached_file = await _fetch_and_cache_fed_blob(
            stream_resp,
            cfg.uploads_dir,
            key_prefix,
            expected_max_bytes=MAX_PREVIEW_BYTES,
            cache_max_bytes=cache_max,
        )
        return FileResponse(
            cached_file,
            media_type="application/octet-stream",
            headers={
                "Content-Disposition": f'attachment; filename="{attachment_id}.preview.enc"',
                **_DOWNLOAD_SECURITY_HEADERS,
            },
        )

    cfg = request.app.state.settings
    blob_path = resolve_safe_upload_path(cfg.uploads_dir, row.preview_uuid_path or "")
    if blob_path is None or not blob_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment preview blob not found",
        )
    await db.close()
    return FileResponse(
        blob_path,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{attachment_id}.preview.enc"',
            **_DOWNLOAD_SECURITY_HEADERS,
        },
    )


@router.delete("/attachments/{attachment_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_attachment(
    attachment_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    row = await db.get(Attachment, attachment_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Attachment not found",
        )
    channel = await ensure_channel_access(
        db, row.channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    await _ensure_not_kicked(request, channel.id, auth.user.id)

    if row.uploader_id != auth.user.id:
        if auth.role not in STAFF_ROLES:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Only the attachment uploader or staff may delete this attachment",
            )
        await ensure_staff_mfa_enrolled(db, auth)
        uploader = await db.get(User, row.uploader_id)
        if uploader is not None:
            check_moderation_hierarchy(auth.role, uploader.role, "delete attachments of")

    cfg: Settings = request.app.state.settings
    stored_path = row.storage_uuid_path
    preview_path = row.preview_uuid_path

    await db.delete(row)
    await db.commit()
    await db.close()

    await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)
    await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, preview_path)
    return Response(status_code=status.HTTP_204_NO_CONTENT)

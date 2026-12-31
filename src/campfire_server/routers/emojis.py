"""Zero-knowledge encrypted custom server emoji endpoints.

Custom emoji media bytes are stored opaquely at ``<uploads_dir>/emojis/<uuid>.enc``
with zero plaintext filename or MIME type metadata in the database.
"""

from __future__ import annotations

import asyncio
import hashlib
import logging
import os
import re
import uuid
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import CustomEmoji, User
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    EMOJI_SIG_DOMAIN,
    HYBRID_SIG_LEN,
    build_emoji_sig_payload,
    sig_verify_async,
)
from campfire_server.routers.attachments import resolve_safe_upload_path, safe_unlink_upload
from campfire_server.routers.channels import require_active_device
from campfire_server.security.deps import (
    AuthContext,
    check_moderation_hierarchy,
    ensure_not_guest,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.emojis")

router = APIRouter(prefix="/api/v1/emojis", tags=["emojis"])

_SHORTCODE_RE = re.compile(r"^[a-z0-9_]{2,32}$")
_MAX_WRAPPED_FEK_BYTES = 1024
_MAX_EMOJI_BLOB_BYTES = 256 * 1024  # 256 KiB ciphertext cap
_STREAM_CHUNK_BYTES = 64 * 1024


class CreateEmojiRequest(BaseModel):
    """Strict ciphertext-only custom emoji creation payload (no filename/MIME fields)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    shortcode: str
    epoch: Annotated[int, Field(ge=1)]
    wrapped_fek_b64: str
    nonce_b64: str
    sender_device_id: UUID
    sender_sig_b64: str
    blob_b64: str


class EmojiPublic(BaseModel):
    """Public metadata for an encrypted custom server emoji."""

    id: UUID
    shortcode: str
    epoch: int
    wrapped_fek_b64: str
    nonce_b64: str
    sender_device_id: UUID
    sender_sig_b64: str
    created_by: UUID | None = None
    created_at: datetime


def _emoji_to_public(row: CustomEmoji) -> EmojiPublic:
    return EmojiPublic(
        id=row.id,
        shortcode=row.shortcode,
        epoch=row.epoch,
        wrapped_fek_b64=b64_encode(row.wrapped_fek),
        nonce_b64=b64_encode(row.nonce),
        sender_device_id=row.sender_device_id,
        sender_sig_b64=b64_encode(row.sender_sig),
        created_by=row.created_by,
        created_at=row.created_at,
    )


def _write_encrypted_blob_atomic(uploads_dir: Path, rel_path: str, data: bytes) -> Path:
    """Atomically write opaque ciphertext blob with ``0600`` mode inside ``uploads_dir``."""
    target = resolve_safe_upload_path(uploads_dir, rel_path)
    if target is None:
        raise ValueError("Target emoji path escapes uploads_dir")
    target.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = target.parent / f".{target.name}.{uuid.uuid4().hex}.tmp"
    open_flags = os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, open_flags, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, target)
    except Exception:
        tmp_path.unlink(missing_ok=True)
        raise
    return target


def _iter_file_chunks(path: Path) -> Iterator[bytes]:
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            yield chunk


@router.get("", response_model=list[EmojiPublic])
async def list_emojis(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[EmojiPublic]:
    ensure_not_guest(auth, "Guests cannot list custom emojis")
    rows = (
        await db.execute(select(CustomEmoji).order_by(CustomEmoji.shortcode.asc()))
    ).scalars().all()
    return [_emoji_to_public(row) for row in rows]


@router.post("", response_model=EmojiPublic, status_code=status.HTTP_201_CREATED)
async def create_emoji(
    payload: CreateEmojiRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("moderator", "admin", "owner")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> EmojiPublic:
    await acheck_rate_limit(
        request,
        "custom_emoji_create",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if not _SHORTCODE_RE.fullmatch(payload.shortcode):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="shortcode must match ^[a-z0-9_]{2,32}$",
        )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

    nonce = decode_b64_bytes(
        payload.nonce_b64, field_name="nonce_b64", exact_len=AES256GCM_NONCE_LEN
    )
    wrapped_fek = decode_b64_bytes(
        payload.wrapped_fek_b64,
        field_name="wrapped_fek_b64",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_WRAPPED_FEK_BYTES,
    )
    sender_sig = decode_b64_bytes(
        payload.sender_sig_b64, field_name="sender_sig_b64", exact_len=HYBRID_SIG_LEN
    )
    blob = decode_b64_bytes(
        payload.blob_b64,
        field_name="blob_b64",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_EMOJI_BLOB_BYTES,
    )

    blob_sha384 = hashlib.sha384(blob).digest()
    sig_payload = build_emoji_sig_payload(
        str(payload.id),
        payload.shortcode,
        str(payload.sender_device_id),
        payload.epoch,
        nonce,
        wrapped_fek,
        blob_sha384,
    )
    if not await sig_verify_async(
        sender_key.ik_sig_pub,
        sig_payload,
        sender_sig,
        domain_prefix=EMOJI_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig signature over custom emoji envelope",
        )

    existing_id = await db.get(CustomEmoji, payload.id)
    if existing_id is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Emoji ID already exists",
        )
    existing_sc = (
        await db.execute(select(CustomEmoji.id).where(CustomEmoji.shortcode == payload.shortcode))
    ).scalar_one_or_none()
    if existing_sc is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Emoji shortcode already exists",
        )

    cfg: Settings = request.app.state.settings
    rel_path = f"emojis/{payload.id}.enc"
    await asyncio.to_thread(_write_encrypted_blob_atomic, cfg.uploads_dir, rel_path, blob)

    row = CustomEmoji(
        id=payload.id,
        shortcode=payload.shortcode,
        epoch=payload.epoch,
        storage_uuid_path=rel_path,
        wrapped_fek=wrapped_fek,
        nonce=nonce,
        sender_device_id=payload.sender_device_id,
        sender_sig=sender_sig,
        created_by=auth.user.id,
    )
    db.add(row)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, rel_path)
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Emoji ID or shortcode already exists",
        ) from exc
    except Exception:
        await db.rollback()
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, rel_path)
        raise

    await db.refresh(row)
    public = _emoji_to_public(row)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_all(
            "custom_emoji_updated",
            {
                "action": "created",
                "emoji_id": str(public.id),
                "shortcode": public.shortcode,
            },
        )
    return public


@router.get("/{emoji_id}/blob")
async def get_emoji_blob(
    emoji_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    ensure_not_guest(auth, "Guests cannot download custom emojis")
    row = await db.get(CustomEmoji, emoji_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom emoji not found",
        )
    cfg: Settings = request.app.state.settings
    blob_path = resolve_safe_upload_path(cfg.uploads_dir, row.storage_uuid_path)
    if blob_path is None or not blob_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom emoji blob not found",
        )
    await db.close()
    return StreamingResponse(
        _iter_file_chunks(blob_path),
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{emoji_id}.enc"',
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
            "Cache-Control": "private, no-store",
        },
    )


@router.delete("/{emoji_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_emoji(
    emoji_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("moderator", "admin", "owner")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    row = await db.get(CustomEmoji, emoji_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom emoji not found",
        )
    if row.created_by is not None and row.created_by != auth.user.id:
        creator = await db.get(User, row.created_by)
        if creator is not None:
            check_moderation_hierarchy(auth.role, creator.role, "delete emojis created by")
    shortcode = row.shortcode
    stored_path = row.storage_uuid_path
    cfg: Settings = request.app.state.settings

    await db.delete(row)
    await db.commit()
    await db.close()

    await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_all(
            "custom_emoji_updated",
            {
                "action": "deleted",
                "emoji_id": str(emoji_id),
                "shortcode": shortcode,
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

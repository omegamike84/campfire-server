"""Phase 10 Wave 3: Async E2EE Hearth Traces and Living Ember Warmth."""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import math
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any, BinaryIO, Final, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, or_, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    Friendship,
    HearthTrace,
    UserIdentityKey,
)
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    TRACE_SIG_DOMAIN,
    build_trace_meta_aad,
    sig_verify_async,
)
from campfire_server.rooms.manifests import RoomManifestRegistry
from campfire_server.routers.attachments import (
    STREAM_CHUNK_BYTES,
    UPLOAD_WRITE_BUFFER_BYTES,
    _iter_file_chunks,
    _parse_content_length,
    get_upload_limits,
    get_user_used_bytes,
    resolve_safe_upload_path,
    safe_unlink_upload,
)
from campfire_server.routers.channels import ensure_channel_access
from campfire_server.routers.rooms import get_channel_member_ids
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.traces")

router = APIRouter(prefix="/api/v1", tags=["traces"])

TraceKind = Literal["pin_note", "pin_image", "audio_postcard"]

MAX_ACTIVE_TRACES_PER_CHANNEL: Final[int] = 24
MAX_TRACE_IMAGE_BYTES: Final[int] = 5 * 1024 * 1024  # 5 MiB
MAX_AUDIO_POSTCARD_BYTES: Final[int] = 512 * 1024  # 512 KiB
MIN_TRACE_META_CIPHERTEXT_BYTES: Final[int] = AES256GCM_TAG_LEN  # 16 B
MAX_TRACE_META_CIPHERTEXT_BYTES: Final[int] = 4096
DEFAULT_TRACE_TTL_HOURS: Final[int] = 72
MIN_TRACE_TTL_HOURS: Final[int] = 24
MAX_TRACE_TTL_HOURS: Final[int] = 168

EMBER_HALF_LIFE_HOURS: Final[float] = 6.0
EMBER_STEP: Final[float] = 0.05
EMBER_DELTA_TRACE: Final[float] = 0.12
EMBER_DELTA_MESSAGE: Final[float] = 0.05
EMBER_DELTA_SPARK: Final[float] = 0.10
EMBER_DELTA_ROOM_JOIN: Final[float] = 0.18

_BLOB_DOWNLOAD_HEADERS: Final[dict[str, str]] = {
    "Content-Disposition": 'attachment; filename="blob.enc"',
    "X-Content-Type-Options": "nosniff",
    "Content-Security-Policy": "default-src 'none'",
    "Cache-Control": "no-store",
}


class TracePublic(BaseModel):
    """Zero-knowledge public representation of an expiring Hearth Trace."""

    id: UUID
    channel_id: UUID
    author_id: UUID
    sender_device_id: UUID
    surface_id: str
    trace_kind: TraceKind
    epoch: int
    meta_nonce: str
    meta_ciphertext: str
    sender_sig: str
    expected_blob_bytes: int
    ciphertext_byte_size: int
    blob_uploaded: bool
    created_at: datetime
    expires_at: datetime


class ChannelTracesResponse(BaseModel):
    """Channel trace listing bundled with current coarse decayed Ember warmth."""

    channel_id: UUID
    ember_warmth: float
    ember_tier: str
    traces: list[TracePublic]


class CreateTraceRequest(BaseModel):
    """Strict zero-plaintext trace creation payload (no extra fields accepted)."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    surface_id: str = Field(min_length=1, max_length=64)
    trace_kind: TraceKind
    epoch: int = Field(ge=1)
    sender_device_id: UUID
    ttl_hours: int = Field(
        default=DEFAULT_TRACE_TTL_HOURS,
        ge=MIN_TRACE_TTL_HOURS,
        le=MAX_TRACE_TTL_HOURS,
    )
    meta_nonce: str = Field(min_length=1, max_length=64)
    meta_ciphertext: str = Field(min_length=1, max_length=8192)
    sender_sig: str = Field(min_length=1, max_length=8192)
    expected_blob_bytes: int = Field(default=0, ge=0)


# ---------------------------------------------------------------------------
# Coarse Living Ember Warmth Helpers
# ---------------------------------------------------------------------------


def _ensure_utc(dt: datetime) -> datetime:
    if dt.tzinfo is None:
        return dt.replace(tzinfo=UTC)
    return dt.astimezone(UTC)


def _ember_tier(warmth: float) -> str:
    if warmth <= 0.0:
        return "cold"
    if warmth < 0.25:
        return "smoldering"
    if warmth < 0.55:
        return "warm"
    if warmth < 0.80:
        return "glowing"
    return "blazing"


def _decay_raw_ember_score(
    score: float,
    updated_at: datetime | None,
    now: datetime,
    half_life_hours: float = EMBER_HALF_LIFE_HOURS,
) -> float:
    if updated_at is None or score <= 0.0:
        return 0.0
    if half_life_hours <= 0.0:
        return max(0.0, min(1.0, float(score)))
    now_utc = _ensure_utc(now)
    upd_utc = _ensure_utc(updated_at)
    elapsed_hours = max(0.0, (now_utc - upd_utc).total_seconds() / 3600.0)
    decayed = float(score) * (0.5 ** (elapsed_hours / half_life_hours))
    return max(0.0, min(1.0, decayed))


def compute_decayed_ember_warmth(
    score: float,
    updated_at: datetime | None,
    now: datetime,
    half_life_hours: float = EMBER_HALF_LIFE_HOURS,
) -> tuple[float, str]:
    """Compute exponentially decayed, coarsely quantized Ember warmth and tier.

    Clamps to ``[0.0, 1.0]`` and quantizes down to ``0.05`` steps (values ``< 0.05``
    snap to ``0.0``) so activity timing cannot be fingerprinted with high precision.
    """
    clamped = _decay_raw_ember_score(score, updated_at, now, half_life_hours=half_life_hours)
    if clamped < EMBER_STEP:
        return 0.0, "cold"
    steps = math.floor((clamped + 1e-9) / EMBER_STEP)
    quantized = min(1.0, round(steps * EMBER_STEP, 2))
    return quantized, _ember_tier(quantized)


async def emit_ember_warmth_updated(
    ws_hub: AppWsHub | None,
    channel_id: UUID,
    member_ids: set[str] | None,
    warmth: float,
    tier: str,
) -> None:
    """Broadcast ``ember_warmth_updated`` to authorized channel subscribers."""
    if ws_hub is None:
        return
    await ws_hub.broadcast_channel(
        channel_id,
        member_ids,
        "ember_warmth_updated",
        {
            "channel_id": str(channel_id),
            "ember_warmth": warmth,
            "ember_tier": tier,
        },
    )


async def apply_channel_ember_bump(
    db: AsyncSession,
    channel_id: UUID,
    delta: float,
    *,
    now: datetime | None = None,
) -> tuple[float, str, bool] | None:
    """Update ``Channel.ember_score``/``ember_updated_at`` without emitting WS yet.

    Returns ``(new_warmth, new_tier, changed)`` or ``None`` if channel missing or DM.
    """
    channel = await db.get(Channel, channel_id)
    if channel is None or channel.type == "dm":
        return None
    ts = _ensure_utc(now or datetime.now(UTC))
    prev_warmth, _ = compute_decayed_ember_warmth(
        float(channel.ember_score or 0.0),
        channel.ember_updated_at,
        ts,
    )
    base_raw = _decay_raw_ember_score(
        float(channel.ember_score or 0.0),
        channel.ember_updated_at,
        ts,
    )
    new_score = max(0.0, min(1.0, base_raw + float(delta)))
    channel.ember_score = new_score
    channel.ember_updated_at = ts
    new_warmth, new_tier = compute_decayed_ember_warmth(new_score, ts, ts)
    changed = new_warmth != prev_warmth
    return new_warmth, new_tier, changed


async def bump_channel_ember(
    db: AsyncSession,
    channel_id: UUID,
    delta: float,
    *,
    ws_hub: AppWsHub | None = None,
    member_ids: set[str] | None = None,
    now: datetime | None = None,
) -> tuple[float, str] | None:
    """Increment channel Ember warmth, emitting WS only when the ``0.05`` step changes."""
    res = await apply_channel_ember_bump(db, channel_id, delta, now=now)
    if res is None:
        return None
    new_warmth, new_tier, changed = res
    await db.flush()
    if ws_hub is not None and changed:
        await emit_ember_warmth_updated(ws_hub, channel_id, member_ids, new_warmth, new_tier)
    return new_warmth, new_tier


# ---------------------------------------------------------------------------
# Internal Helpers
# ---------------------------------------------------------------------------


def _decode_strict_b64(
    value: str,
    *,
    field_name: str,
    exact_len: int | None = None,
    min_len: int | None = None,
    max_len: int | None = None,
) -> bytes:
    cleaned = value.strip()
    if not cleaned or any(ch.isspace() for ch in cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must be valid standard base64",
        )
    try:
        raw = base64.b64decode(cleaned, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must be valid standard base64",
        ) from exc
    if exact_len is not None and len(raw) != exact_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must be exactly {exact_len} bytes",
        )
    if min_len is not None and len(raw) < min_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must be at least {min_len} bytes",
        )
    if max_len is not None and len(raw) > max_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} exceeds maximum length of {max_len} bytes",
        )
    return raw


def _max_blob_bytes_for_kind(trace_kind: str) -> int:
    if trace_kind == "pin_image":
        return MAX_TRACE_IMAGE_BYTES
    if trace_kind == "audio_postcard":
        return MAX_AUDIO_POSTCARD_BYTES
    return 0


def _trace_to_public(row: HearthTrace) -> TracePublic:
    return TracePublic(
        id=row.id,
        channel_id=row.channel_id,
        author_id=row.author_id,
        sender_device_id=row.sender_device_id,
        surface_id=row.surface_id,
        trace_kind=row.trace_kind,  # type: ignore[arg-type]
        epoch=int(row.epoch),
        meta_nonce=base64.b64encode(row.meta_nonce).decode("ascii"),
        meta_ciphertext=base64.b64encode(row.meta_ciphertext).decode("ascii"),
        sender_sig=base64.b64encode(row.sender_sig).decode("ascii"),
        expected_blob_bytes=int(row.expected_blob_bytes),
        ciphertext_byte_size=int(row.ciphertext_byte_size),
        blob_uploaded=bool(row.blob_uploaded),
        created_at=row.created_at,
        expires_at=row.expires_at,
    )


async def _load_blocked_peer_ids(db: AsyncSession, user_id: UUID) -> set[UUID]:
    rows = (
        await db.execute(
            select(Friendship.user_id, Friendship.peer_user_id).where(
                Friendship.status == "blocked",
                or_(
                    Friendship.user_id == user_id,
                    Friendship.peer_user_id == user_id,
                ),
            )
        )
    ).all()
    blocked: set[UUID] = set()
    for uid, pid in rows:
        other = pid if uid == user_id else uid
        if other is not None:
            blocked.add(other)
    return blocked


async def _require_non_dm_channel(
    db: AsyncSession,
    channel_id: UUID,
    auth: AuthContext,
) -> Channel:
    ensure_not_bot(auth, "Bots cannot access Hearth Traces")
    ensure_not_guest(auth, "Guests cannot access Hearth Traces")
    channel = await ensure_channel_access(
        db,
        channel_id,
        auth.user.id,
        is_bot=bool(auth.user.is_bot),
    )
    if channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Hearth Traces are not supported in DM channels",
        )
    return channel


def _prepare_traces_dir(uploads_dir: Path) -> Path:
    base_dir = uploads_dir.resolve()
    traces_dir = base_dir / "traces"
    if traces_dir.is_symlink():
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unsafe trace storage directory",
        )
    traces_dir.mkdir(parents=True, exist_ok=True)
    resolved = traces_dir.resolve()
    if not resolved.is_relative_to(base_dir):
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unsafe trace storage directory",
        )
    return resolved


def _open_temp_trace_file(uploads_dir: Path, trace_id: UUID) -> tuple[Path, BinaryIO]:
    traces_dir = _prepare_traces_dir(uploads_dir)
    tmp_path = traces_dir / f".{trace_id}.{uuid.uuid4().hex}.tmp"
    open_flags = os.O_CREAT | os.O_WRONLY | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(tmp_path, open_flags, 0o600)
    return tmp_path, os.fdopen(fd, "wb")


def _flush_and_fsync(handle: BinaryIO) -> None:
    handle.flush()
    os.fsync(handle.fileno())


def _unlink_path(path: Path) -> None:
    path.unlink(missing_ok=True)


def _atomic_move_trace_blob(tmp_path: Path, final_path: Path) -> None:
    if final_path.is_symlink():
        raise OSError("Refusing to overwrite symlink")
    os.replace(tmp_path, final_path)


# ---------------------------------------------------------------------------
# Endpoints
# ---------------------------------------------------------------------------


@router.get("/channels/{channel_id}/traces", response_model=ChannelTracesResponse)
async def list_channel_traces(
    channel_id: UUID,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelTracesResponse:
    """List active non-expired Hearth Traces and decayed Ember warmth for a channel."""
    channel = await _require_non_dm_channel(db, channel_id, auth)
    now = datetime.now(UTC)
    warmth, tier = compute_decayed_ember_warmth(
        float(channel.ember_score or 0.0),
        channel.ember_updated_at,
        now,
    )
    blocked_ids = await _load_blocked_peer_ids(db, auth.user.id)

    stmt = (
        select(HearthTrace)
        .where(
            HearthTrace.channel_id == channel.id,
            HearthTrace.expires_at > now,
        )
        .order_by(HearthTrace.created_at.desc())
    )
    if blocked_ids:
        stmt = stmt.where(HearthTrace.author_id.not_in(blocked_ids))
    rows = (await db.execute(stmt)).scalars().all()

    return ChannelTracesResponse(
        channel_id=channel.id,
        ember_warmth=warmth,
        ember_tier=tier,
        traces=[_trace_to_public(r) for r in rows],
    )


@router.post(
    "/channels/{channel_id}/traces",
    response_model=TracePublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_trace(
    channel_id: UUID,
    payload: CreateTraceRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TracePublic:
    """Create a zero-knowledge expiring Hearth Trace anchored to a scene surface."""
    channel = await _require_non_dm_channel(db, channel_id, auth)
    if channel.is_archived:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="channel_archived",
        )
    await acheck_rate_limit(
        request,
        "hearth_trace_create",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    if "|" in payload.surface_id:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid surface_id",
        )
    room_manifests: RoomManifestRegistry = request.app.state.room_manifests
    valid_surfaces = room_manifests.valid_trace_ids(channel.scene_id)
    if payload.surface_id not in valid_surfaces:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Unknown trace surface_id for this channel scene",
        )

    expected_blob = int(payload.expected_blob_bytes)
    if payload.trace_kind == "pin_note":
        if expected_blob != 0:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="pin_note traces must have expected_blob_bytes == 0",
            )
    else:
        max_blob = _max_blob_bytes_for_kind(payload.trace_kind)
        if expected_blob <= 0:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"{payload.trace_kind} traces must have expected_blob_bytes > 0",
            )
        if expected_blob > max_blob:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"{payload.trace_kind} blob exceeds maximum size ({max_blob} bytes)",
            )

    if payload.epoch > int(channel.current_key_epoch):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Trace epoch exceeds channel current_key_epoch",
        )

    nonce_bytes = _decode_strict_b64(
        payload.meta_nonce,
        field_name="meta_nonce",
        exact_len=AES256GCM_NONCE_LEN,
    )
    ct_bytes = _decode_strict_b64(
        payload.meta_ciphertext,
        field_name="meta_ciphertext",
        min_len=MIN_TRACE_META_CIPHERTEXT_BYTES,
        max_len=MAX_TRACE_META_CIPHERTEXT_BYTES,
    )
    sig_bytes = _decode_strict_b64(
        payload.sender_sig,
        field_name="sender_sig",
        exact_len=HYBRID_SIG_LEN,
    )

    device_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == auth.user.id,
                UserIdentityKey.device_id == payload.sender_device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if device_key is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id does not belong to an active device of the caller",
        )

    meta_aad = build_trace_meta_aad(
        str(channel.id).lower(),
        str(payload.id).lower(),
        payload.surface_id,
        str(auth.user.id).lower(),
        int(payload.epoch),
    )
    sig_input = meta_aad + b"|" + nonce_bytes + ct_bytes + b"|" + str(expected_blob).encode("ascii")
    if not await sig_verify_async(
        device_key.ik_sig_pub,
        sig_input,
        sig_bytes,
        domain_prefix=TRACE_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid hybrid signature on Hearth Trace",
        )

    now = datetime.now(UTC)
    active_count = (
        await db.execute(
            select(func.count(HearthTrace.id)).where(
                HearthTrace.channel_id == channel.id,
                HearthTrace.expires_at > now,
            )
        )
    ).scalar_one()
    if int(active_count or 0) >= MAX_ACTIVE_TRACES_PER_CHANNEL:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=(
                f"Channel has reached the maximum of {MAX_ACTIVE_TRACES_PER_CHANNEL} active traces"
            ),
        )

    if expected_blob > 0:
        _max_upload, user_quota_bytes = await get_upload_limits(db)
        used_bytes = await get_user_used_bytes(db, auth.user.id)
        if used_bytes + expected_blob > user_quota_bytes:
            raise HTTPException(
                status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                detail="User storage quota exceeded",
            )

    expires_at = now + timedelta(hours=int(payload.ttl_hours))
    trace = HearthTrace(
        id=payload.id,
        channel_id=channel.id,
        author_id=auth.user.id,
        sender_device_id=payload.sender_device_id,
        surface_id=payload.surface_id,
        trace_kind=payload.trace_kind,
        epoch=int(payload.epoch),
        meta_nonce=nonce_bytes,
        meta_ciphertext=ct_bytes,
        sender_sig=sig_bytes,
        storage_uuid_path=None,
        ciphertext_byte_size=0,
        expected_blob_bytes=expected_blob,
        blob_uploaded=(payload.trace_kind == "pin_note"),
        created_at=now,
        expires_at=expires_at,
    )
    db.add(trace)
    ember_res = await apply_channel_ember_bump(db, channel.id, EMBER_DELTA_TRACE, now=now)
    member_ids = await get_channel_member_ids(db, channel)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Trace ID already exists",
        ) from exc

    public = _trace_to_public(trace)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            public.channel_id,
            member_ids,
            "trace_created",
            public.model_dump(mode="json"),
        )
        if ember_res is not None and ember_res[2]:
            await emit_ember_warmth_updated(
                ws_hub,
                public.channel_id,
                member_ids,
                ember_res[0],
                ember_res[1],
            )
    return public


@router.put(
    "/channels/{channel_id}/traces/{trace_id}/blob",
    response_model=TracePublic,
    status_code=status.HTTP_200_OK,
)
async def upload_trace_blob(
    channel_id: UUID,
    trace_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> TracePublic:
    """Stream encrypted raw ciphertext bytes for a pending media Hearth Trace."""
    channel = await _require_non_dm_channel(db, channel_id, auth)
    if channel.is_archived:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="channel_archived",
        )
    await acheck_rate_limit(
        request,
        "hearth_trace_blob_upload",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    now = datetime.now(UTC)

    trace = await db.get(HearthTrace, trace_id)
    if trace is None or trace.channel_id != channel.id or _ensure_utc(trace.expires_at) <= now:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trace not found",
        )
    if trace.author_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the trace author can upload its encrypted blob",
        )
    if trace.trace_kind == "pin_note" or int(trace.expected_blob_bytes) <= 0:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="pin_note traces do not accept a blob upload",
        )
    if trace.blob_uploaded:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Trace blob has already been uploaded",
        )

    expected_bytes = int(trace.expected_blob_bytes)
    max_blob = _max_blob_bytes_for_kind(trace.trace_kind)
    if expected_bytes > max_blob:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"{trace.trace_kind} blob exceeds maximum size ({max_blob} bytes)",
        )

    _max_upload, user_quota_bytes = await get_upload_limits(db)
    used_bytes = await get_user_used_bytes(db, auth.user.id, exclude_trace_id=trace.id)
    if used_bytes + expected_bytes > user_quota_bytes:
        raise HTTPException(
            status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
            detail="User storage quota exceeded",
        )

    content_length = _parse_content_length(request)
    if content_length is not None:
        if content_length > max_blob:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail=f"{trace.trace_kind} blob exceeds maximum size ({max_blob} bytes)",
            )
        if content_length != expected_bytes:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Blob byte length must match expected_blob_bytes",
            )

    cfg: Settings = request.app.state.settings
    rel_path = f"traces/{trace.id}.enc"
    await asyncio.to_thread(_prepare_traces_dir, cfg.uploads_dir)
    final_path = resolve_safe_upload_path(cfg.uploads_dir, rel_path)
    if final_path is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Unsafe trace storage path",
        )

    tmp_path, handle = await asyncio.to_thread(_open_temp_trace_file, cfg.uploads_dir, trace.id)
    total_bytes = 0
    write_buf = bytearray()
    moved = False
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
                    if next_total > max_blob:
                        raise HTTPException(
                            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                            detail=(
                                f"{trace.trace_kind} blob exceeds maximum size ({max_blob} bytes)"
                            ),
                        )
                    if next_total > expected_bytes:
                        raise HTTPException(
                            status_code=status.HTTP_400_BAD_REQUEST,
                            detail="Blob byte length must match expected_blob_bytes",
                        )
                    write_buf.extend(chunk)
                    total_bytes = next_total
                    if len(write_buf) >= UPLOAD_WRITE_BUFFER_BYTES:
                        await asyncio.to_thread(handle.write, bytes(write_buf))
                        write_buf.clear()

            if total_bytes != expected_bytes:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail="Blob byte length must match expected_blob_bytes",
                )
            if write_buf:
                await asyncio.to_thread(handle.write, bytes(write_buf))
                write_buf.clear()
            await asyncio.to_thread(_flush_and_fsync, handle)
        finally:
            await asyncio.to_thread(handle.close)

        claim_res = await db.execute(
            update(HearthTrace)
            .where(
                HearthTrace.id == trace.id,
                HearthTrace.blob_uploaded.is_(False),
            )
            .values(
                blob_uploaded=True,
                ciphertext_byte_size=total_bytes,
                storage_uuid_path=rel_path,
            )
        )
        if int(claim_res.rowcount or 0) != 1:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Trace blob has already been uploaded",
            )

        await asyncio.to_thread(_atomic_move_trace_blob, tmp_path, final_path)
        moved = True
        await db.commit()
    except BaseException:
        if not moved:
            await asyncio.to_thread(_unlink_path, tmp_path)
        raise

    await db.refresh(trace)
    public = _trace_to_public(trace)
    member_ids = await get_channel_member_ids(db, channel)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            public.channel_id,
            member_ids,
            "trace_updated",
            public.model_dump(mode="json"),
        )
    return public


@router.get("/channels/{channel_id}/traces/{trace_id}/blob")
async def download_trace_blob(
    channel_id: UUID,
    trace_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    """Stream encrypted opaque blob bytes for an authorized Hearth Trace."""
    channel = await _require_non_dm_channel(db, channel_id, auth)
    now = datetime.now(UTC)

    trace = await db.get(HearthTrace, trace_id)
    if trace is None or trace.channel_id != channel.id or _ensure_utc(trace.expires_at) <= now:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trace blob not found",
        )
    blocked_ids = await _load_blocked_peer_ids(db, auth.user.id)
    if trace.author_id in blocked_ids:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trace blob not found",
        )
    if not trace.blob_uploaded or not trace.storage_uuid_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trace blob not uploaded",
        )

    cfg: Settings = request.app.state.settings
    file_path = resolve_safe_upload_path(cfg.uploads_dir, trace.storage_uuid_path)
    if file_path is None or not file_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trace blob not found",
        )

    file_size = file_path.stat().st_size
    headers: dict[str, Any] = {
        **_BLOB_DOWNLOAD_HEADERS,
        "Content-Length": str(file_size),
    }
    return StreamingResponse(
        _iter_file_chunks(file_path),
        media_type="application/octet-stream",
        headers=headers,
    )


@router.delete(
    "/channels/{channel_id}/traces/{trace_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_trace(
    channel_id: UUID,
    trace_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Delete a Hearth Trace (author or moderator/admin/owner) and unlink its blob."""
    channel = await _require_non_dm_channel(db, channel_id, auth)
    trace = await db.get(HearthTrace, trace_id)
    if trace is None or trace.channel_id != channel.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Trace not found",
        )
    if trace.author_id != auth.user.id and auth.user.role not in STAFF_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the trace author or staff can delete this trace",
        )

    stored_path = trace.storage_uuid_path
    member_ids = await get_channel_member_ids(db, channel)
    cfg: Settings = request.app.state.settings

    await db.delete(trace)
    await db.commit()
    await db.close()

    if stored_path:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "trace_deleted",
            {
                "channel_id": str(channel_id),
                "trace_id": str(trace_id),
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

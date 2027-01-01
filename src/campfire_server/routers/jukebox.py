"""Zero-knowledge encrypted jukebox audio track endpoints (``.ogg.enc``)."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Annotated
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    BotChannelGrant,
    Channel,
    ChannelMember,
    CustomJukeboxTrack,
)
from campfire_server.federation.service import list_guest_accessible_channels
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    JUKEBOX_SIG_DOMAIN,
    build_jukebox_sig_payload,
    sig_verify_async,
)
from campfire_server.routers.channels import (
    ensure_channel_access,
    require_active_device,
)
from campfire_server.routers.rooms import get_channel_member_ids
from campfire_server.security.blobs import (
    build_download_headers,
    iter_file_chunks,
    normalize_sha384_hex,
    resolve_safe_upload_path,
    safe_unlink_upload,
    stream_request_to_verified_blob,
)
from campfire_server.security.deps import (
    AuthContext,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.jukebox")

router = APIRouter(prefix="/api/v1", tags=["jukebox"])

_MAX_JUKEBOX_BLOB_BYTES = 15 * 1024 * 1024  # 15 MiB
_MAX_TITLE_CIPHERTEXT_BYTES = 1024
_MAX_WRAPPED_FEK_BYTES = 1024


class CreateJukeboxTrackRequest(BaseModel):
    """Strict ciphertext-only jukebox track metadata payload."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    channel_id: UUID | None = None
    title_ciphertext_b64: str
    title_nonce_b64: str
    duration_ms: Annotated[int, Field(ge=1000, le=1_800_000)]
    epoch: Annotated[int, Field(ge=1)]
    wrapped_fek_b64: str
    nonce_b64: str
    blob_sha384: str
    sender_device_id: UUID
    sender_sig_b64: str


class JukeboxTrackPublic(BaseModel):
    """Public metadata for an encrypted jukebox track (ciphertext title & wrapped FEK)."""

    id: UUID
    channel_id: UUID | None = None
    title_ciphertext_b64: str
    title_nonce_b64: str
    duration_ms: int
    has_blob: bool
    ciphertext_byte_size: int
    epoch: int
    wrapped_fek_b64: str
    nonce_b64: str
    blob_sha384: str
    sender_device_id: UUID
    sender_sig_b64: str
    created_by: UUID | None = None
    created_at: datetime


def _track_to_public(row: CustomJukeboxTrack) -> JukeboxTrackPublic:
    return JukeboxTrackPublic(
        id=row.id,
        channel_id=row.channel_id,
        title_ciphertext_b64=b64_encode(row.title_ciphertext),
        title_nonce_b64=b64_encode(row.title_nonce),
        duration_ms=row.duration_ms,
        has_blob=bool(row.storage_uuid_path),
        ciphertext_byte_size=int(row.ciphertext_byte_size or 0),
        epoch=row.epoch,
        wrapped_fek_b64=b64_encode(row.wrapped_fek),
        nonce_b64=b64_encode(row.nonce),
        blob_sha384=row.blob_sha384,
        sender_device_id=row.sender_device_id,
        sender_sig_b64=b64_encode(row.sender_sig),
        created_by=row.created_by,
        created_at=row.created_at,
    )


async def _broadcast_jukebox_update(
    ws_hub: AppWsHub | None,
    *,
    action: str,
    track_id: UUID,
    channel_id: UUID | None,
    member_ids: set[str] | None,
    has_blob: bool,
) -> None:
    if ws_hub is None:
        return
    payload = {
        "action": action,
        "track_id": str(track_id),
        "channel_id": str(channel_id) if channel_id is not None else None,
        "has_blob": has_blob,
    }
    if channel_id is None:
        await ws_hub.broadcast_all("jukebox_updated", payload)
    else:
        await ws_hub.broadcast_channel(channel_id, member_ids, "jukebox_updated", payload)


@router.get("/jukebox/tracks", response_model=list[JukeboxTrackPublic])
async def list_jukebox_tracks(
    channel_id: UUID | None = Query(default=None),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[JukeboxTrackPublic]:
    if channel_id is not None:
        await ensure_channel_access(
            db,
            channel_id,
            auth.user.id,
            is_bot=bool(auth.user.is_bot or auth.is_bot_token),
            scoped_channel_id=auth.scoped_channel_id,
        )
        is_guest = bool(auth.role == "guest" or auth.user.is_remote)
        if is_guest:
            stmt = (
                select(CustomJukeboxTrack)
                .where(CustomJukeboxTrack.channel_id == channel_id)
                .order_by(CustomJukeboxTrack.created_at.asc(), CustomJukeboxTrack.id.asc())
            )
        else:
            stmt = (
                select(CustomJukeboxTrack)
                .where(
                    or_(
                        CustomJukeboxTrack.channel_id.is_(None),
                        CustomJukeboxTrack.channel_id == channel_id,
                    )
                )
                .order_by(CustomJukeboxTrack.created_at.asc(), CustomJukeboxTrack.id.asc())
            )
    elif auth.user.is_bot or auth.is_bot_token:
        granted_ids = select(BotChannelGrant.channel_id).where(
            BotChannelGrant.bot_user_id == auth.user.id
        )
        stmt = (
            select(CustomJukeboxTrack)
            .where(
                or_(
                    CustomJukeboxTrack.channel_id.is_(None),
                    CustomJukeboxTrack.channel_id.in_(granted_ids),
                )
            )
            .order_by(CustomJukeboxTrack.created_at.asc(), CustomJukeboxTrack.id.asc())
        )
    elif auth.role == "guest" or auth.user.is_remote:
        guest_channels = await list_guest_accessible_channels(db, auth.user)
        if auth.scoped_channel_id is not None:
            guest_channels = [ch for ch in guest_channels if ch.id == auth.scoped_channel_id]
        if not guest_channels:
            return []
        allowed_ids = [ch.id for ch in guest_channels]
        stmt = (
            select(CustomJukeboxTrack)
            .where(CustomJukeboxTrack.channel_id.in_(allowed_ids))
            .order_by(CustomJukeboxTrack.created_at.asc(), CustomJukeboxTrack.id.asc())
        )
    else:
        member_private_ids = select(ChannelMember.channel_id).where(
            ChannelMember.user_id == auth.user.id
        )
        accessible_ids = select(Channel.id).where(
            Channel.type != "dm",
            or_(
                Channel.is_private.is_(False),
                Channel.id.in_(member_private_ids),
            ),
        )
        stmt = (
            select(CustomJukeboxTrack)
            .where(
                or_(
                    CustomJukeboxTrack.channel_id.is_(None),
                    CustomJukeboxTrack.channel_id.in_(accessible_ids),
                )
            )
            .order_by(CustomJukeboxTrack.created_at.asc(), CustomJukeboxTrack.id.asc())
        )
    rows = (await db.execute(stmt)).scalars().all()
    return [_track_to_public(row) for row in rows]


@router.post(
    "/admin/jukebox/tracks",
    response_model=JukeboxTrackPublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_jukebox_track(
    payload: CreateJukeboxTrackRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> JukeboxTrackPublic:
    await acheck_rate_limit(
        request,
        "jukebox_track_create",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)

    member_ids: set[str] | None = None
    if payload.channel_id is not None:
        channel = await db.get(Channel, payload.channel_id)
        if channel is None or channel.type == "dm":
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Channel not found",
            )
        member_ids = await get_channel_member_ids(db, channel)

    title_ct = decode_b64_bytes(
        payload.title_ciphertext_b64,
        field_name="title_ciphertext_b64",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_TITLE_CIPHERTEXT_BYTES,
    )
    title_nonce = decode_b64_bytes(
        payload.title_nonce_b64,
        field_name="title_nonce_b64",
        exact_len=AES256GCM_NONCE_LEN,
    )
    wrapped_fek = decode_b64_bytes(
        payload.wrapped_fek_b64,
        field_name="wrapped_fek_b64",
        min_len=AES256GCM_TAG_LEN,
        max_len=_MAX_WRAPPED_FEK_BYTES,
    )
    nonce = decode_b64_bytes(
        payload.nonce_b64,
        field_name="nonce_b64",
        exact_len=AES256GCM_NONCE_LEN,
    )
    blob_sha384 = normalize_sha384_hex(payload.blob_sha384, field_name="blob_sha384")
    sender_sig = decode_b64_bytes(
        payload.sender_sig_b64,
        field_name="sender_sig_b64",
        exact_len=HYBRID_SIG_LEN,
    )

    sig_payload = build_jukebox_sig_payload(
        str(payload.id),
        str(payload.channel_id) if payload.channel_id is not None else None,
        payload.epoch,
        payload.duration_ms,
        blob_sha384,
        title_ciphertext=title_ct,
        title_nonce=title_nonce,
        wrapped_fek=wrapped_fek,
        nonce=nonce,
    )
    if not await sig_verify_async(
        sender_key.ik_sig_pub,
        sig_payload,
        sender_sig,
        domain_prefix=JUKEBOX_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig signature over jukebox track metadata",
        )

    existing = await db.get(CustomJukeboxTrack, payload.id)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Jukebox track ID already exists",
        )

    row = CustomJukeboxTrack(
        id=payload.id,
        channel_id=payload.channel_id,
        title_ciphertext=title_ct,
        title_nonce=title_nonce,
        duration_ms=payload.duration_ms,
        storage_uuid_path=None,
        ciphertext_byte_size=0,
        epoch=payload.epoch,
        wrapped_fek=wrapped_fek,
        nonce=nonce,
        blob_sha384=blob_sha384,
        sender_device_id=payload.sender_device_id,
        sender_sig=sender_sig,
        created_by=auth.user.id,
    )
    db.add(row)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Jukebox track ID already exists",
        ) from exc

    await db.refresh(row)
    public = _track_to_public(row)
    await db.close()

    await _broadcast_jukebox_update(
        getattr(request.app.state, "ws_hub", None),
        action="created",
        track_id=public.id,
        channel_id=public.channel_id,
        member_ids=member_ids,
        has_blob=False,
    )
    return public


@router.post(
    "/admin/jukebox/tracks/{track_id}/blob",
    response_model=JukeboxTrackPublic,
)
async def upload_jukebox_track_blob(
    track_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> JukeboxTrackPublic:
    await acheck_rate_limit(
        request,
        "jukebox_blob_upload",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    row = await db.get(CustomJukeboxTrack, track_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Jukebox track not found",
        )
    expected_sha384 = row.blob_sha384
    old_path = row.storage_uuid_path
    channel_id = row.channel_id
    rel_path = f"jukebox/{track_id}.ogg.enc"
    # Release DB connection before potentially slow streaming upload.
    await db.close()

    cfg: Settings = request.app.state.settings
    total_bytes = await stream_request_to_verified_blob(
        request,
        cfg.uploads_dir,
        rel_path,
        max_bytes=_MAX_JUKEBOX_BLOB_BYTES,
        expected_sha384=expected_sha384,
        exceeded_label="Jukebox track",
    )

    member_ids: set[str] | None = None
    session_factory = request.app.state.db_session_factory
    async with session_factory() as update_db:
        refreshed = await update_db.get(CustomJukeboxTrack, track_id)
        if refreshed is None:
            await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, rel_path)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Jukebox track not found",
            )
        refreshed.storage_uuid_path = rel_path
        refreshed.ciphertext_byte_size = total_bytes
        await update_db.commit()
        await update_db.refresh(refreshed)
        if refreshed.channel_id is not None:
            ch = await update_db.get(Channel, refreshed.channel_id)
            if ch is not None:
                member_ids = await get_channel_member_ids(update_db, ch)
        public = _track_to_public(refreshed)

    if old_path and old_path != rel_path:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, old_path)

    await _broadcast_jukebox_update(
        getattr(request.app.state, "ws_hub", None),
        action="blob_uploaded",
        track_id=public.id,
        channel_id=channel_id,
        member_ids=member_ids,
        has_blob=True,
    )
    return public


@router.get("/jukebox/tracks/{track_id}/blob")
async def get_jukebox_track_blob(
    track_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    row = await db.get(CustomJukeboxTrack, track_id)
    if row is None or not row.storage_uuid_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Jukebox track blob not found",
        )
    if row.channel_id is not None:
        await ensure_channel_access(
            db,
            row.channel_id,
            auth.user.id,
            is_bot=bool(auth.user.is_bot or auth.is_bot_token),
            scoped_channel_id=auth.scoped_channel_id,
        )
    elif auth.role == "guest" or auth.user.is_remote:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Guests cannot download global jukebox tracks",
        )
    cfg: Settings = request.app.state.settings
    blob_path = resolve_safe_upload_path(cfg.uploads_dir, row.storage_uuid_path)
    if blob_path is None or not blob_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Jukebox track blob not found",
        )
    await db.close()
    return StreamingResponse(
        iter_file_chunks(blob_path),
        media_type="application/octet-stream",
        headers=build_download_headers(f"{track_id}.ogg.enc"),
    )


@router.delete(
    "/admin/jukebox/tracks/{track_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_jukebox_track(
    track_id: UUID,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    del auth
    row = await db.get(CustomJukeboxTrack, track_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Jukebox track not found",
        )
    stored_path = row.storage_uuid_path
    channel_id = row.channel_id
    member_ids: set[str] | None = None
    if channel_id is not None:
        ch = await db.get(Channel, channel_id)
        if ch is not None:
            member_ids = await get_channel_member_ids(db, ch)
    cfg: Settings = request.app.state.settings

    await db.delete(row)
    await db.commit()
    await db.close()

    if stored_path:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)

    await _broadcast_jukebox_update(
        getattr(request.app.state, "ws_hub", None),
        action="deleted",
        track_id=track_id,
        channel_id=channel_id,
        member_ids=member_ids,
        has_blob=False,
    )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

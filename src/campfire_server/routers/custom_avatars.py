"""User-owned encrypted custom avatar asset endpoints (VRM/GLB/2D spritesheets)."""

from __future__ import annotations

import asyncio
import logging
from datetime import datetime
from typing import Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import CustomAvatarAsset, User
from campfire_server.pqc import (
    AVATAR_ASSET_SIG_DOMAIN,
    HYBRID_SIG_LEN,
    build_avatar_asset_sig_payload,
    sig_verify_async,
)
from campfire_server.routers.attachments import get_upload_limits, get_user_used_bytes
from campfire_server.routers.channels import require_active_device
from campfire_server.security.blobs import (
    build_download_headers,
    iter_file_chunks,
    normalize_sha384_hex,
    resolve_safe_upload_path,
    safe_unlink_upload,
    stream_request_to_verified_blob,
    validate_json_bounds,
)
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes

logger = logging.getLogger("campfire_server.routers.custom_avatars")

router = APIRouter(prefix="/api/v1/avatars/assets", tags=["custom-avatars"])

_MAX_AVATAR_ASSET_BLOB_BYTES = 8 * 1024 * 1024  # 8 MiB
_MAX_ASSETS_PER_USER = 10
_MAX_WRAPPED_KEY_META_BYTES = 4096
_MAX_WRAPPED_KEY_META_DEPTH = 4

AvatarAssetKind = Literal["vrm_3d", "glb_3d", "sheet_2d"]


class CreateAvatarAssetRequest(BaseModel):
    """Strict ciphertext-only custom avatar asset registration payload."""

    model_config = ConfigDict(extra="forbid")

    id: UUID
    asset_kind: AvatarAssetKind
    blob_sha384: str
    wrapped_key_meta: dict[str, Any] = Field(default_factory=dict)
    sender_device_id: UUID
    sender_sig_b64: str


class AvatarAssetPublic(BaseModel):
    """Public metadata for an encrypted custom avatar asset."""

    id: UUID
    owner_id: UUID
    asset_kind: AvatarAssetKind
    has_blob: bool
    ciphertext_byte_size: int
    blob_sha384: str
    wrapped_key_meta: dict[str, Any]
    sender_device_id: UUID
    sender_sig_b64: str
    created_at: datetime


def _asset_to_public(row: CustomAvatarAsset) -> AvatarAssetPublic:
    return AvatarAssetPublic(
        id=row.id,
        owner_id=row.owner_id,
        asset_kind=row.asset_kind,  # type: ignore[arg-type]
        has_blob=bool(row.storage_uuid_path),
        ciphertext_byte_size=int(row.ciphertext_byte_size or 0),
        blob_sha384=row.blob_sha384,
        wrapped_key_meta=(
            row.wrapped_key_meta_json if isinstance(row.wrapped_key_meta_json, dict) else {}
        ),
        sender_device_id=row.sender_device_id,
        sender_sig_b64=b64_encode(row.sender_sig),
        created_at=row.created_at,
    )


async def _get_user_avatar_quota_remaining(
    db: AsyncSession,
    user_id: UUID,
    *,
    exclude_asset_id: UUID,
) -> int:
    _, user_quota_bytes = await get_upload_limits(db)
    used_total = await get_user_used_bytes(
        db, user_id, exclude_avatar_asset_id=exclude_asset_id
    )
    return max(0, user_quota_bytes - used_total)


@router.get("", response_model=list[AvatarAssetPublic])
async def list_avatar_assets(
    owner_id: UUID | None = Query(default=None),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[AvatarAssetPublic]:
    ensure_not_bot(auth, "Bots cannot list custom avatar assets")
    ensure_not_guest(auth, "Guests cannot use custom avatar assets")
    target_owner_id = owner_id if owner_id is not None else auth.user.id
    rows = (
        await db.execute(
            select(CustomAvatarAsset)
            .where(CustomAvatarAsset.owner_id == target_owner_id)
            .order_by(CustomAvatarAsset.created_at.asc(), CustomAvatarAsset.id.asc())
        )
    ).scalars().all()
    return [_asset_to_public(row) for row in rows]


@router.post("", response_model=AvatarAssetPublic, status_code=status.HTTP_201_CREATED)
async def create_avatar_asset(
    payload: CreateAvatarAssetRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AvatarAssetPublic:
    ensure_not_bot(auth, "Bots cannot upload custom avatar assets")
    ensure_not_guest(auth, "Guests cannot use custom avatar assets")
    await acheck_rate_limit(
        request,
        "avatar_asset_create",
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

    wrapped_key_meta = validate_json_bounds(
        payload.wrapped_key_meta,
        field_name="wrapped_key_meta",
        max_bytes=_MAX_WRAPPED_KEY_META_BYTES,
        max_depth=_MAX_WRAPPED_KEY_META_DEPTH,
    )
    blob_sha384 = normalize_sha384_hex(payload.blob_sha384, field_name="blob_sha384")
    sender_sig = decode_b64_bytes(
        payload.sender_sig_b64,
        field_name="sender_sig_b64",
        exact_len=HYBRID_SIG_LEN,
    )

    sig_payload = build_avatar_asset_sig_payload(
        str(payload.id),
        str(auth.user.id),
        payload.asset_kind,
        blob_sha384,
    )
    if not await sig_verify_async(
        sender_key.ik_sig_pub,
        sig_payload,
        sender_sig,
        domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig signature over custom avatar asset metadata",
        )

    existing = await db.get(CustomAvatarAsset, payload.id)
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Avatar asset ID already exists",
        )

    # Serialize the per-user asset cap check against concurrent registrations.
    await db.execute(select(User.id).where(User.id == auth.user.id).with_for_update())
    owned_count = (
        await db.execute(
            select(func.count(CustomAvatarAsset.id)).where(
                CustomAvatarAsset.owner_id == auth.user.id
            )
        )
    ).scalar_one()
    if int(owned_count or 0) >= _MAX_ASSETS_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Maximum of {_MAX_ASSETS_PER_USER} custom avatar assets per user reached",
        )

    row = CustomAvatarAsset(
        id=payload.id,
        owner_id=auth.user.id,
        asset_kind=payload.asset_kind,
        storage_uuid_path=None,
        ciphertext_byte_size=0,
        blob_sha384=blob_sha384,
        wrapped_key_meta_json=wrapped_key_meta,
        sender_device_id=payload.sender_device_id,
        sender_sig=sender_sig,
    )
    db.add(row)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Avatar asset ID already exists",
        ) from exc

    await db.refresh(row)
    return _asset_to_public(row)


@router.post("/{asset_id}/blob", response_model=AvatarAssetPublic)
async def upload_avatar_asset_blob(
    asset_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AvatarAssetPublic:
    ensure_not_bot(auth, "Bots cannot upload custom avatar assets")
    ensure_not_guest(auth, "Guests cannot use custom avatar assets")
    await acheck_rate_limit(
        request,
        "avatar_asset_blob_upload",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    row = await db.get(CustomAvatarAsset, asset_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom avatar asset not found",
        )
    if row.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the asset owner can upload this blob",
        )

    owner_id = auth.user.id
    _, user_quota_bytes = await get_upload_limits(db)
    quota_remaining = await _get_user_avatar_quota_remaining(
        db, owner_id, exclude_asset_id=asset_id
    )
    expected_sha384 = row.blob_sha384
    old_path = row.storage_uuid_path
    rel_path = f"avatars/{asset_id}.enc"
    # Release DB connection before potentially slow streaming upload.
    await db.close()

    cfg: Settings = request.app.state.settings
    total_bytes = await stream_request_to_verified_blob(
        request,
        cfg.uploads_dir,
        rel_path,
        max_bytes=_MAX_AVATAR_ASSET_BLOB_BYTES,
        expected_sha384=expected_sha384,
        max_quota_remaining=quota_remaining,
        exceeded_label="Custom avatar asset",
        quota_detail="User storage quota exceeded",
    )

    session_factory = request.app.state.db_session_factory
    async with session_factory() as update_db:
        # Serialize unified quota checks per user inside the post-stream commit transaction.
        await update_db.execute(select(User.id).where(User.id == owner_id).with_for_update())
        refreshed = await update_db.get(CustomAvatarAsset, asset_id)
        if refreshed is None:
            await update_db.rollback()
            await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, rel_path)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Custom avatar asset not found",
            )
        used_now = await get_user_used_bytes(
            update_db, owner_id, exclude_avatar_asset_id=asset_id
        )
        if used_now + total_bytes > user_quota_bytes:
            await update_db.rollback()
            await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, rel_path)
            raise HTTPException(
                status_code=status.HTTP_507_INSUFFICIENT_STORAGE,
                detail="User storage quota exceeded",
            )
        refreshed.storage_uuid_path = rel_path
        refreshed.ciphertext_byte_size = total_bytes
        await update_db.commit()
        await update_db.refresh(refreshed)
        public = _asset_to_public(refreshed)

    if old_path and old_path != rel_path:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, old_path)

    return public


@router.get("/{asset_id}/blob")
async def get_avatar_asset_blob(
    asset_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    ensure_not_bot(auth, "Bots cannot download custom avatar assets")
    ensure_not_guest(auth, "Guests cannot use custom avatar assets")
    row = await db.get(CustomAvatarAsset, asset_id)
    if row is None or not row.storage_uuid_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom avatar asset blob not found",
        )
    cfg: Settings = request.app.state.settings
    blob_path = resolve_safe_upload_path(cfg.uploads_dir, row.storage_uuid_path)
    if blob_path is None or not blob_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom avatar asset blob not found",
        )
    await db.close()
    return StreamingResponse(
        iter_file_chunks(blob_path),
        media_type="application/octet-stream",
        headers=build_download_headers(f"{asset_id}.enc"),
    )


@router.delete("/{asset_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_avatar_asset(
    asset_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    ensure_not_bot(auth, "Bots cannot delete custom avatar assets")
    ensure_not_guest(auth, "Guests cannot use custom avatar assets")
    row = await db.get(CustomAvatarAsset, asset_id)
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom avatar asset not found",
        )
    if row.owner_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only the asset owner can delete this avatar asset",
        )
    stored_path = row.storage_uuid_path
    cfg: Settings = request.app.state.settings

    await db.delete(row)
    await db.commit()
    await db.close()

    if stored_path:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)

    return Response(status_code=status.HTTP_204_NO_CONTENT)

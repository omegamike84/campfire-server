"""Zero-knowledge custom room manifest and encrypted ``.cfroom.enc`` pack endpoints."""

from __future__ import annotations

import asyncio
import logging
import re
from datetime import datetime
from typing import Annotated, Any, Literal
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import Channel, CustomRoom
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    ROOM_PACK_SIG_DOMAIN,
    build_room_pack_sig_payload,
    sig_verify_async,
)
from campfire_server.rooms.manifests import (
    _ELEMENT_ID_RE,
    _SCENE_ID_RE,
    _TAG_RE,
    RoomManifestRegistry,
    manifest_from_custom_room,
)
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
    ensure_not_guest,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.custom_rooms")

router = APIRouter(prefix="/api/v1", tags=["custom-rooms"])

_WORKSHOP_ID_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,128}$")
_MAX_ROOM_BLOB_BYTES = 32 * 1024 * 1024  # 32 MiB
_MAX_WRAPPED_FEK_BYTES = 1024
_MAX_MANIFEST_ITEMS = 64
_MAX_MANIFEST_JSON_BYTES = 64 * 1024
_STRUCTURAL_FIELDS = ("spawns", "seats", "screens", "audio_zones")

RoomSourceType = Literal["server_e2ee", "workshop"]
RoomRendererType = Literal["3d", "2d"]


class CreateCustomRoomRequest(BaseModel):
    """Strict metadata payload for registering a custom Campfire room."""

    model_config = ConfigDict(extra="forbid")

    scene_id: str
    source: RoomSourceType
    renderer: RoomRendererType
    display_name: Annotated[str, Field(min_length=1, max_length=80)]
    theme_tag: Annotated[str, Field(min_length=1, max_length=64)]
    tile_size: int | None = None
    mood_preset: str | None = Field(default=None, max_length=32)
    max_occupants: Annotated[int, Field(ge=2, le=16)] = 16
    manifest: dict[str, Any] = Field(default_factory=dict)
    workshop_id: str | None = Field(default=None, max_length=128)
    scene_sha384: str
    epoch: Annotated[int, Field(ge=1)] = 1
    wrapped_fek_b64: str | None = None
    nonce_b64: str | None = None
    sender_device_id: UUID
    sender_sig_b64: str


class CustomRoomPublic(BaseModel):
    """Public metadata for a registered custom room (ciphertext keys only)."""

    id: UUID
    scene_id: str
    source: RoomSourceType
    renderer: RoomRendererType
    display_name: str
    theme_tag: str
    tile_size: int | None = None
    mood_preset: str | None = None
    max_occupants: int
    manifest: dict[str, Any]
    workshop_id: str | None = None
    scene_sha384: str
    has_blob: bool
    ciphertext_byte_size: int
    epoch: int
    wrapped_fek_b64: str | None = None
    nonce_b64: str | None = None
    sender_device_id: UUID
    sender_sig_b64: str
    created_by: UUID | None = None
    created_at: datetime


def _room_to_public(row: CustomRoom) -> CustomRoomPublic:
    return CustomRoomPublic(
        id=row.id,
        scene_id=row.scene_id,
        source=row.source,  # type: ignore[arg-type]
        renderer=row.renderer,  # type: ignore[arg-type]
        display_name=row.display_name,
        theme_tag=row.theme_tag,
        tile_size=row.tile_size,
        mood_preset=row.mood_preset,
        max_occupants=row.max_occupants,
        manifest=row.manifest_json if isinstance(row.manifest_json, dict) else {},
        workshop_id=row.workshop_id,
        scene_sha384=row.scene_sha384,
        has_blob=bool(row.storage_uuid_path),
        ciphertext_byte_size=int(row.ciphertext_byte_size or 0),
        epoch=row.epoch,
        wrapped_fek_b64=b64_encode(row.wrapped_fek) if row.wrapped_fek is not None else None,
        nonce_b64=b64_encode(row.nonce) if row.nonce is not None else None,
        sender_device_id=row.sender_device_id,
        sender_sig_b64=b64_encode(row.sender_sig),
        created_by=row.created_by,
        created_at=row.created_at,
    )


def _validate_manifest_structure(manifest: dict[str, Any], *, scene_id: str) -> dict[str, Any]:
    validated = validate_json_bounds(
        manifest,
        field_name="manifest",
        max_bytes=_MAX_MANIFEST_JSON_BYTES,
        max_depth=6,
    )
    cleaned = dict(validated)
    if "scene_id" in cleaned and cleaned["scene_id"] != scene_id:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="manifest.scene_id must match payload.scene_id",
        )
    cleaned["scene_id"] = scene_id
    for field_name in _STRUCTURAL_FIELDS:
        if field_name not in cleaned or cleaned[field_name] is None:
            continue
        entries = cleaned[field_name]
        if not isinstance(entries, list):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"manifest.{field_name} must be a list",
            )
        if len(entries) > _MAX_MANIFEST_ITEMS:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=f"manifest.{field_name} must contain at most {_MAX_MANIFEST_ITEMS} items",
            )
        seen_ids: set[str] = set()
        for entry in entries:
            if not isinstance(entry, dict):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Each entry in manifest.{field_name} must be an object",
                )
            raw_id = entry.get("id")
            if not isinstance(raw_id, str) or not _ELEMENT_ID_RE.fullmatch(raw_id):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Invalid id in manifest.{field_name}",
                )
            if raw_id in seen_ids:
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail=f"Duplicate id {raw_id!r} in manifest.{field_name}",
                )
            seen_ids.add(raw_id)
    return cleaned


@router.get("/custom-rooms", response_model=list[CustomRoomPublic])
async def list_custom_rooms(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[CustomRoomPublic]:
    ensure_not_guest(auth, "Guests cannot list custom room packs")
    rows = (
        await db.execute(select(CustomRoom).order_by(CustomRoom.scene_id.asc()))
    ).scalars().all()
    return [_room_to_public(row) for row in rows]


@router.post(
    "/admin/custom-rooms",
    response_model=CustomRoomPublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_custom_room(
    payload: CreateCustomRoomRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> CustomRoomPublic:
    await acheck_rate_limit(
        request,
        "custom_room_create",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if not _SCENE_ID_RE.fullmatch(payload.scene_id):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="scene_id must match ^[a-z0-9_]{1,64}$",
        )
    if not _TAG_RE.fullmatch(payload.theme_tag):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="theme_tag must match ^[a-z0-9_-]{1,64}$",
        )
    display_name = payload.display_name.strip()
    if not display_name:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="display_name must not be empty",
        )
    if payload.tile_size is not None and payload.tile_size not in (16, 32):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="tile_size must be 16 or 32 when provided",
        )
    mood_preset = payload.mood_preset.strip() if payload.mood_preset else None
    if mood_preset is not None and not _TAG_RE.fullmatch(mood_preset):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="mood_preset must match ^[a-z0-9_-]{1,32}$",
        )

    manifests: RoomManifestRegistry = request.app.state.room_manifests
    if manifests.is_builtin(payload.scene_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"scene_id '{payload.scene_id}' collides with a built-in scene",
        )

    workshop_id: str | None = payload.workshop_id.strip() if payload.workshop_id else None
    wrapped_fek: bytes | None = None
    nonce: bytes | None = None
    if payload.source == "workshop":
        if not workshop_id or not _WORKSHOP_ID_RE.fullmatch(workshop_id):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=(
                    "workshop_id matching ^[a-zA-Z0-9_.-]{1,128}$ is required for workshop rooms"
                ),
            )
    else:
        if not payload.wrapped_fek_b64 or not payload.nonce_b64:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="wrapped_fek_b64 and nonce_b64 are required for server_e2ee rooms",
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

    scene_sha384 = normalize_sha384_hex(payload.scene_sha384, field_name="scene_sha384")
    cleaned_manifest = _validate_manifest_structure(payload.manifest, scene_id=payload.scene_id)

    if payload.sender_device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="sender_device_id must match the authenticated device",
        )
    sender_key = await require_active_device(db, auth.user.id, payload.sender_device_id)
    sender_sig = decode_b64_bytes(
        payload.sender_sig_b64, field_name="sender_sig_b64", exact_len=HYBRID_SIG_LEN
    )
    sig_payload = build_room_pack_sig_payload(
        payload.scene_id,
        payload.source,
        payload.renderer,
        scene_sha384,
        workshop_id,
        manifest=payload.manifest,
        wrapped_fek=wrapped_fek,
        nonce=nonce,
    )
    if not await sig_verify_async(
        sender_key.ik_sig_pub,
        sig_payload,
        sender_sig,
        domain_prefix=ROOM_PACK_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid sender_sig signature over custom room metadata",
        )

    existing = (
        await db.execute(select(CustomRoom.id).where(CustomRoom.scene_id == payload.scene_id))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Custom room '{payload.scene_id}' already exists",
        )

    row = CustomRoom(
        scene_id=payload.scene_id,
        source=payload.source,
        renderer=payload.renderer,
        display_name=display_name,
        theme_tag=payload.theme_tag,
        tile_size=payload.tile_size,
        mood_preset=mood_preset,
        max_occupants=payload.max_occupants,
        manifest_json=cleaned_manifest,
        workshop_id=workshop_id,
        scene_sha384=scene_sha384,
        storage_uuid_path=None,
        ciphertext_byte_size=0,
        epoch=payload.epoch,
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
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Custom room '{payload.scene_id}' already exists",
        ) from exc

    await db.refresh(row)
    manifests.register_custom_manifest(manifest_from_custom_room(row))
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    public = _room_to_public(row)
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_all(
            "custom_room_updated",
            {
                "action": "created",
                "scene_id": public.scene_id,
                "source": public.source,
                "has_blob": public.has_blob,
            },
        )
    return public


@router.post(
    "/admin/custom-rooms/{scene_id}/blob",
    response_model=CustomRoomPublic,
)
async def upload_custom_room_blob(
    scene_id: str,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> CustomRoomPublic:
    await acheck_rate_limit(
        request,
        "custom_room_blob_upload",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    row = (
        await db.execute(select(CustomRoom).where(CustomRoom.scene_id == scene_id))
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom room not found",
        )
    if row.source != "server_e2ee":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Workshop rooms do not accept server .cfroom.enc blob uploads",
        )

    room_id = row.id
    expected_sha384 = row.scene_sha384
    old_path = row.storage_uuid_path
    rel_path = f"rooms/{room_id}.cfroom.enc"
    # Release DB connection before potentially slow streaming upload.
    await db.close()

    cfg: Settings = request.app.state.settings
    total_bytes = await stream_request_to_verified_blob(
        request,
        cfg.uploads_dir,
        rel_path,
        max_bytes=_MAX_ROOM_BLOB_BYTES,
        expected_sha384=expected_sha384,
        exceeded_label="Custom room pack",
    )

    session_factory = request.app.state.db_session_factory
    async with session_factory() as update_db:
        refreshed = await update_db.get(CustomRoom, room_id)
        if refreshed is None:
            await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, rel_path)
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Custom room not found",
            )
        refreshed.storage_uuid_path = rel_path
        refreshed.ciphertext_byte_size = total_bytes
        await update_db.commit()
        await update_db.refresh(refreshed)
        public = _room_to_public(refreshed)

    if old_path and old_path != rel_path:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, old_path)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_all(
            "custom_room_updated",
            {
                "action": "blob_uploaded",
                "scene_id": public.scene_id,
                "source": public.source,
                "has_blob": True,
            },
        )
    return public


@router.get("/custom-rooms/{scene_id}/blob")
async def get_custom_room_blob(
    scene_id: str,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    ensure_not_guest(auth, "Guests cannot download custom room packs")
    row = (
        await db.execute(select(CustomRoom).where(CustomRoom.scene_id == scene_id))
    ).scalar_one_or_none()
    if row is None or not row.storage_uuid_path:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom room blob not found",
        )
    cfg: Settings = request.app.state.settings
    blob_path = resolve_safe_upload_path(cfg.uploads_dir, row.storage_uuid_path)
    if blob_path is None or not blob_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom room blob not found",
        )
    await db.close()
    return StreamingResponse(
        iter_file_chunks(blob_path),
        media_type="application/octet-stream",
        headers=build_download_headers(f"{scene_id}.cfroom.enc"),
    )


@router.delete(
    "/admin/custom-rooms/{scene_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_custom_room(
    scene_id: str,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    del auth
    manifests: RoomManifestRegistry = request.app.state.room_manifests
    if manifests.is_builtin(scene_id):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Built-in rooms cannot be deleted",
        )
    row = (
        await db.execute(
            select(CustomRoom).where(CustomRoom.scene_id == scene_id).with_for_update()
        )
    ).scalar_one_or_none()
    if row is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Custom room not found",
        )
    in_use = (
        await db.execute(select(Channel.id).where(Channel.scene_id == scene_id).limit(1))
    ).scalar_one_or_none()
    if in_use is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Custom room is currently assigned to one or more channels",
        )

    stored_path = row.storage_uuid_path
    source = row.source
    cfg: Settings = request.app.state.settings
    await db.delete(row)
    await db.commit()
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    await db.close()

    manifests.unregister_custom_manifest(scene_id)
    if stored_path:
        await asyncio.to_thread(safe_unlink_upload, cfg.uploads_dir, stored_path)

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_all(
            "custom_room_updated",
            {
                "action": "deleted",
                "scene_id": scene_id,
                "source": source,
                "has_blob": False,
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)

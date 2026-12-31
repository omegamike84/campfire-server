"""Modular avatar preset recipe storage with strict schema & hex tint validation."""

from __future__ import annotations

import json
import re
from datetime import datetime
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field, field_validator
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import AvatarPreset, User, UserCampfireAvatar
from campfire_server.routers.channels import ensure_channel_access
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_guest,
    get_current_auth,
    get_db,
    invalidate_auth_cache,
)
from campfire_server.security.rate_limit import acheck_rate_limit

router = APIRouter(prefix="/api/v1/avatars", tags=["avatars"])

_IDENT_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")
_TAG_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
_ASSET_ID_RE = re.compile(r"^(?!/)[a-zA-Z0-9_./-]{0,128}$")
_HEX_COLOR_RE = re.compile(r"^#[0-9A-Fa-f]{6}$")
_FORBIDDEN_ASSET_TOKENS = ("boxr", "undi", "0bot", "naked", "nude")
_CORE_CLOTHING_SLOTS = frozenset({"outfit", "top", "bottom", "top_3d", "bottom_3d", "clothes"})
_MAX_RECIPE_BYTES = 16 * 1024
_MAX_PRESETS_PER_USER = 32
_AVATAR_WRITE_RATE_LIMIT = 60
_AVATAR_WRITE_WINDOW_SECONDS = 60


class AvatarRecipe(BaseModel):
    """Strict allowlisted modular avatar recipe (``schema_version == 1``)."""

    model_config = ConfigDict(extra="forbid")

    schema_version: Literal[1]
    rig: Annotated[str, Field(min_length=1, max_length=64)]
    archetype: Annotated[str, Field(min_length=1, max_length=64)]
    slots: dict[str, str] = Field(default_factory=dict, max_length=32)
    tints: dict[str, str] = Field(default_factory=dict, max_length=32)

    @field_validator("rig", "archetype")
    @classmethod
    def _validate_ident(cls, value: str) -> str:
        if not _IDENT_RE.fullmatch(value):
            raise ValueError("Must contain only alphanumeric characters, '_', '.', or '-'")
        return value

    @field_validator("slots")
    @classmethod
    def _validate_slots(cls, value: dict[str, str]) -> dict[str, str]:
        for slot_name, asset_id in value.items():
            if not _IDENT_RE.fullmatch(slot_name):
                raise ValueError(f"Invalid slot name: {slot_name!r}")
            if ".." in asset_id or "://" in asset_id or not _ASSET_ID_RE.fullmatch(asset_id):
                raise ValueError(f"Invalid asset id for slot {slot_name!r}")
            lowered = asset_id.lower()
            if any(tok in lowered for tok in _FORBIDDEN_ASSET_TOKENS):
                raise ValueError(f"Forbidden asset token in slot {slot_name!r}")
            if slot_name.lower() in _CORE_CLOTHING_SLOTS and lowered.strip() in {"", "none"}:
                raise ValueError(f"Core clothing slot {slot_name!r} cannot be empty or 'none'")
        return value

    @field_validator("tints")
    @classmethod
    def _validate_tints(cls, value: dict[str, str]) -> dict[str, str]:
        normalized: dict[str, str] = {}
        for tint_name, hex_color in value.items():
            if not _IDENT_RE.fullmatch(tint_name):
                raise ValueError(f"Invalid tint key: {tint_name!r}")
            if not _HEX_COLOR_RE.fullmatch(hex_color):
                raise ValueError(
                    f"Tint {tint_name!r} must be a strict '#RRGGBB' hex color"
                )
            normalized[tint_name] = hex_color.upper()
        return normalized


class AvatarPresetInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: Annotated[str, Field(min_length=1, max_length=64)]
    theme_tag: str | None = Field(default=None, max_length=64)
    recipe_json: AvatarRecipe
    is_default: bool = False

    @field_validator("name")
    @classmethod
    def _validate_name(cls, value: str) -> str:
        stripped = value.strip()
        if not stripped:
            raise ValueError("Preset name cannot be blank")
        if any(ord(ch) < 32 or ord(ch) == 127 for ch in stripped):
            raise ValueError("Preset name cannot contain control characters")
        return stripped

    @field_validator("theme_tag")
    @classmethod
    def _validate_theme_tag(cls, value: str | None) -> str | None:
        if value is None:
            return None
        if not _TAG_RE.fullmatch(value):
            raise ValueError("theme_tag must match ^[a-z0-9_-]{1,64}$")
        return value


class AvatarPresetPublic(BaseModel):
    id: UUID
    name: str
    theme_tag: str | None
    recipe_json: dict[str, object]
    is_default: bool
    created_at: datetime
    updated_at: datetime


class ChannelAvatarOverrideInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    preset_id: UUID


class ChannelAvatarOverridePublic(BaseModel):
    channel_id: UUID
    preset_id: UUID
    updated_at: datetime


def _preset_to_public(row: AvatarPreset) -> AvatarPresetPublic:
    return AvatarPresetPublic(
        id=row.id,
        name=row.name,
        theme_tag=row.theme_tag,
        recipe_json=dict(row.recipe_json),
        is_default=row.is_default,
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def _dump_checked_recipe(recipe: AvatarRecipe) -> dict[str, object]:
    dumped = recipe.model_dump()
    if len(json.dumps(dumped).encode("utf-8")) > _MAX_RECIPE_BYTES:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="recipe_json exceeds 16 KiB limit",
        )
    return dumped


@router.get("/presets", response_model=list[AvatarPresetPublic])
async def list_avatar_presets(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[AvatarPresetPublic]:
    ensure_not_guest(auth, "Guests cannot manage avatar presets")
    rows = (
        await db.execute(
            select(AvatarPreset)
            .where(AvatarPreset.user_id == auth.user.id)
            .order_by(AvatarPreset.created_at.asc())
        )
    ).scalars().all()
    return [_preset_to_public(row) for row in rows]


@router.post("/presets", response_model=AvatarPresetPublic, status_code=status.HTTP_201_CREATED)
async def create_avatar_preset(
    payload: AvatarPresetInput,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AvatarPresetPublic:
    ensure_not_guest(auth, "Guests cannot manage avatar presets")
    await acheck_rate_limit(
        request,
        "avatars_write",
        limit=_AVATAR_WRITE_RATE_LIMIT,
        window_seconds=_AVATAR_WRITE_WINDOW_SECONDS,
        extra_key=str(auth.user.id),
    )
    recipe_dict = _dump_checked_recipe(payload.recipe_json)
    user_row = (
        await db.execute(select(User).where(User.id == auth.user.id).with_for_update())
    ).scalar_one()
    existing_count = (
        await db.execute(
            select(func.count())
            .select_from(AvatarPreset)
            .where(AvatarPreset.user_id == auth.user.id)
        )
    ).scalar_one()
    if existing_count >= _MAX_PRESETS_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Maximum of {_MAX_PRESETS_PER_USER} avatar presets per user reached",
        )
    if payload.is_default:
        await db.execute(
            update(AvatarPreset)
            .where(AvatarPreset.user_id == auth.user.id, AvatarPreset.is_default.is_(True))
            .values(is_default=False)
        )
    preset = AvatarPreset(
        id=uuid4(),
        user_id=auth.user.id,
        name=payload.name,
        theme_tag=payload.theme_tag,
        recipe_json=recipe_dict,
        is_default=payload.is_default,
    )
    db.add(preset)
    if payload.is_default:
        user_row.default_avatar_preset_id = preset.id
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Avatar preset conflict; please retry",
        ) from exc
    if payload.is_default:
        invalidate_auth_cache(request, user_id=auth.user.id)
    await db.refresh(preset)
    return _preset_to_public(preset)


@router.put("/presets/{preset_id}", response_model=AvatarPresetPublic)
async def upsert_avatar_preset(
    preset_id: UUID,
    payload: AvatarPresetInput,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AvatarPresetPublic:
    ensure_not_guest(auth, "Guests cannot manage avatar presets")
    await acheck_rate_limit(
        request,
        "avatars_write",
        limit=_AVATAR_WRITE_RATE_LIMIT,
        window_seconds=_AVATAR_WRITE_WINDOW_SECONDS,
        extra_key=str(auth.user.id),
    )
    recipe_dict = _dump_checked_recipe(payload.recipe_json)
    user_row = (
        await db.execute(select(User).where(User.id == auth.user.id).with_for_update())
    ).scalar_one()
    preset = await db.get(AvatarPreset, preset_id)
    if preset is not None and preset.user_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot modify another user's avatar preset",
        )

    if preset is None:
        existing_count = (
            await db.execute(
                select(func.count())
                .select_from(AvatarPreset)
                .where(AvatarPreset.user_id == auth.user.id)
            )
        ).scalar_one()
        if existing_count >= _MAX_PRESETS_PER_USER:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Maximum of {_MAX_PRESETS_PER_USER} avatar presets per user reached",
            )

    if payload.is_default:
        await db.execute(
            update(AvatarPreset)
            .where(
                AvatarPreset.user_id == auth.user.id,
                AvatarPreset.is_default.is_(True),
                AvatarPreset.id != preset_id,
            )
            .values(is_default=False)
        )

    if preset is None:
        preset = AvatarPreset(
            id=preset_id,
            user_id=auth.user.id,
            name=payload.name,
            theme_tag=payload.theme_tag,
            recipe_json=recipe_dict,
            is_default=payload.is_default,
        )
        db.add(preset)
    else:
        preset.name = payload.name
        preset.theme_tag = payload.theme_tag
        preset.recipe_json = recipe_dict
        preset.is_default = payload.is_default

    default_changed = False
    if payload.is_default:
        user_row.default_avatar_preset_id = preset.id
        default_changed = True
    elif user_row.default_avatar_preset_id == preset.id:
        user_row.default_avatar_preset_id = None
        default_changed = True

    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Avatar preset conflict; please retry",
        ) from exc
    if default_changed:
        invalidate_auth_cache(request, user_id=auth.user.id)
    await db.refresh(preset)
    return _preset_to_public(preset)


@router.delete(
    "/presets/{preset_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_avatar_preset(
    preset_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    ensure_not_guest(auth, "Guests cannot manage avatar presets")
    await acheck_rate_limit(
        request,
        "avatars_write",
        limit=_AVATAR_WRITE_RATE_LIMIT,
        window_seconds=_AVATAR_WRITE_WINDOW_SECONDS,
        extra_key=str(auth.user.id),
    )
    user_row = (
        await db.execute(select(User).where(User.id == auth.user.id).with_for_update())
    ).scalar_one()
    preset = await db.get(AvatarPreset, preset_id)
    if preset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Avatar preset not found",
        )
    if preset.user_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot delete another user's avatar preset",
        )
    await db.execute(
        delete(UserCampfireAvatar).where(UserCampfireAvatar.preset_id == preset.id)
    )
    default_cleared = False
    if user_row.default_avatar_preset_id == preset.id:
        user_row.default_avatar_preset_id = None
        default_cleared = True
    await db.delete(preset)
    await db.commit()
    if default_cleared:
        invalidate_auth_cache(request, user_id=auth.user.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


def _override_to_public(row: UserCampfireAvatar) -> ChannelAvatarOverridePublic:
    return ChannelAvatarOverridePublic(
        channel_id=row.channel_id,
        preset_id=row.preset_id,
        updated_at=row.updated_at,
    )


@router.get("/channel-overrides", response_model=list[ChannelAvatarOverridePublic])
async def list_channel_avatar_overrides(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[ChannelAvatarOverridePublic]:
    ensure_not_guest(auth, "Guests cannot manage avatar presets")
    rows = (
        await db.execute(
            select(UserCampfireAvatar)
            .where(UserCampfireAvatar.user_id == auth.user.id)
            .order_by(UserCampfireAvatar.updated_at.asc())
        )
    ).scalars().all()
    return [_override_to_public(row) for row in rows]


@router.put(
    "/channel-overrides/{channel_id}",
    response_model=ChannelAvatarOverridePublic,
)
async def set_channel_avatar_override(
    channel_id: UUID,
    payload: ChannelAvatarOverrideInput,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ChannelAvatarOverridePublic:
    ensure_not_guest(auth, "Guests cannot manage avatar presets")
    await acheck_rate_limit(
        request,
        "avatars_write",
        limit=_AVATAR_WRITE_RATE_LIMIT,
        window_seconds=_AVATAR_WRITE_WINDOW_SECONDS,
        extra_key=str(auth.user.id),
    )
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type != "campfire":
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Channel avatar overrides are only supported on campfire channels",
        )

    preset = await db.get(AvatarPreset, payload.preset_id)
    if preset is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Avatar preset not found",
        )
    if preset.user_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot use another user's avatar preset",
        )

    override = await db.get(UserCampfireAvatar, (auth.user.id, channel_id))
    if override is None:
        override = UserCampfireAvatar(
            user_id=auth.user.id,
            channel_id=channel_id,
            preset_id=preset.id,
        )
        db.add(override)
    else:
        override.preset_id = preset.id

    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Channel avatar override conflict; please retry",
        ) from exc
    await db.refresh(override)
    return _override_to_public(override)


@router.delete(
    "/channel-overrides/{channel_id}",
    status_code=status.HTTP_204_NO_CONTENT,
)
async def delete_channel_avatar_override(
    channel_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    ensure_not_guest(auth, "Guests cannot manage avatar presets")
    await acheck_rate_limit(
        request,
        "avatars_write",
        limit=_AVATAR_WRITE_RATE_LIMIT,
        window_seconds=_AVATAR_WRITE_WINDOW_SECONDS,
        extra_key=str(auth.user.id),
    )
    override = await db.get(UserCampfireAvatar, (auth.user.id, channel_id))
    if override is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Channel avatar override not found",
        )
    await db.delete(override)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

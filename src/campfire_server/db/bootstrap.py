"""Idempotent database bootstrap for singleton settings and default channels."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.models import Channel, ServerSettings
from campfire_server.rooms.manifests import RoomManifestRegistry

DEFAULT_TEXT_CHANNEL_NAME = "general"
DEFAULT_VIDEO_CHANNEL_NAME = "Lounge"
DEFAULT_VIDEO_MAX_OCCUPANTS = 16
DEFAULT_CAMPFIRE_CHANNEL_NAME = "Forest Camp"
DEFAULT_CAMPFIRE_SCENE_ID = "forest_camp_v1"
DEFAULT_CAMPFIRE_THEME_TAG = "fantasy"
DEFAULT_CAMPFIRE_MAX_OCCUPANTS = 16


def _resolve_default_campfire(
    settings: Settings,
    room_manifests: RoomManifestRegistry | None = None,
) -> tuple[str, str, str | None, int]:
    """Resolve ``(scene_id, channel_name, theme_tag, max_occupants)`` for initial seeding."""
    registry = room_manifests or RoomManifestRegistry(settings.room_manifests_dir)
    requested_scene_id = settings.default_campfire_scene_id.strip()
    manifest = registry.get(requested_scene_id)
    if manifest is None:
        manifest = registry.get(DEFAULT_CAMPFIRE_SCENE_ID)
        scene_id = DEFAULT_CAMPFIRE_SCENE_ID
    else:
        scene_id = manifest.scene_id

    if scene_id == DEFAULT_CAMPFIRE_SCENE_ID:
        return (
            DEFAULT_CAMPFIRE_SCENE_ID,
            DEFAULT_CAMPFIRE_CHANNEL_NAME,
            DEFAULT_CAMPFIRE_THEME_TAG,
            DEFAULT_CAMPFIRE_MAX_OCCUPANTS,
        )

    assert manifest is not None
    return (
        manifest.scene_id,
        manifest.display_name or DEFAULT_CAMPFIRE_CHANNEL_NAME,
        manifest.theme_tag or None,
        manifest.max_occupants,
    )


def _build_default_server_settings(
    settings: Settings,
    server_sig_pub_bytes: bytes,
    default_campfire_scene_id: str,
) -> ServerSettings:
    return ServerSettings(
        id=1,
        community_name=settings.community_name,
        require_invite=settings.require_invite,
        default_campfire_scene_id=default_campfire_scene_id,
        server_sig_public_key=server_sig_pub_bytes,
    )


def _build_default_general_channel() -> Channel:
    return Channel(
        name=DEFAULT_TEXT_CHANNEL_NAME,
        type="text",
        position=0,
        is_private=False,
        federation_access="local_only",
        current_key_epoch=1,
        max_occupants=16,
    )


def _build_default_video_channel() -> Channel:
    return Channel(
        name=DEFAULT_VIDEO_CHANNEL_NAME,
        type="video",
        position=1,
        is_private=False,
        federation_access="local_only",
        current_key_epoch=1,
        max_occupants=DEFAULT_VIDEO_MAX_OCCUPANTS,
    )


def _build_default_campfire_channel(
    *,
    scene_id: str = DEFAULT_CAMPFIRE_SCENE_ID,
    name: str = DEFAULT_CAMPFIRE_CHANNEL_NAME,
    theme_tag: str | None = DEFAULT_CAMPFIRE_THEME_TAG,
    max_occupants: int = DEFAULT_CAMPFIRE_MAX_OCCUPANTS,
) -> Channel:
    return Channel(
        name=name,
        type="campfire",
        position=2,
        is_private=False,
        federation_access="local_only",
        current_key_epoch=1,
        theme_tag=theme_tag,
        scene_id=scene_id,
        max_occupants=max_occupants,
    )


async def ensure_server_initialized(
    session: AsyncSession,
    settings: Settings,
    server_sig_pub_bytes: bytes,
    *,
    room_manifests: RoomManifestRegistry | None = None,
) -> None:
    """Idempotently seed ``server_settings`` (id=1) and default channels."""
    changed = False
    scene_id, campfire_name, campfire_theme, campfire_max = _resolve_default_campfire(
        settings, room_manifests
    )

    existing_settings = await session.get(ServerSettings, 1)
    if existing_settings is None:
        session.add(
            _build_default_server_settings(settings, server_sig_pub_bytes, scene_id)
        )
        changed = True
    elif existing_settings.server_sig_public_key != server_sig_pub_bytes:
        existing_settings.server_sig_public_key = server_sig_pub_bytes
        changed = True

    general = (
        await session.execute(
            select(Channel).where(
                Channel.name == DEFAULT_TEXT_CHANNEL_NAME,
                Channel.type == "text",
            )
        )
    ).scalar_one_or_none()
    if general is None:
        session.add(_build_default_general_channel())
        changed = True

    lounge = (
        await session.execute(
            select(Channel).where(
                Channel.name == DEFAULT_VIDEO_CHANNEL_NAME,
                Channel.type == "video",
            )
        )
    ).scalar_one_or_none()
    if lounge is None:
        session.add(_build_default_video_channel())
        changed = True

    campfire = (
        await session.execute(
            select(Channel).where(
                Channel.name == campfire_name,
                Channel.type == "campfire",
            )
        )
    ).scalar_one_or_none()
    if campfire is None:
        session.add(
            _build_default_campfire_channel(
                scene_id=scene_id,
                name=campfire_name,
                theme_tag=campfire_theme,
                max_occupants=campfire_max,
            )
        )
        changed = True

    if changed:
        await session.commit()


def ensure_server_initialized_sync(
    session: SyncSession,
    settings: Settings,
    server_sig_pub_bytes: bytes,
    *,
    room_manifests: RoomManifestRegistry | None = None,
) -> None:
    """Synchronous variant of ``ensure_server_initialized`` for ``campfire-admin`` CLI."""
    changed = False
    scene_id, campfire_name, campfire_theme, campfire_max = _resolve_default_campfire(
        settings, room_manifests
    )

    existing_settings = session.get(ServerSettings, 1)
    if existing_settings is None:
        session.add(
            _build_default_server_settings(settings, server_sig_pub_bytes, scene_id)
        )
        changed = True
    elif existing_settings.server_sig_public_key != server_sig_pub_bytes:
        existing_settings.server_sig_public_key = server_sig_pub_bytes
        changed = True

    general = session.execute(
        select(Channel).where(
            Channel.name == DEFAULT_TEXT_CHANNEL_NAME,
            Channel.type == "text",
        )
    ).scalar_one_or_none()
    if general is None:
        session.add(_build_default_general_channel())
        changed = True

    lounge = session.execute(
        select(Channel).where(
            Channel.name == DEFAULT_VIDEO_CHANNEL_NAME,
            Channel.type == "video",
        )
    ).scalar_one_or_none()
    if lounge is None:
        session.add(_build_default_video_channel())
        changed = True

    campfire = session.execute(
        select(Channel).where(
            Channel.name == campfire_name,
            Channel.type == "campfire",
        )
    ).scalar_one_or_none()
    if campfire is None:
        session.add(
            _build_default_campfire_channel(
                scene_id=scene_id,
                name=campfire_name,
                theme_tag=campfire_theme,
                max_occupants=campfire_max,
            )
        )
        changed = True

    if changed:
        session.commit()

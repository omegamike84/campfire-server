"""Idempotent database bootstrap for singleton settings and default channels."""

from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.models import Channel, ServerSettings

DEFAULT_TEXT_CHANNEL_NAME = "general"
DEFAULT_VIDEO_CHANNEL_NAME = "Lounge"
DEFAULT_VIDEO_MAX_OCCUPANTS = 16
DEFAULT_CAMPFIRE_CHANNEL_NAME = "Forest Camp"
DEFAULT_CAMPFIRE_SCENE_ID = "forest_camp_v1"
DEFAULT_CAMPFIRE_THEME_TAG = "fantasy"
DEFAULT_CAMPFIRE_MAX_OCCUPANTS = 16


def _build_default_server_settings(
    settings: Settings, server_sig_pub_bytes: bytes
) -> ServerSettings:
    return ServerSettings(
        id=1,
        community_name=settings.community_name,
        require_invite=settings.require_invite,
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


def _build_default_campfire_channel() -> Channel:
    return Channel(
        name=DEFAULT_CAMPFIRE_CHANNEL_NAME,
        type="campfire",
        position=2,
        is_private=False,
        federation_access="local_only",
        current_key_epoch=1,
        theme_tag=DEFAULT_CAMPFIRE_THEME_TAG,
        scene_id=DEFAULT_CAMPFIRE_SCENE_ID,
        max_occupants=DEFAULT_CAMPFIRE_MAX_OCCUPANTS,
    )


async def ensure_server_initialized(
    session: AsyncSession,
    settings: Settings,
    server_sig_pub_bytes: bytes,
) -> None:
    """Idempotently seed ``server_settings`` (id=1) and default channels."""
    changed = False

    existing_settings = await session.get(ServerSettings, 1)
    if existing_settings is None:
        session.add(_build_default_server_settings(settings, server_sig_pub_bytes))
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
                Channel.name == DEFAULT_CAMPFIRE_CHANNEL_NAME,
                Channel.type == "campfire",
            )
        )
    ).scalar_one_or_none()
    if campfire is None:
        session.add(_build_default_campfire_channel())
        changed = True

    if changed:
        await session.commit()


def ensure_server_initialized_sync(
    session: SyncSession,
    settings: Settings,
    server_sig_pub_bytes: bytes,
) -> None:
    """Synchronous variant of ``ensure_server_initialized`` for ``campfire-admin`` CLI."""
    changed = False

    existing_settings = session.get(ServerSettings, 1)
    if existing_settings is None:
        session.add(_build_default_server_settings(settings, server_sig_pub_bytes))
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
            Channel.name == DEFAULT_CAMPFIRE_CHANNEL_NAME,
            Channel.type == "campfire",
        )
    ).scalar_one_or_none()
    if campfire is None:
        session.add(_build_default_campfire_channel())
        changed = True

    if changed:
        session.commit()

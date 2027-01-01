"""Signed LiveKit webhook receiver maintaining authoritative occupancy & seats."""

from __future__ import annotations

import asyncio
import logging
import time
from collections import OrderedDict
from typing import Any
from uuid import UUID

from fastapi import APIRouter, HTTPException, Request, status
from sqlalchemy import select

from campfire_server.db.models import Channel, ChannelMember
from campfire_server.rooms.livekit_service import (
    LiveKitNotConfiguredError,
    LiveKitServiceProtocol,
    WebhookVerificationError,
)
from campfire_server.rooms.state import RoomStateManager
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1/webhooks", tags=["webhooks"])

logger = logging.getLogger("campfire_server.routers.webhooks")

MAX_WEBHOOK_BODY_BYTES = 256 * 1024  # 256 KiB cap on incoming LiveKit webhook bodies
_WEBHOOK_REPLAY_MAX_ENTRIES = 4096
_WEBHOOK_REPLAY_TTL_SECONDS = 600.0


def _check_and_record_webhook_event_id(app_state: object, event_id: object) -> bool:
    """Return True if ``event_id`` is a duplicate replay seen within the TTL window."""
    if not isinstance(event_id, str) or not event_id.strip():
        return False
    eid = event_id.strip()
    cache: OrderedDict[str, float] | None = getattr(app_state, "_webhook_event_replay", None)
    if cache is None:
        cache = OrderedDict()
        app_state._webhook_event_replay = cache  # type: ignore[attr-defined]
    now = time.monotonic()
    while cache:
        oldest_key, oldest_ts = next(iter(cache.items()))
        if (now - oldest_ts) >= _WEBHOOK_REPLAY_TTL_SECONDS or (
            len(cache) >= _WEBHOOK_REPLAY_MAX_ENTRIES
        ):
            cache.pop(oldest_key, None)
        else:
            break
    if eid in cache:
        return True
    cache[eid] = now
    return False


def _parse_channel_id(room_name: str) -> UUID | None:
    if not room_name.startswith("channel:"):
        return None
    raw_uuid = room_name[len("channel:") :].strip()
    try:
        return UUID(raw_uuid)
    except ValueError:
        return None


async def _resolve_channel_scope(
    request: Request,
    channel_id: UUID,
    fallback_max_occupants: int,
) -> tuple[set[str] | None, int]:
    """Return ``(member_ids_or_None, max_occupants)`` for private-channel-aware broadcasts."""
    session_factory = getattr(request.app.state, "db_session_factory", None)
    if session_factory is None:
        return None, fallback_max_occupants

    async with session_factory() as db:
        channel = await db.get(Channel, channel_id)
        if channel is None:
            return None, fallback_max_occupants
        if not channel.is_private and channel.type != "dm":
            return None, channel.max_occupants
        rows = (
            await db.execute(
                select(ChannelMember.user_id).where(ChannelMember.channel_id == channel.id)
            )
        ).scalars().all()
        return {str(uid).lower() for uid in rows}, channel.max_occupants


def _participant_info_dict(participant: Any) -> dict[str, Any]:
    attrs = dict(getattr(participant, "attributes", {}) or {})
    return {
        "device_id": attrs.get("device_id", ""),
        "display_name": attrs.get("display_name") or getattr(participant, "name", "") or "",
        "role": attrs.get("role", "member"),
        "avatar_recipe": attrs.get("avatar_recipe", ""),
    }


@router.post("/livekit")
async def receive_livekit_webhook(request: Request) -> dict[str, str]:
    """Verify LiveKit webhook JWT signature + SHA-256 body hash and update room state."""
    lk_service: LiveKitServiceProtocol = request.app.state.livekit_service
    content_length = request.headers.get("content-length")
    if content_length is not None:
        try:
            declared_len = int(content_length)
        except ValueError:
            declared_len = -1
        if declared_len > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Webhook body exceeds maximum allowed size (256 KiB)",
            )

    body_chunks = bytearray()
    async for chunk in request.stream():
        if len(body_chunks) + len(chunk) > MAX_WEBHOOK_BODY_BYTES:
            raise HTTPException(
                status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                detail="Webhook body exceeds maximum allowed size (256 KiB)",
            )
        body_chunks.extend(chunk)
    raw_body = bytes(body_chunks)
    auth_header = request.headers.get("authorization", "")

    try:
        event = await asyncio.to_thread(lk_service.verify_webhook, raw_body, auth_header)
    except LiveKitNotConfiguredError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="LiveKit webhook verification is not configured",
        ) from exc
    except WebhookVerificationError as exc:
        logger.warning("rejected invalid LiveKit webhook", extra={"reason": str(exc)})
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid webhook signature",
        ) from exc

    event_name = getattr(event, "event", "")
    event_id = getattr(event, "id", None)
    if _check_and_record_webhook_event_id(request.app.state, event_id):
        return {"status": "duplicate", "event": str(event_name)}
    room = getattr(event, "room", None)
    room_name = getattr(room, "name", "") if room is not None else ""
    channel_id = _parse_channel_id(room_name)
    if channel_id is None:
        return {"status": "ignored", "event": str(event_name)}

    room_state: RoomStateManager = request.app.state.room_state
    ws_hub: AppWsHub = request.app.state.ws_hub
    fallback_max = room_state.get_max_occupants(channel_id)
    member_ids, max_occupants = await _resolve_channel_scope(request, channel_id, fallback_max)

    if event_name == "participant_joined":
        participant = getattr(event, "participant", None)
        identity = getattr(participant, "identity", "") if participant is not None else ""
        if not identity:
            return {"status": "ignored", "event": event_name}

        info = _participant_info_dict(participant)
        _, occupant_count = await room_state.mark_joined(
            channel_id,
            identity,
            info,
            max_occupants=max_occupants,
        )
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "occupancy_update",
            {
                "channel_id": str(channel_id),
                "occupant_count": occupant_count,
                "max_occupants": max_occupants,
                "occupants": await room_state.aoccupant_summaries(channel_id),
            },
        )
        session_factory = getattr(request.app.state, "db_session_factory", None)
        if session_factory is not None:
            from campfire_server.routers.hearth import evaluate_campfire_lit_trigger
            from campfire_server.routers.traces import (
                EMBER_DELTA_ROOM_JOIN,
                apply_channel_ember_bump,
                emit_ember_warmth_updated,
            )

            ember_res: tuple[float, str, bool] | None = None
            async with session_factory() as db_session:
                ch_row = await db_session.get(Channel, channel_id)
                if ch_row is not None and ch_row.type in ("campfire", "video"):
                    ember_res = await apply_channel_ember_bump(
                        db_session, channel_id, EMBER_DELTA_ROOM_JOIN
                    )
                    if ember_res is not None:
                        await db_session.commit()
            if ember_res is not None and ember_res[2]:
                await emit_ember_warmth_updated(
                    ws_hub,
                    channel_id,
                    member_ids,
                    ember_res[0],
                    ember_res[1],
                )

            try:
                actor_uuid = UUID(str(identity))
            except ValueError:
                actor_uuid = None
            await evaluate_campfire_lit_trigger(
                request.app.state,
                session_factory,
                channel_id=channel_id,
                occupant_count=occupant_count,
                actor_user_id=actor_uuid,
            )
        return {"status": "ok", "event": event_name}

    if event_name == "participant_left":
        participant = getattr(event, "participant", None)
        identity = getattr(participant, "identity", "") if participant is not None else ""
        if not identity:
            return {"status": "ignored", "event": event_name}

        result = await room_state.mark_left(channel_id, identity)
        if result.released_surface_id is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "stream_surface_unbound",
                {
                    "channel_id": str(channel_id),
                    "surface_id": result.released_surface_id,
                    "user_id": str(identity).lower(),
                },
            )
        if result.stopped_stream:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "stream_stopped",
                {
                    "channel_id": str(channel_id),
                    "user_id": str(identity).lower(),
                    "released_surface_id": result.released_surface_id,
                },
            )
        if result.released_seat_id is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "seat_updated",
                {
                    "channel_id": str(channel_id),
                    "seat_id": result.released_seat_id,
                    "user_id": None,
                },
            )
        if result.exited_booth is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "booth_state_changed",
                result.exited_booth,
            )
        for table_summary in result.tables_updated:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "table_session_updated",
                {
                    "channel_id": str(channel_id),
                    "table": table_summary,
                    "actor_user_id": str(identity).lower(),
                },
            )
        if result.bard_updated is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "bard_state_updated",
                {
                    "channel_id": str(channel_id),
                    "bard": result.bard_updated,
                    "actor_user_id": str(identity).lower(),
                },
            )
        if result.cowatch_updated is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "cowatch_state_updated",
                {
                    "channel_id": str(channel_id),
                    "cowatch": result.cowatch_updated,
                    "actor_user_id": str(identity).lower(),
                },
            )
        if result.released_toast:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "toast_updated",
                {
                    "channel_id": str(channel_id),
                    "active": False,
                    "actor_id": str(identity).lower(),
                    "expires_at": None,
                },
            )
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "occupancy_update",
            {
                "channel_id": str(channel_id),
                "occupant_count": result.occupant_count,
                "max_occupants": max_occupants,
                "occupants": await room_state.aoccupant_summaries(channel_id),
            },
        )
        if result.occupant_count == 0:
            from campfire_server.routers.hearth import get_campfire_lit_tracker

            await get_campfire_lit_tracker(request.app.state).reset_channel(channel_id)
            dm_calls_mgr = getattr(request.app.state, "dm_calls", None)
            if dm_calls_mgr is not None:
                active_call = await dm_calls_mgr.aget_call(channel_id)
                if active_call is not None and active_call.status != "ringing":
                    ended_call = await dm_calls_mgr.force_end_call(channel_id)
                    if ended_call is not None:
                        from campfire_server.routers.dm_calls import cleanup_ended_dm_call

                        session_factory = getattr(request.app.state, "db_session_factory", None)
                        local_ids = (
                            [UUID(uid) for uid in member_ids] if member_ids is not None else []
                        )
                        await cleanup_ended_dm_call(
                            request.app.state,
                            session_factory,
                            ended_call,
                            local_user_ids=local_ids,
                            reason="empty",
                            notify_remote=False,
                        )
        return {"status": "ok", "event": event_name}

    if event_name == "room_finished":
        result = await room_state.mark_room_finished(channel_id)
        for surface_id in result.released_surface_ids:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "stream_surface_unbound",
                {
                    "channel_id": str(channel_id),
                    "surface_id": surface_id,
                    "user_id": result.released_surface_holders.get(surface_id),
                },
            )
        for stream_user_id in result.stopped_stream_user_ids:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "stream_stopped",
                {
                    "channel_id": str(channel_id),
                    "user_id": stream_user_id,
                    "released_surface_id": result.stopped_stream_releases.get(stream_user_id),
                },
            )
        for seat_id in result.released_seat_ids:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "seat_updated",
                {
                    "channel_id": str(channel_id),
                    "seat_id": seat_id,
                    "user_id": None,
                },
            )
        for exited_booth in result.cleared_booths:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "booth_state_changed",
                exited_booth,
            )
        for table_summary in result.tables_updated:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "table_session_updated",
                {
                    "channel_id": str(channel_id),
                    "table": table_summary,
                    "actor_user_id": None,
                },
            )
        if result.bard_updated is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "bard_state_updated",
                {
                    "channel_id": str(channel_id),
                    "bard": result.bard_updated,
                    "actor_user_id": None,
                },
            )
        if result.cowatch_updated is not None:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "cowatch_state_updated",
                {
                    "channel_id": str(channel_id),
                    "cowatch": result.cowatch_updated,
                    "actor_user_id": None,
                },
            )
        if result.released_toast:
            await ws_hub.broadcast_channel(
                channel_id,
                member_ids,
                "toast_updated",
                {
                    "channel_id": str(channel_id),
                    "active": False,
                    "actor_id": result.previous_toast_user_id,
                    "expires_at": None,
                },
            )
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "occupancy_update",
            {
                "channel_id": str(channel_id),
                "occupant_count": 0,
                "max_occupants": max_occupants,
                "occupants": [],
            },
        )
        from campfire_server.routers.hearth import get_campfire_lit_tracker

        await get_campfire_lit_tracker(request.app.state).reset_channel(channel_id)
        return {"status": "ok", "event": event_name}

    return {"status": "ignored", "event": str(event_name)}

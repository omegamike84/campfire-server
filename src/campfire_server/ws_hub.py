"""Realtime App WebSocket hub with bounded per-socket writer queues."""

from __future__ import annotations

import asyncio
import contextlib
import inspect
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any
from uuid import UUID

from fastapi import WebSocket

if TYPE_CHECKING:
    from campfire_server.scale.ws_fanout import WsFanoutBackend

logger = logging.getLogger("campfire_server.ws_hub")

VALID_PRESENCE_STATES = frozenset({"online", "idle", "dnd"})
VALID_ACTIVITY_VISIBILITIES = frozenset({"friends_only", "all_communities"})
MAX_CONNECTIONS_PER_USER = 8
WS_SEND_TIMEOUT_SECONDS = 5.0
WS_QUEUE_MAXSIZE = 256
_PRESENCE_COALESCE_WINDOW_SECONDS = 2.0
_DRAIN_SENTINEL: object = object()


class WsConnectionLimitError(Exception):
    """Raised when a user exceeds the maximum concurrent WebSocket connections."""


def _norm_id(value: str | UUID) -> str:
    return str(value).lower()


def _utc_iso() -> str:
    return datetime.now(UTC).isoformat()


def build_event_envelope(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Build canonical WebSocket envelope ``{type, ts, payload}`` per PROTOCOL.md §8.2."""
    return {
        "type": event_type,
        "ts": _utc_iso(),
        "payload": payload,
    }


@dataclass(eq=False, slots=True)
class WsConnection:
    """One authenticated App WebSocket connection with a serialized outbound queue."""

    websocket: WebSocket
    user_id: str
    device_id: str
    session_jti: str
    is_bot: bool = False
    is_guest: bool = False
    home_domain: str | None = None
    send_queue: asyncio.Queue[object] = field(
        default_factory=lambda: asyncio.Queue(maxsize=WS_QUEUE_MAXSIZE)
    )
    writer_task: asyncio.Task[None] | None = None
    closed: bool = False


class AppWsHub:
    """Tracks active WebSocket connections and fans out scoped JSON events non-blockingly."""

    def __init__(
        self,
        *,
        max_connections_per_user: int = MAX_CONNECTIONS_PER_USER,
        send_timeout_seconds: float = WS_SEND_TIMEOUT_SECONDS,
        queue_maxsize: int = WS_QUEUE_MAXSIZE,
        fanout_backend: WsFanoutBackend | None = None,
        fanout_channel: str = "campfire_ws_fanout",
    ) -> None:
        self._connections: dict[str, set[WsConnection]] = {}
        self._presence: dict[str, str] = {}
        self._last_presence_broadcast: dict[str, tuple[str, float]] = {}
        self._bot_channel_grants: dict[str, set[str]] = {}
        self._bot_users: set[str] = set()
        self._guest_channel_grants: dict[str, set[str]] = {}
        self._guest_users: dict[str, str] = {}  # user_id -> home_domain
        self._regular_user_ids: set[str] = set()
        self._channel_bot_grants: dict[str, set[str]] = {}
        self._channel_guest_grants: dict[str, set[str]] = {}
        self._auth_cache: Any | None = None
        self._bg_tasks: set[asyncio.Task[Any]] = set()
        self._member_resolver: Callable[[str], Awaitable[set[str] | None]] | None = None
        self._member_cache: dict[str, tuple[set[str] | None, float]] = {}
        self._member_cache_ttl_seconds = 5.0
        self._compact_member_threshold = 64
        self._publish_queue: asyncio.Queue[
            tuple[str, dict[str, Any], asyncio.Future[None] | None] | None
        ] = asyncio.Queue(maxsize=4096)
        self._publish_task: asyncio.Task[None] | None = None
        self._channel_subscribers: dict[str, set[str]] = {}
        self._conn_channel: dict[WsConnection, str] = {}
        self._activities: dict[str, dict[str, Any]] = {}
        self._activity_audience: dict[str, set[str]] = {}
        self._activity_cleared_callback: (
            Callable[[str, set[str]], Awaitable[None]] | None
        ) = None
        self._max_connections_per_user = max_connections_per_user
        self._send_timeout_seconds = send_timeout_seconds
        self._queue_maxsize = queue_maxsize
        self._fanout_backend = fanout_backend
        self._fanout_channel = fanout_channel

    async def start_fanout(self) -> None:
        """Subscribe to the configured cross-worker fanout backend (no-op in memory mode)."""
        if self._fanout_backend is None:
            return
        self._ensure_publish_loop()
        await self._fanout_backend.subscribe(self._fanout_channel, self._handle_remote_event)

    async def flush_fanout(self) -> None:
        """Wait for all queued outbound fanout events to be published."""
        if self._publish_task is not None and not self._publish_task.done():
            await self._publish_queue.join()
        backend_flush = getattr(self._fanout_backend, "flush", None)
        if callable(backend_flush):
            await backend_flush()

    def _ensure_publish_loop(self) -> None:
        if self._fanout_backend is None:
            return
        if self._publish_task is not None and not self._publish_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._publish_task = loop.create_task(
            self._publish_loop(),
            name="campfire-ws-hub-fanout-pub",
        )

    async def _publish_loop(self) -> None:
        while True:
            item = await self._publish_queue.get()
            if item is None:
                self._publish_queue.task_done()
                break
            op, kwargs, fut = item
            try:
                if self._fanout_backend is not None:
                    await self._fanout_backend.publish(
                        self._fanout_channel, {"op": op, **kwargs}
                    )
            except Exception as exc:
                logger.warning(
                    "ws fanout publish failed",
                    extra={"op": op, "error": type(exc).__name__},
                )
            finally:
                if fut is not None and not fut.done():
                    fut.set_result(None)
                self._publish_queue.task_done()

    def _enqueue_fanout(self, op: str, **kwargs: Any) -> None:
        """Non-blocking FIFO fanout enqueue for local-first delivery ops."""
        if self._fanout_backend is None:
            return
        self._ensure_publish_loop()
        if self._publish_task is None or self._publish_task.done():
            return
        try:
            self._publish_queue.put_nowait((op, kwargs, None))
        except asyncio.QueueFull:
            logger.warning(
                "dropping ws fanout event because publish queue is full", extra={"op": op}
            )

    async def stop_fanout(self) -> None:
        """Drain queued fanout events, unsubscribe, and close the backend."""
        if self._publish_task is not None and not self._publish_task.done():
            with contextlib.suppress(asyncio.QueueFull):
                self._publish_queue.put_nowait(None)
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(self._publish_task, timeout=2.0)
        self._publish_task = None
        if self._bg_tasks:
            tasks = list(self._bg_tasks)
            self._bg_tasks.clear()
            for task in tasks:
                if not task.done():
                    with contextlib.suppress(Exception):
                        await task
        if self._fanout_backend is None:
            return
        await self._fanout_backend.unsubscribe(self._fanout_channel)
        await self._fanout_backend.aclose()

    def set_member_resolver(
        self,
        resolver: Callable[[str], Awaitable[set[str] | None]] | None,
    ) -> None:
        """Attach an async ``channel_id -> member_user_ids`` resolver for compact fanout."""
        self._member_resolver = resolver

    def invalidate_channel_members(self, channel_id: str | UUID) -> None:
        """Invalidate cached private channel membership for compact fanout resolution."""
        self._member_cache.pop(_norm_id(channel_id), None)

    async def _resolve_channel_members(self, channel_id: str) -> set[str] | None:
        resolver = self._member_resolver
        if resolver is None:
            return None
        ckey = _norm_id(channel_id)
        now = time.monotonic()
        cached = self._member_cache.get(ckey)
        if cached is not None and (now - cached[1]) < self._member_cache_ttl_seconds:
            return cached[0]
        resolved = await resolver(ckey)
        norm_set = {_norm_id(u) for u in resolved} if resolved is not None else None
        if len(self._member_cache) > 4096:
            self._member_cache.clear()
        self._member_cache[ckey] = (norm_set, now)
        return norm_set

    def set_auth_cache(self, auth_cache: Any | None) -> None:
        """Attach the worker's ``AuthSessionCache`` for cross-worker invalidation."""
        self._auth_cache = auth_cache

    def _track_bg_task(self, coro: Awaitable[Any]) -> None:
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        task = loop.create_task(coro)  # type: ignore[arg-type]
        self._bg_tasks.add(task)
        task.add_done_callback(self._bg_tasks.discard)

    def schedule_auth_cache_invalidation(
        self,
        *,
        user_id: str | UUID | None = None,
        device_id: str | UUID | None = None,
        session_id: str | UUID | None = None,
    ) -> None:
        """Schedule a cross-worker auth cache invalidation event if fanout is enabled."""
        if self._fanout_backend is None:
            return
        self._enqueue_fanout(
            "invalidate_auth_cache",
            user_id=_norm_id(user_id) if user_id is not None else None,
            device_id=_norm_id(device_id) if device_id is not None else None,
            session_id=_norm_id(session_id) if session_id is not None else None,
        )

    def _apply_local_auth_cache_invalidation(
        self,
        *,
        user_id: str | None = None,
        device_id: str | None = None,
        session_id: str | None = None,
    ) -> None:
        cache = self._auth_cache
        if cache is None:
            return
        try:
            if session_id is not None:
                cache.invalidate_session(UUID(session_id))
            if user_id is not None and device_id is not None:
                cache.invalidate_device(UUID(user_id), UUID(device_id))
            elif user_id is not None:
                cache.invalidate_user(UUID(user_id))
        except ValueError:
            logger.debug("ignoring malformed UUID in invalidate_auth_cache fanout")

    async def _publish_fanout(self, op: str, **kwargs: Any) -> None:
        """Ordered FIFO publish for control/revocation ops (waits until flushed)."""
        if self._fanout_backend is None:
            return
        self._ensure_publish_loop()
        if self._publish_task is not None and not self._publish_task.done():
            loop = asyncio.get_running_loop()
            fut: asyncio.Future[None] = loop.create_future()
            try:
                self._publish_queue.put_nowait((op, kwargs, fut))
            except asyncio.QueueFull:
                logger.warning("ws fanout publish queue full; publishing inline", extra={"op": op})
                try:
                    await self._fanout_backend.publish(
                        self._fanout_channel, {"op": op, **kwargs}
                    )
                except Exception as exc:
                    logger.warning(
                        "ws fanout publish failed",
                        extra={"op": op, "error": type(exc).__name__},
                    )
                return
            await fut
            return
        try:
            await self._fanout_backend.publish(self._fanout_channel, {"op": op, **kwargs})
        except Exception as exc:
            logger.warning(
                "ws fanout publish failed",
                extra={"op": op, "error": type(exc).__name__},
            )

    async def _handle_remote_event(self, event: dict[str, Any]) -> None:
        op = event.get("op")
        if op == "send_to_user":
            await self.send_to_user(
                event["user_id"],
                event["event_type"],
                event["payload"],
                device_id=event.get("device_id"),
                _from_fanout=True,
            )
        elif op == "send_to_users":
            await self.send_to_users(
                event["user_ids"],
                event["event_type"],
                event["payload"],
                _from_fanout=True,
            )
        elif op == "broadcast_all":
            excl_ids = event.get("exclude_user_ids")
            await self.broadcast_all(
                event["event_type"],
                event["payload"],
                exclude_user_id=event.get("exclude_user_id"),
                exclude_user_ids=set(excl_ids) if excl_ids is not None else None,
                include_bots=bool(event.get("include_bots", False)),
                _from_fanout=True,
            )
        elif op == "broadcast_channel":
            mem_ids = event.get("member_user_ids")
            if event.get("resolve_members") and mem_ids is None:
                resolved = await self._resolve_channel_members(event["channel_id"])
                mem_ids_set = resolved
            else:
                mem_ids_set = set(mem_ids) if mem_ids is not None else None
            await self.broadcast_channel(
                event["channel_id"],
                mem_ids_set,
                event["event_type"],
                event["payload"],
                exclude_user_id=event.get("exclude_user_id"),
                _from_fanout=True,
            )
        elif op == "invalidate_channel_members":
            self.invalidate_channel_members(event["channel_id"])
        elif op == "disconnect_user":
            await self.disconnect_user(
                event["user_id"],
                code=int(event.get("code", 4403)),
                reason=str(event.get("reason", "kicked")),
                _from_fanout=True,
            )
        elif op == "disconnect_device":
            await self.disconnect_device(
                event["user_id"],
                event["device_id"],
                code=int(event.get("code", 4401)),
                reason=str(event.get("reason", "device_revoked")),
                _from_fanout=True,
            )
        elif op == "grant_bot_channel":
            self.grant_bot_channel(event["user_id"], event["channel_id"])
        elif op == "set_bot_channels":
            self.set_bot_channels(event["user_id"], set(event.get("channel_ids", ())))
        elif op == "revoke_bot_channel":
            self.revoke_bot_channel(event["user_id"], event["channel_id"])
        elif op == "clear_bot_channels":
            self.clear_bot_channels(event["user_id"])
        elif op == "grant_guest_channel":
            self.grant_guest_channel(
                event["user_id"],
                event["channel_id"],
                home_domain=event.get("home_domain"),
            )
        elif op == "set_guest_channels":
            self.set_guest_channels(
                event["user_id"],
                event.get("home_domain", ""),
                set(event.get("channel_ids", ())),
            )
        elif op == "revoke_guest_channel":
            self.revoke_guest_channel(event["user_id"], event["channel_id"])
        elif op == "clear_guest_channels":
            self.clear_guest_channels(event["user_id"])
        elif op == "invalidate_auth_cache":
            self._apply_local_auth_cache_invalidation(
                user_id=event.get("user_id"),
                device_id=event.get("device_id"),
                session_id=event.get("session_id"),
            )
        elif op == "disconnect_domain_guests":
            await self.disconnect_domain_guests(
                event["domain"],
                code=int(event.get("code", 4403)),
                reason=str(event.get("reason", "peer_suspended")),
                _from_fanout=True,
            )

    def set_activity_cleared_callback(
        self,
        callback: Callable[[str, set[str]], Awaitable[None]] | None,
    ) -> None:
        """Register an async hook invoked when ``disconnect_user`` clears an activity audience."""
        self._activity_cleared_callback = callback

    def is_bot_user(self, user_id: str | UUID) -> bool:
        """Return ``True`` if ``user_id`` is registered as a bot user."""
        return _norm_id(user_id) in self._bot_users

    def bot_user_ids(self) -> frozenset[str]:
        """Return a snapshot of known bot user IDs."""
        return frozenset(self._bot_users)

    def is_guest_user(self, user_id: str | UUID) -> bool:
        """Return ``True`` if ``user_id`` is currently registered as a guest user."""
        return _norm_id(user_id) in self._guest_users

    def guest_user_ids(self) -> frozenset[str]:
        """Return a snapshot of currently registered guest user IDs."""
        return frozenset(self._guest_users.keys())

    def has_guest_channel_grant(
        self,
        guest_user_id: str | UUID,
        channel_id: str | UUID,
    ) -> bool:
        """Return ``True`` if ``channel_id`` is in the guest's cached WS allowlist."""
        return _norm_id(channel_id) in self._guest_channel_grants.get(
            _norm_id(guest_user_id), ()
        )

    def _index_add_bot_grant(self, bkey: str, ckey: str) -> None:
        self._channel_bot_grants.setdefault(ckey, set()).add(bkey)

    def _index_remove_bot_grant(self, bkey: str, ckey: str) -> None:
        bots = self._channel_bot_grants.get(ckey)
        if bots is not None:
            bots.discard(bkey)
            if not bots:
                del self._channel_bot_grants[ckey]

    def _index_add_guest_grant(self, gkey: str, ckey: str) -> None:
        self._channel_guest_grants.setdefault(ckey, set()).add(gkey)

    def _index_remove_guest_grant(self, gkey: str, ckey: str) -> None:
        guests = self._channel_guest_grants.get(ckey)
        if guests is not None:
            guests.discard(gkey)
            if not guests:
                del self._channel_guest_grants[ckey]

    def set_bot_channels(
        self,
        bot_user_id: str | UUID,
        channel_ids: set[str] | set[UUID],
    ) -> None:
        """Replace cached granted channel IDs used to strictly isolate bot WS fanout."""
        bkey = _norm_id(bot_user_id)
        new_grants = {_norm_id(cid) for cid in channel_ids}
        old_grants = self._bot_channel_grants.get(bkey, set())
        for old_ch in old_grants - new_grants:
            self._index_remove_bot_grant(bkey, old_ch)
        for new_ch in new_grants - old_grants:
            self._index_add_bot_grant(bkey, new_ch)
        self._bot_users.add(bkey)
        self._regular_user_ids.discard(bkey)
        self._bot_channel_grants[bkey] = new_grants

    def grant_bot_channel(self, bot_user_id: str | UUID, channel_id: str | UUID) -> None:
        """Add ``channel_id`` to ``bot_user_id``'s WS delivery allowlist."""
        bkey = _norm_id(bot_user_id)
        ckey = _norm_id(channel_id)
        self._bot_users.add(bkey)
        self._regular_user_ids.discard(bkey)
        self._bot_channel_grants.setdefault(bkey, set()).add(ckey)
        self._index_add_bot_grant(bkey, ckey)

    def revoke_bot_channel(self, bot_user_id: str | UUID, channel_id: str | UUID) -> None:
        """Remove ``channel_id`` from ``bot_user_id``'s WS delivery allowlist."""
        bkey = _norm_id(bot_user_id)
        ckey = _norm_id(channel_id)
        grants = self._bot_channel_grants.get(bkey)
        if grants is not None:
            grants.discard(ckey)
        self._index_remove_bot_grant(bkey, ckey)
        self.clear_channel_subscription(bkey, channel_id)

    def clear_bot_channels(self, bot_user_id: str | UUID) -> None:
        """Clear all cached WS channel grants for a deleted/revoked bot."""
        bkey = _norm_id(bot_user_id)
        old_grants = self._bot_channel_grants.pop(bkey, None)
        if old_grants:
            for ckey in old_grants:
                self._index_remove_bot_grant(bkey, ckey)

    def set_guest_channels(
        self,
        guest_user_id: str | UUID,
        home_domain: str,
        channel_ids: set[str] | set[UUID],
    ) -> None:
        """Replace cached allowed channel IDs used to strictly isolate guest WS fanout."""
        gkey = _norm_id(guest_user_id)
        new_grants = {_norm_id(cid) for cid in channel_ids}
        old_grants = self._guest_channel_grants.get(gkey, set())
        for old_ch in old_grants - new_grants:
            self._index_remove_guest_grant(gkey, old_ch)
        for new_ch in new_grants - old_grants:
            self._index_add_guest_grant(gkey, new_ch)
        self._guest_users[gkey] = home_domain.strip().lower()
        self._regular_user_ids.discard(gkey)
        self._guest_channel_grants[gkey] = new_grants

    def grant_guest_channel(
        self,
        guest_user_id: str | UUID,
        channel_id: str | UUID,
        *,
        home_domain: str | None = None,
    ) -> None:
        """Add ``channel_id`` to a guest's WS delivery allowlist."""
        gkey = _norm_id(guest_user_id)
        ckey = _norm_id(channel_id)
        if home_domain is not None:
            self._guest_users[gkey] = home_domain.strip().lower()
        else:
            self._guest_users.setdefault(gkey, "")
        self._regular_user_ids.discard(gkey)
        self._guest_channel_grants.setdefault(gkey, set()).add(ckey)
        self._index_add_guest_grant(gkey, ckey)

    def revoke_guest_channel(self, guest_user_id: str | UUID, channel_id: str | UUID) -> None:
        """Remove ``channel_id`` from a guest's WS delivery allowlist."""
        gkey = _norm_id(guest_user_id)
        ckey = _norm_id(channel_id)
        grants = self._guest_channel_grants.get(gkey)
        if grants is not None:
            grants.discard(ckey)
        self._index_remove_guest_grant(gkey, ckey)
        self.clear_channel_subscription(gkey, channel_id)

    def clear_guest_channels(self, guest_user_id: str | UUID) -> None:
        """Clear cached WS channel grants for a guest user."""
        gkey = _norm_id(guest_user_id)
        old_grants = self._guest_channel_grants.pop(gkey, None)
        if old_grants:
            for ckey in old_grants:
                self._index_remove_guest_grant(gkey, ckey)
        self._guest_users.pop(gkey, None)
        self._regular_user_ids.discard(gkey)

    async def agrant_bot_channel(
        self,
        bot_user_id: str | UUID,
        channel_id: str | UUID,
        *,
        _from_fanout: bool = False,
    ) -> None:
        """Grant a bot's WS channel allowlist entry locally and fan out to sibling workers."""
        bkey = _norm_id(bot_user_id)
        ckey = _norm_id(channel_id)
        self.grant_bot_channel(bkey, ckey)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout("grant_bot_channel", user_id=bkey, channel_id=ckey)

    async def aset_bot_channels(
        self,
        bot_user_id: str | UUID,
        channel_ids: set[str] | set[UUID],
        *,
        _from_fanout: bool = False,
    ) -> None:
        """Replace a bot's WS channel allowlist locally and fan out to sibling workers."""
        bkey = _norm_id(bot_user_id)
        norm_ids = sorted(_norm_id(cid) for cid in channel_ids)
        self.set_bot_channels(bkey, set(norm_ids))
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout("set_bot_channels", user_id=bkey, channel_ids=norm_ids)

    async def agrant_guest_channel(
        self,
        guest_user_id: str | UUID,
        channel_id: str | UUID,
        *,
        home_domain: str | None = None,
        _from_fanout: bool = False,
    ) -> None:
        """Grant a guest's WS channel allowlist entry locally and fan out to sibling workers."""
        gkey = _norm_id(guest_user_id)
        ckey = _norm_id(channel_id)
        norm_dom = home_domain.strip().lower() if home_domain is not None else None
        self.grant_guest_channel(gkey, ckey, home_domain=norm_dom)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout(
                "grant_guest_channel",
                user_id=gkey,
                channel_id=ckey,
                home_domain=norm_dom,
            )

    async def aset_guest_channels(
        self,
        guest_user_id: str | UUID,
        home_domain: str,
        channel_ids: set[str] | set[UUID],
        *,
        _from_fanout: bool = False,
    ) -> None:
        """Replace a guest's WS channel allowlist locally and fan out to sibling workers."""
        gkey = _norm_id(guest_user_id)
        norm_dom = home_domain.strip().lower()
        norm_ids = sorted(_norm_id(cid) for cid in channel_ids)
        self.set_guest_channels(gkey, norm_dom, set(norm_ids))
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout(
                "set_guest_channels",
                user_id=gkey,
                home_domain=norm_dom,
                channel_ids=norm_ids,
            )

    async def ainvalidate_auth_cache(
        self,
        *,
        user_id: str | UUID | None = None,
        device_id: str | UUID | None = None,
        session_id: str | UUID | None = None,
        _from_fanout: bool = False,
    ) -> None:
        """Evict matching auth cache entries locally and across sibling workers."""
        ukey = _norm_id(user_id) if user_id is not None else None
        dkey = _norm_id(device_id) if device_id is not None else None
        skey = _norm_id(session_id) if session_id is not None else None
        self._apply_local_auth_cache_invalidation(
            user_id=ukey,
            device_id=dkey,
            session_id=skey,
        )
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout(
                "invalidate_auth_cache",
                user_id=ukey,
                device_id=dkey,
                session_id=skey,
            )

    async def arevoke_bot_channel(
        self,
        bot_user_id: str | UUID,
        channel_id: str | UUID,
        *,
        _from_fanout: bool = False,
    ) -> None:
        """Revoke a bot's WS channel grant locally and fan out to sibling workers."""
        bkey = _norm_id(bot_user_id)
        ckey = _norm_id(channel_id)
        self.revoke_bot_channel(bkey, ckey)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout("revoke_bot_channel", user_id=bkey, channel_id=ckey)

    async def aclear_bot_channels(
        self,
        bot_user_id: str | UUID,
        *,
        _from_fanout: bool = False,
    ) -> None:
        """Clear all cached WS channel grants for a bot locally and across workers."""
        bkey = _norm_id(bot_user_id)
        self.clear_bot_channels(bkey)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout("clear_bot_channels", user_id=bkey)

    async def arevoke_guest_channel(
        self,
        guest_user_id: str | UUID,
        channel_id: str | UUID,
        *,
        _from_fanout: bool = False,
    ) -> None:
        """Revoke a guest's WS channel grant locally and fan out to sibling workers."""
        gkey = _norm_id(guest_user_id)
        ckey = _norm_id(channel_id)
        self.revoke_guest_channel(gkey, ckey)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout("revoke_guest_channel", user_id=gkey, channel_id=ckey)

    async def aclear_guest_channels(
        self,
        guest_user_id: str | UUID,
        *,
        _from_fanout: bool = False,
    ) -> None:
        """Clear all cached WS channel grants for a guest locally and across workers."""
        gkey = _norm_id(guest_user_id)
        self.clear_guest_channels(gkey)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout("clear_guest_channels", user_id=gkey)

    def _remove_conn_channel(self, conn: WsConnection) -> None:
        old_ch = self._conn_channel.pop(conn, None)
        if old_ch is None:
            return
        bucket = self._connections.get(conn.user_id)
        if bucket:
            for other in bucket:
                if other is not conn and self._conn_channel.get(other) == old_ch:
                    return
        subs = self._channel_subscribers.get(old_ch)
        if subs is not None:
            subs.discard(conn.user_id)
            if not subs:
                del self._channel_subscribers[old_ch]

    def subscribe_channel(self, conn: WsConnection, channel_id: str | UUID | None) -> None:
        """Bind ``conn`` to a single actively viewed channel (or ``None`` to unsubscribe)."""
        self._remove_conn_channel(conn)
        if channel_id is None or conn.closed:
            return
        ckey = _norm_id(channel_id)
        self._conn_channel[conn] = ckey
        self._channel_subscribers.setdefault(ckey, set()).add(conn.user_id)

    def clear_channel_subscription(
        self,
        user_id: str | UUID,
        channel_id: str | UUID,
    ) -> None:
        """Remove any active channel presence subscription matching ``(user_id, channel_id)``."""
        ukey = _norm_id(user_id)
        ckey = _norm_id(channel_id)
        bucket = self._connections.get(ukey)
        if bucket:
            for conn in list(bucket):
                if self._conn_channel.get(conn) == ckey:
                    self._remove_conn_channel(conn)
        subs = self._channel_subscribers.get(ckey)
        if subs is not None:
            subs.discard(ukey)
            if not subs:
                del self._channel_subscribers[ckey]

    def channel_peer_user_ids(self, user_id: str | UUID) -> set[str]:
        """Return normalized user IDs actively viewing any channel that ``user_id`` views."""
        ukey = _norm_id(user_id)
        bucket = self._connections.get(ukey)
        if not bucket:
            return set()
        channels: set[str] = set()
        for conn in bucket:
            ch = self._conn_channel.get(conn)
            if ch is not None:
                channels.add(ch)
        if not channels:
            return set()
        peers: set[str] = set()
        for ch in channels:
            peers.update(self._channel_subscribers.get(ch, ()))
        peers.discard(ukey)
        return peers

    def connection_count(self, user_id: str | UUID) -> int:
        bucket = self._connections.get(_norm_id(user_id))
        return len(bucket) if bucket is not None else 0

    def total_connections(self) -> int:
        """Return total number of active WebSocket connections across all users."""
        return sum(len(bucket) for bucket in self._connections.values())

    def _ensure_writer(self, conn: WsConnection) -> None:
        if conn.closed or (conn.writer_task is not None and not conn.writer_task.done()):
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        conn.writer_task = loop.create_task(self._writer_loop(conn))

    async def _writer_loop(self, conn: WsConnection) -> None:
        try:
            while True:
                item = await conn.send_queue.get()
                if item is _DRAIN_SENTINEL:
                    break
                if not isinstance(item, str):
                    continue
                await asyncio.wait_for(
                    conn.websocket.send_text(item),
                    timeout=self._send_timeout_seconds,
                )
        except asyncio.CancelledError:
            raise
        except Exception:
            logger.debug(
                "pruning stale websocket connection",
                extra={"user_id": conn.user_id, "device_id": conn.device_id},
            )
            self.unregister(conn)
            with contextlib.suppress(Exception):
                await conn.websocket.close(code=1011, reason="Send failed or timed out")

    def register(
        self,
        websocket: WebSocket,
        user_id: str | UUID,
        device_id: str | UUID,
        session_jti: str,
        *,
        is_bot: bool = False,
        is_guest: bool = False,
        home_domain: str | None = None,
    ) -> tuple[WsConnection, bool]:
        """Register an authenticated socket. Returns ``(connection, became_online)``."""
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id)
        norm_domain = home_domain.strip().lower() if home_domain else None
        if is_bot:
            self._bot_users.add(ukey)
            self._regular_user_ids.discard(ukey)
        if is_guest:
            self._guest_users[ukey] = norm_domain or ""
            self._regular_user_ids.discard(ukey)
        if ukey not in self._bot_users and ukey not in self._guest_users:
            self._regular_user_ids.add(ukey)
        bucket = self._connections.get(ukey)
        if bucket is not None and len(bucket) >= self._max_connections_per_user:
            raise WsConnectionLimitError(
                f"Maximum concurrent WebSocket connections ({self._max_connections_per_user}) "
                "reached for user"
            )
        conn = WsConnection(
            websocket=websocket,
            user_id=ukey,
            device_id=dkey,
            session_jti=session_jti,
            is_bot=is_bot,
            is_guest=is_guest,
            home_domain=norm_domain,
            send_queue=asyncio.Queue(maxsize=self._queue_maxsize),
        )
        became_online = False
        if bucket is None:
            bucket = set()
            self._connections[ukey] = bucket
            self._presence[ukey] = "online"
            became_online = True
        bucket.add(conn)
        self._ensure_writer(conn)
        return conn, became_online

    def unregister(self, conn: WsConnection) -> bool:
        """Remove a closed socket and cancel its writer task.

        Returns ``True`` if user has no remaining connections.
        """
        conn.closed = True
        self._remove_conn_channel(conn)
        writer = conn.writer_task
        if writer is not None and not writer.done():
            current: asyncio.Task[Any] | None = None
            with contextlib.suppress(RuntimeError):
                current = asyncio.current_task()
            if current is not writer:
                writer.cancel()

        bucket = self._connections.get(conn.user_id)
        if bucket is None:
            return False
        bucket.discard(conn)
        if not bucket:
            del self._connections[conn.user_id]
            self._regular_user_ids.discard(conn.user_id)
            self._presence.pop(conn.user_id, None)
            self._guest_users.pop(conn.user_id, None)
            self._activities.pop(conn.user_id, None)
            return True
        return False

    async def close_connection(
        self,
        conn: WsConnection,
        *,
        drain: bool = False,
        drain_timeout: float = 1.0,
    ) -> None:
        """Cleanly stop and await ``conn.writer_task`` without leaking background tasks."""
        writer = conn.writer_task
        if writer is None:
            conn.closed = True
            return
        if writer.done():
            conn.closed = True
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await writer
            return

        if drain:
            try:
                conn.send_queue.put_nowait(_DRAIN_SENTINEL)
                await asyncio.wait_for(asyncio.shield(writer), timeout=drain_timeout)
                conn.closed = True
                return
            except (asyncio.QueueFull, TimeoutError):
                pass
            except (asyncio.CancelledError, Exception):
                conn.closed = True
                return

        conn.closed = True
        writer.cancel()
        with contextlib.suppress(asyncio.CancelledError, Exception):
            await writer

    def set_presence(self, user_id: str | UUID, status: str) -> bool:
        """Update user presence if valid and connected. Returns ``True`` if changed."""
        if status not in VALID_PRESENCE_STATES:
            return False
        ukey = _norm_id(user_id)
        if ukey not in self._connections:
            return False
        previous = self._presence.get(ukey)
        self._presence[ukey] = status
        return previous != status

    def get_presence(self, user_id: str | UUID) -> str:
        """Return ``online | idle | dnd | offline`` for ``user_id``."""
        return self._presence.get(_norm_id(user_id), "offline")

    def set_activity(
        self,
        user_id: str | UUID,
        activity: dict[str, Any],
        visibility: str,
    ) -> dict[str, Any]:
        """Store ephemeral in-RAM game/Steam activity for ``user_id`` (zero DB persistence)."""
        if visibility not in VALID_ACTIVITY_VISIBILITIES:
            raise ValueError(f"Invalid activity visibility '{visibility}'")
        ukey = _norm_id(user_id)
        public = {
            "title": str(activity["title"]),
            "app_id": int(activity["app_id"]),
            "started_at": str(activity["started_at"]),
        }
        self._activities[ukey] = {**public, "visibility": visibility}
        return public

    def clear_activity(self, user_id: str | UUID) -> dict[str, Any] | None:
        """Remove ephemeral activity for ``user_id`` and return the previous entry if any."""
        return self._activities.pop(_norm_id(user_id), None)

    def get_activity(self, user_id: str | UUID) -> dict[str, Any] | None:
        """Return a copy of the stored activity record (including ``visibility``), or ``None``."""
        entry = self._activities.get(_norm_id(user_id))
        return dict(entry) if entry is not None else None

    def get_activity_for_viewer(
        self,
        subject_user_id: str | UUID,
        viewer_user_id: str | UUID,
        *,
        is_friend: bool,
        is_blocked: bool,
    ) -> dict[str, Any] | None:
        """Return public activity payload if ``viewer_user_id`` is allowed to see it."""
        if is_blocked:
            return None
        skey = _norm_id(subject_user_id)
        vkey = _norm_id(viewer_user_id)
        entry = self._activities.get(skey)
        if entry is None:
            return None
        if vkey != skey and entry["visibility"] == "friends_only" and not is_friend:
            return None
        return {
            "title": entry["title"],
            "app_id": entry["app_id"],
            "started_at": entry["started_at"],
        }

    def get_activity_audience(self, user_id: str | UUID) -> set[str]:
        """Return a copy of the last broadcast audience user IDs for ``user_id``'s activity."""
        return set(self._activity_audience.get(_norm_id(user_id), ()))

    def set_activity_audience(
        self,
        user_id: str | UUID,
        audience: set[str] | set[UUID],
    ) -> None:
        """Record the active audience user IDs that currently hold ``user_id``'s activity."""
        ukey = _norm_id(user_id)
        norm = {_norm_id(uid) for uid in audience}
        if norm:
            self._activity_audience[ukey] = norm
        else:
            self._activity_audience.pop(ukey, None)

    def pop_activity_audience(self, user_id: str | UUID) -> set[str]:
        """Clear and return the last broadcast audience user IDs for ``user_id``'s activity."""
        return self._activity_audience.pop(_norm_id(user_id), set())

    def remove_from_activity_audience(
        self,
        subject_user_id: str | UUID,
        viewer_user_id: str | UUID,
    ) -> bool:
        """Remove ``viewer_user_id`` from ``subject_user_id``'s cached activity audience."""
        skey = _norm_id(subject_user_id)
        vkey = _norm_id(viewer_user_id)
        audience = self._activity_audience.get(skey)
        if not audience or vkey not in audience:
            return False
        audience.discard(vkey)
        if not audience:
            del self._activity_audience[skey]
        return True

    def online_user_ids(self) -> list[str]:
        return list(self._connections.keys())

    def _serialize_envelope(self, event_type: str, payload: dict[str, Any]) -> str:
        return json.dumps(build_event_envelope(event_type, payload), separators=(",", ":"))

    def enqueue_raw(self, conn: WsConnection, raw_frame: str) -> bool:
        """Non-blockingly enqueue a pre-serialized frame; evict connection if queue is full."""
        if conn.closed:
            return False
        self._ensure_writer(conn)
        try:
            conn.send_queue.put_nowait(raw_frame)
            return True
        except asyncio.QueueFull:
            logger.debug(
                "evicting slow websocket connection due to full send queue",
                extra={"user_id": conn.user_id, "device_id": conn.device_id},
            )
            self.unregister(conn)
            with contextlib.suppress(RuntimeError):
                loop = asyncio.get_running_loop()
                loop.create_task(self._safe_close_socket(conn.websocket, 1008, "Slow consumer"))
            return False

    def enqueue_json(self, conn: WsConnection, data: dict[str, Any]) -> bool:
        """Serialize ``data`` compactly and enqueue it on ``conn``'s single writer queue."""
        raw = json.dumps(data, separators=(",", ":"))
        return self.enqueue_raw(conn, raw)

    @staticmethod
    async def _safe_close_socket(websocket: WebSocket, code: int, reason: str) -> None:
        with contextlib.suppress(Exception):
            await websocket.close(code=code, reason=reason)

    async def _fanout(self, targets: list[WsConnection], raw_frame: str) -> int:
        if not targets:
            return 0
        sent = 0
        for conn in targets:
            if self.enqueue_raw(conn, raw_frame):
                sent += 1
        return sent

    def should_broadcast_presence(self, user_id: str | UUID, status: str) -> bool:
        """Coalesce duplicate identical presence bursts within a short reconnect window."""
        ukey = _norm_id(user_id)
        now = time.monotonic()
        prev = self._last_presence_broadcast.get(ukey)
        if (
            prev is not None
            and prev[0] == status
            and (now - prev[1]) < _PRESENCE_COALESCE_WINDOW_SECONDS
        ):
            return False
        self._last_presence_broadcast[ukey] = (status, now)
        if len(self._last_presence_broadcast) > 4096:
            cutoff = now - (_PRESENCE_COALESCE_WINDOW_SECONDS * 2)
            stale = [k for k, (_, ts) in self._last_presence_broadcast.items() if ts < cutoff]
            for k in stale:
                self._last_presence_broadcast.pop(k, None)
        return True

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
        *,
        device_id: str | UUID | None = None,
        _from_fanout: bool = False,
    ) -> int:
        """Enqueue an event envelope non-blockingly to ``user_id``'s active connections."""
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id) if device_id is not None else None
        sent = 0
        bucket = self._connections.get(ukey)
        if bucket:
            targets = (
                [conn for conn in list(bucket) if conn.device_id == dkey]
                if dkey is not None
                else list(bucket)
            )
            if targets:
                raw_frame = self._serialize_envelope(event_type, payload)
                sent = await self._fanout(targets, raw_frame)
        if not _from_fanout and self._fanout_backend is not None:
            self._enqueue_fanout(
                "send_to_user",
                user_id=ukey,
                event_type=event_type,
                payload=payload,
                device_id=dkey,
            )
        return sent

    async def send_to_users(
        self,
        user_ids: list[str | UUID] | set[str] | set[UUID],
        event_type: str,
        payload: dict[str, Any],
        *,
        _from_fanout: bool = False,
    ) -> int:
        """Pre-serialize an event envelope ONCE and enqueue to all active target connections."""
        if not user_ids:
            return 0
        seen_users: set[str] = set()
        dedup_ids: list[str | UUID] = []
        for uid in user_ids:
            ukey = _norm_id(uid)
            if ukey in seen_users:
                continue
            seen_users.add(ukey)
            dedup_ids.append(uid)
        if type(self).send_to_user is not AppWsHub.send_to_user:
            accepts_fanout = "_from_fanout" in inspect.signature(
                type(self).send_to_user
            ).parameters
            sent = 0
            for uid in dedup_ids:
                if accepts_fanout:
                    sent += await self.send_to_user(uid, event_type, payload, _from_fanout=True)
                else:
                    sent += await self.send_to_user(uid, event_type, payload)
        else:
            targets: list[WsConnection] = []
            for ukey in seen_users:
                bucket = self._connections.get(ukey)
                if bucket:
                    targets.extend(bucket)
            if targets:
                raw_frame = self._serialize_envelope(event_type, payload)
                sent = await self._fanout(targets, raw_frame)
            else:
                sent = 0
        if not _from_fanout and self._fanout_backend is not None:
            self._enqueue_fanout(
                "send_to_users",
                user_ids=sorted(seen_users),
                event_type=event_type,
                payload=payload,
            )
        return sent

    async def broadcast_all(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
        exclude_user_ids: set[str] | set[UUID] | None = None,
        include_bots: bool = False,
        _from_fanout: bool = False,
    ) -> int:
        """Broadcast a pre-serialized event envelope non-blockingly to connected users.

        By default, bots are excluded so ungranted global channel/server events never leak.
        """
        excluded: set[str] = set()
        if exclude_user_id is not None:
            excluded.add(_norm_id(exclude_user_id))
        if exclude_user_ids is not None:
            excluded.update(_norm_id(uid) for uid in exclude_user_ids)
        targets: list[WsConnection] = []
        if include_bots:
            for ukey, bucket in list(self._connections.items()):
                if excluded and ukey in excluded:
                    continue
                if ukey in self._guest_users:
                    continue
                targets.extend(bucket)
        else:
            for ukey in list(self._regular_user_ids):
                if excluded and ukey in excluded:
                    continue
                bucket = self._connections.get(ukey)
                if bucket:
                    targets.extend(bucket)
        sent = 0
        if targets:
            raw_frame = self._serialize_envelope(event_type, payload)
            sent = await self._fanout(targets, raw_frame)
        if not _from_fanout and self._fanout_backend is not None:
            self._enqueue_fanout(
                "broadcast_all",
                event_type=event_type,
                payload=payload,
                exclude_user_id=_norm_id(exclude_user_id) if exclude_user_id is not None else None,
                exclude_user_ids=sorted(excluded) if excluded else None,
                include_bots=include_bots,
            )
        return sent

    async def broadcast_channel(
        self,
        channel_id: str | UUID,
        member_user_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
        _from_fanout: bool = False,
    ) -> int:
        """Broadcast an event to a channel (strictly isolating bots to granted channels)."""
        ckey = _norm_id(channel_id)
        excluded = _norm_id(exclude_user_id) if exclude_user_id is not None else None
        targets: list[WsConnection] = []
        if member_user_ids is None:
            seen_users: set[str] = set()
            for ukey in list(self._regular_user_ids):
                if excluded is not None and ukey == excluded:
                    continue
                bucket = self._connections.get(ukey)
                if bucket:
                    seen_users.add(ukey)
                    targets.extend(bucket)
            for bkey in list(self._channel_bot_grants.get(ckey, ())):
                if bkey in seen_users or (excluded is not None and bkey == excluded):
                    continue
                bucket = self._connections.get(bkey)
                if bucket:
                    seen_users.add(bkey)
                    targets.extend(bucket)
            for gkey in list(self._channel_guest_grants.get(ckey, ())):
                if gkey in seen_users or (excluded is not None and gkey == excluded):
                    continue
                bucket = self._connections.get(gkey)
                if bucket:
                    seen_users.add(gkey)
                    targets.extend(bucket)
        else:
            target_ids = {_norm_id(uid) for uid in member_user_ids}
            if excluded is not None:
                target_ids.discard(excluded)
            for ukey in target_ids:
                bucket = self._connections.get(ukey)
                if not bucket:
                    continue
                if ukey in self._bot_users and ckey not in self._bot_channel_grants.get(ukey, ()):
                    continue
                if ukey in self._guest_users and ckey not in self._guest_channel_grants.get(
                    ukey, ()
                ):
                    continue
                targets.extend(bucket)
            # Include bots explicitly granted to THIS private channel in O(granted_bots).
            for bkey in list(self._channel_bot_grants.get(ckey, ())):
                if bkey in target_ids or (excluded is not None and bkey == excluded):
                    continue
                bucket = self._connections.get(bkey)
                if bucket:
                    targets.extend(bucket)
        sent = 0
        if targets:
            raw_frame = self._serialize_envelope(event_type, payload)
            sent = await self._fanout(targets, raw_frame)
        if not _from_fanout and self._fanout_backend is not None:
            use_compact = (
                member_user_ids is not None
                and len(member_user_ids) > self._compact_member_threshold
                and self._member_resolver is not None
            )
            if use_compact:
                self._enqueue_fanout(
                    "broadcast_channel",
                    channel_id=ckey,
                    member_user_ids=None,
                    resolve_members=True,
                    event_type=event_type,
                    payload=payload,
                    exclude_user_id=excluded,
                )
            else:
                self._enqueue_fanout(
                    "broadcast_channel",
                    channel_id=ckey,
                    member_user_ids=(
                        sorted(_norm_id(uid) for uid in member_user_ids)
                        if member_user_ids is not None
                        else None
                    ),
                    event_type=event_type,
                    payload=payload,
                    exclude_user_id=excluded,
                )
        return sent

    async def disconnect_user(
        self,
        user_id: str | UUID,
        *,
        code: int = 4403,
        reason: str = "kicked",
        _from_fanout: bool = False,
    ) -> int:
        """Close all WebSocket connections owned by ``user_id`` and clear activity audience."""
        ukey = _norm_id(user_id)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout(
                "disconnect_user",
                user_id=ukey,
                code=code,
                reason=reason,
            )
        bucket = self._connections.pop(ukey, None)
        self._regular_user_ids.discard(ukey)
        self._presence.pop(ukey, None)
        self._activities.pop(ukey, None)
        cleared_audience = self._activity_audience.pop(ukey, set())
        was_guest = self._guest_users.pop(ukey, None) is not None
        closed = 0
        if bucket:
            for conn in list(bucket):
                conn.closed = True
                self._remove_conn_channel(conn)
                if conn.writer_task is not None and not conn.writer_task.done():
                    conn.writer_task.cancel()
                try:
                    await conn.websocket.close(code=code, reason=reason)
                except Exception as exc:
                    logger.debug(
                        "failed closing websocket during disconnect_user",
                        extra={"user_id": ukey, "error": type(exc).__name__},
                    )
                closed += 1
        if cleared_audience and not was_guest:
            if not _from_fanout and self._activity_cleared_callback is not None:
                await self._activity_cleared_callback(ukey, cleared_audience)
            else:
                recipients = {
                    peer
                    for peer in cleared_audience
                    if peer in self._connections and peer not in self._bot_users
                }
                if recipients:
                    await self.send_to_users(
                        recipients,
                        "activity_updated",
                        {"user_id": ukey, "activity": None},
                        _from_fanout=_from_fanout,
                    )
        return closed

    async def disconnect_domain_guests(
        self,
        domain: str,
        *,
        code: int = 4403,
        reason: str = "peer_suspended",
        _from_fanout: bool = False,
    ) -> int:
        """Disconnect all active WebSocket connections belonging to guests from ``domain``."""
        norm_domain = domain.strip().lower()
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout(
                "disconnect_domain_guests",
                domain=norm_domain,
                code=code,
                reason=reason,
            )
        target_users = [
            ukey for ukey, dom in list(self._guest_users.items()) if dom == norm_domain
        ]
        closed = 0
        for ukey in target_users:
            self.clear_guest_channels(ukey)
            if (
                self._fanout_backend is None
                or type(self).disconnect_user is not AppWsHub.disconnect_user
            ):
                closed += await self.disconnect_user(ukey, code=code, reason=reason)
            else:
                closed += await self.disconnect_user(
                    ukey,
                    code=code,
                    reason=reason,
                    _from_fanout=True,
                )
        return closed

    async def disconnect_device(
        self,
        user_id: str | UUID,
        device_id: str | UUID,
        *,
        code: int = 4401,
        reason: str = "device_revoked",
        _from_fanout: bool = False,
    ) -> int:
        """Close all WebSocket connections bound to ``(user_id, device_id)``."""
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id)
        if not _from_fanout and self._fanout_backend is not None:
            await self._publish_fanout(
                "disconnect_device",
                user_id=ukey,
                device_id=dkey,
                code=code,
                reason=reason,
            )
        bucket = self._connections.get(ukey)
        if not bucket:
            return 0
        targets = [conn for conn in list(bucket) if conn.device_id == dkey]
        closed = 0
        for conn in targets:
            self.unregister(conn)
            try:
                await conn.websocket.close(code=code, reason=reason)
            except Exception as exc:
                logger.debug(
                    "failed closing websocket during disconnect_device",
                    extra={"user_id": ukey, "device_id": dkey, "error": type(exc).__name__},
                )
            closed += 1
        return closed

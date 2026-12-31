"""Cross-worker WebSocket event fanout backends with echo suppression."""

from __future__ import annotations

import asyncio
import contextlib
import json
import logging
import secrets
from collections.abc import Awaitable, Callable
from datetime import UTC, datetime, timedelta
from typing import Any, Protocol
from uuid import UUID, uuid4

from sqlalchemy import delete, select
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from campfire_server.db.models import WsPubsubOverflow

logger = logging.getLogger("campfire_server.scale.ws_fanout")

# PostgreSQL NOTIFY payloads cap at 8000 bytes; reserve headroom for JSON wrapper.
NOTIFY_OVERFLOW_THRESHOLD_BYTES = 7500
DEFAULT_FANOUT_CHANNEL = "campfire_ws_fanout"

FanoutHandler = Callable[[dict[str, Any]], Awaitable[None]]


class WsFanoutBackend(Protocol):
    """Protocol for cross-worker WebSocket event fanout."""

    worker_id: str

    async def publish(self, channel: str, event: dict[str, Any]) -> None: ...

    async def subscribe(self, channel: str, handler: FanoutHandler) -> None: ...

    async def unsubscribe(self, channel: str) -> None: ...

    async def aclose(self) -> None: ...


class InMemoryBus:
    """In-process pub/sub bus for testing multi-worker fanout without Redis/Postgres."""

    def __init__(self) -> None:
        self._subscribers: dict[str, list[tuple[str, FanoutHandler]]] = {}

    def register(self, channel: str, worker_id: str, handler: FanoutHandler) -> None:
        bucket = self._subscribers.setdefault(channel, [])
        # Replace any previous registration for the same worker on this channel.
        self._subscribers[channel] = [
            (wid, h) for wid, h in bucket if wid != worker_id
        ] + [(worker_id, handler)]

    def unregister(self, channel: str, worker_id: str) -> None:
        bucket = self._subscribers.get(channel)
        if not bucket:
            return
        remaining = [(wid, h) for wid, h in bucket if wid != worker_id]
        if remaining:
            self._subscribers[channel] = remaining
        else:
            self._subscribers.pop(channel, None)

    async def publish(self, channel: str, origin_worker_id: str, event: dict[str, Any]) -> None:
        targets = list(self._subscribers.get(channel, ()))
        for worker_id, handler in targets:
            if worker_id == origin_worker_id:
                continue
            await handler(event)


class InMemoryWsFanout:
    """Default zero-overhead fanout backend (optionally linked via ``InMemoryBus``)."""

    def __init__(
        self,
        *,
        worker_id: str | None = None,
        bus: InMemoryBus | None = None,
    ) -> None:
        self.worker_id = worker_id or f"w-{secrets.token_hex(6)}"
        self._bus = bus
        self._channels: set[str] = set()

    async def publish(self, channel: str, event: dict[str, Any]) -> None:
        if self._bus is None:
            return
        envelope = {**event, "origin_worker_id": self.worker_id}
        await self._bus.publish(channel, self.worker_id, envelope)

    async def subscribe(self, channel: str, handler: FanoutHandler) -> None:
        if self._bus is None:
            return
        self._channels.add(channel)
        self._bus.register(channel, self.worker_id, handler)

    async def unsubscribe(self, channel: str) -> None:
        if self._bus is None:
            return
        self._channels.discard(channel)
        self._bus.unregister(channel, self.worker_id)

    async def aclose(self) -> None:
        if self._bus is None:
            self._channels.clear()
            return
        for channel in list(self._channels):
            self._bus.unregister(channel, self.worker_id)
        self._channels.clear()


def _validate_pg_channel_name(channel: str) -> str:
    cleaned = channel.strip().lower()
    if not cleaned or not all(ch.isalnum() or ch == "_" for ch in cleaned):
        raise ValueError(f"Invalid PostgreSQL LISTEN/NOTIFY channel name: {channel!r}")
    if len(cleaned) > 63:
        raise ValueError("PostgreSQL channel name must be <= 63 characters")
    return cleaned


class PostgresWsFanout:
    """PostgreSQL ``LISTEN/NOTIFY`` fanout with ``ws_pubsub_overflow`` fallback (> 7500 B).

    Suppresses echo loops by dropping notifications whose ``origin_worker_id`` matches
    ``self.worker_id``.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        worker_id: str | None = None,
        overflow_threshold_bytes: int = NOTIFY_OVERFLOW_THRESHOLD_BYTES,
        notify_sender: Callable[[str, str], Awaitable[None]] | None = None,
        batch_window_seconds: float = 0.005,
        max_batch_size: int = 64,
        notify_queue_maxsize: int = 4096,
        max_concurrent_overflow_fetches: int = 16,
    ) -> None:
        self._session_factory = session_factory
        self.worker_id = worker_id or f"w-{secrets.token_hex(6)}"
        self._overflow_threshold = overflow_threshold_bytes
        self._notify_sender = notify_sender
        self._batch_window_seconds = max(0.0, float(batch_window_seconds))
        self._max_batch_size = max(1, int(max_batch_size))
        self._notify_queue: asyncio.Queue[tuple[str, str] | None] = asyncio.Queue(
            maxsize=max(16, int(notify_queue_maxsize))
        )
        self._notify_flush_task: asyncio.Task[None] | None = None
        self._notify_conn: Any | None = None
        self._pg_dsn: str | None = None
        self._is_postgres: bool | None = None
        self._overflow_sem = asyncio.Semaphore(max(1, int(max_concurrent_overflow_fetches)))
        self._dispatch_tasks: set[asyncio.Task[None]] = set()
        self._handlers: dict[str, FanoutHandler] = {}
        self._listen_tasks: dict[str, asyncio.Task[None]] = {}
        self._closed = False

    async def _probe_postgres_dsn(self) -> str | None:
        if self._is_postgres is not None:
            return self._pg_dsn if self._is_postgres else None
        async with self._session_factory() as probe_db:
            bind = probe_db.get_bind() if hasattr(probe_db, "get_bind") else None
            if bind is None or bind.dialect.name != "postgresql":
                self._is_postgres = False
                return None
            url = bind.url.render_as_string(hide_password=False)
        self._pg_dsn = url.replace("postgresql+psycopg://", "postgresql://").replace(
            "postgresql+asyncpg://", "postgresql://"
        )
        self._is_postgres = True
        return self._pg_dsn

    def _ensure_notify_flusher(self) -> None:
        if self._closed or self._notify_sender is not None:
            return
        if self._notify_flush_task is not None and not self._notify_flush_task.done():
            return
        try:
            loop = asyncio.get_running_loop()
        except RuntimeError:
            return
        self._notify_flush_task = loop.create_task(
            self._notify_flush_loop(),
            name=f"campfire-pg-notify-flush-{self.worker_id}",
        )

    async def _send_notify_batch(self, batch: list[tuple[str, str]]) -> None:
        if not batch:
            return
        dsn = await self._probe_postgres_dsn()
        if not dsn:
            return
        try:
            import psycopg
        except ImportError:
            logger.warning("psycopg not installed; PostgresWsFanout publisher disabled")
            return

        if self._notify_conn is None or getattr(self._notify_conn, "closed", False):
            self._notify_conn = await psycopg.AsyncConnection.connect(dsn, autocommit=True)
        conn = self._notify_conn
        try:
            async with conn.pipeline():
                for chan, payload in batch:
                    await conn.execute("SELECT pg_notify(%s, %s)", (chan, payload))
        except Exception as exc:
            logger.warning(
                "PostgresWsFanout batched notify failed; resetting connection",
                extra={"worker_id": self.worker_id, "error": type(exc).__name__},
            )
            with contextlib.suppress(Exception):
                await conn.close()
            self._notify_conn = None

    async def _notify_flush_loop(self) -> None:
        while True:
            first = await self._notify_queue.get()
            if first is None:
                self._notify_queue.task_done()
                break
            batch: list[tuple[str, str]] = [first]
            self._notify_queue.task_done()
            deadline = asyncio.get_running_loop().time() + self._batch_window_seconds
            stop_after = False
            while len(batch) < self._max_batch_size:
                remaining = deadline - asyncio.get_running_loop().time()
                if remaining <= 0:
                    break
                try:
                    item = await asyncio.wait_for(self._notify_queue.get(), timeout=remaining)
                except TimeoutError:
                    break
                self._notify_queue.task_done()
                if item is None:
                    stop_after = True
                    break
                batch.append(item)
            try:
                await self._send_notify_batch(batch)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "PostgresWsFanout notify batch loop error",
                    extra={"error": type(exc).__name__},
                )
            if stop_after:
                break

    async def flush(self) -> None:
        """Drain any queued batched ``pg_notify`` events."""
        if self._notify_flush_task is None or self._notify_flush_task.done():
            return
        await self._notify_queue.join()

    async def publish(self, channel: str, event: dict[str, Any]) -> None:
        pg_channel = _validate_pg_channel_name(channel)
        wrapped = {**event, "origin_worker_id": self.worker_id}
        encoded = json.dumps(wrapped, separators=(",", ":"))
        encoded_bytes = encoded.encode("utf-8")

        if len(encoded_bytes) > self._overflow_threshold:
            overflow_id = uuid4()
            async with self._session_factory() as db:
                db.add(
                    WsPubsubOverflow(
                        id=overflow_id,
                        channel=pg_channel,
                        payload_json=wrapped,
                        origin_worker_id=self.worker_id,
                    )
                )
                await db.commit()
            wire_payload = json.dumps(
                {
                    "__overflow_id__": str(overflow_id),
                    "origin_worker_id": self.worker_id,
                },
                separators=(",", ":"),
            )
        else:
            wire_payload = encoded

        if self._notify_sender is not None:
            await self._notify_sender(pg_channel, wire_payload)
            return

        dsn = await self._probe_postgres_dsn()
        if not dsn:
            logger.debug(
                "skipping pg_notify on non-postgresql dialect",
                extra={"channel": pg_channel, "worker_id": self.worker_id},
            )
            return
        self._ensure_notify_flusher()
        try:
            self._notify_queue.put_nowait((pg_channel, wire_payload))
        except asyncio.QueueFull:
            logger.warning(
                "dropping pg_notify event because notify queue is full",
                extra={"channel": pg_channel, "worker_id": self.worker_id},
            )

    async def dispatch_raw_notification(self, channel: str, raw_payload: str) -> bool:
        """Process one received NOTIFY payload. Returns ``True`` if dispatched to a handler."""
        pg_channel = _validate_pg_channel_name(channel)
        handler = self._handlers.get(pg_channel)
        if handler is None:
            return False
        try:
            data = json.loads(raw_payload)
        except json.JSONDecodeError:
            logger.warning("ignoring malformed pg_notify fanout payload")
            return False
        if not isinstance(data, dict):
            return False
        if data.get("origin_worker_id") == self.worker_id:
            return False

        overflow_id_raw = data.get("__overflow_id__")
        if overflow_id_raw is not None:
            try:
                overflow_uuid = UUID(str(overflow_id_raw))
            except ValueError:
                return False
            async with self._session_factory() as db:
                row = (
                    await db.execute(
                        select(WsPubsubOverflow).where(WsPubsubOverflow.id == overflow_uuid)
                    )
                ).scalar_one_or_none()
            if row is None:
                return False
            if row.origin_worker_id == self.worker_id:
                return False
            data = dict(row.payload_json)
            if data.get("origin_worker_id") == self.worker_id:
                return False

        await handler(data)
        return True

    async def cleanup_overflow(
        self,
        *,
        keep_ids: set[UUID] | None = None,
        max_age_seconds: float | None = None,
    ) -> int:
        """Delete stale overflow rows (optional helper for periodic maintenance)."""
        async with self._session_factory() as db:
            stmt = delete(WsPubsubOverflow)
            if keep_ids:
                stmt = stmt.where(WsPubsubOverflow.id.notin_(keep_ids))
            if max_age_seconds is not None:
                cutoff = datetime.now(UTC) - timedelta(seconds=max_age_seconds)
                stmt = stmt.where(WsPubsubOverflow.created_at <= cutoff)
            res = await db.execute(stmt)
            await db.commit()
            return int(res.rowcount or 0)

    async def _dispatch_overflow_async(self, channel: str, raw_payload: str) -> None:
        async with self._overflow_sem:
            try:
                await self.dispatch_raw_notification(channel, raw_payload)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "PostgresWsFanout overflow dispatch failed",
                    extra={"channel": channel, "error": type(exc).__name__},
                )

    async def _pg_listen_loop(self, pg_channel: str) -> None:
        """Background psycopg3 async LISTEN loop when running on PostgreSQL."""
        dsn = await self._probe_postgres_dsn()
        if not dsn:
            return
        try:
            import psycopg
        except ImportError:
            logger.warning("psycopg not installed; PostgresWsFanout listener disabled")
            return

        while not self._closed:
            try:
                async with await psycopg.AsyncConnection.connect(dsn, autocommit=True) as conn:
                    await conn.execute(f"LISTEN {pg_channel}")
                    async for notify in conn.notifies():
                        if self._closed:
                            break
                        if '"__overflow_id__"' in notify.payload:
                            task = asyncio.create_task(
                                self._dispatch_overflow_async(notify.channel, notify.payload)
                            )
                            self._dispatch_tasks.add(task)
                            task.add_done_callback(self._dispatch_tasks.discard)
                        else:
                            await self.dispatch_raw_notification(notify.channel, notify.payload)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "PostgresWsFanout listener error; retrying",
                    extra={"channel": pg_channel, "error": type(exc).__name__},
                )
                await asyncio.sleep(1.0)

    async def subscribe(self, channel: str, handler: FanoutHandler) -> None:
        pg_channel = _validate_pg_channel_name(channel)
        self._handlers[pg_channel] = handler
        if self._notify_sender is None and pg_channel not in self._listen_tasks:
            try:
                loop = asyncio.get_running_loop()
            except RuntimeError:
                return
            self._listen_tasks[pg_channel] = loop.create_task(
                self._pg_listen_loop(pg_channel),
                name=f"campfire-pg-listen-{pg_channel}",
            )

    async def unsubscribe(self, channel: str) -> None:
        pg_channel = _validate_pg_channel_name(channel)
        self._handlers.pop(pg_channel, None)
        task = self._listen_tasks.pop(pg_channel, None)
        if task is not None and not task.done():
            task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await task

    async def aclose(self) -> None:
        self._closed = True
        for channel in list(self._listen_tasks.keys()):
            await self.unsubscribe(channel)
        if self._notify_flush_task is not None and not self._notify_flush_task.done():
            with contextlib.suppress(asyncio.QueueFull):
                self._notify_queue.put_nowait(None)
            with contextlib.suppress(asyncio.CancelledError, Exception):
                await asyncio.wait_for(self._notify_flush_task, timeout=2.0)
        self._notify_flush_task = None
        if self._dispatch_tasks:
            pending = list(self._dispatch_tasks)
            self._dispatch_tasks.clear()
            for task in pending:
                if not task.done():
                    task.cancel()
            for task in pending:
                with contextlib.suppress(asyncio.CancelledError, Exception):
                    await task
        if self._notify_conn is not None:
            with contextlib.suppress(Exception):
                await self._notify_conn.close()
            self._notify_conn = None
        self._handlers.clear()


class RedisWsFanout:
    """Optional Redis Pub/Sub fanout backend with lazy ``redis.asyncio`` import."""

    def __init__(
        self,
        redis_url: str,
        *,
        worker_id: str | None = None,
    ) -> None:
        self._redis_url = redis_url
        self.worker_id = worker_id or f"w-{secrets.token_hex(6)}"
        self._client: Any | None = None
        self._pubsub: Any | None = None
        self._handlers: dict[str, FanoutHandler] = {}
        self._reader_task: asyncio.Task[None] | None = None
        self._closed = False

    def _ensure_client(self) -> Any:
        if self._client is None:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            self._client = aioredis.from_url(self._redis_url, decode_responses=True)
        return self._client

    async def publish(self, channel: str, event: dict[str, Any]) -> None:
        client = self._ensure_client()
        wrapped = {**event, "origin_worker_id": self.worker_id}
        await client.publish(channel, json.dumps(wrapped, separators=(",", ":")))

    async def _reader_loop(self) -> None:
        if self._pubsub is None:
            return
        while not self._closed:
            try:
                msg = await self._pubsub.get_message(ignore_subscribe_messages=True, timeout=1.0)
                if not msg or msg.get("type") != "message":
                    continue
                chan = msg.get("channel")
                raw = msg.get("data")
                if not isinstance(chan, str) or not isinstance(raw, str):
                    continue
                handler = self._handlers.get(chan)
                if handler is None:
                    continue
                data = json.loads(raw)
                if isinstance(data, dict) and data.get("origin_worker_id") != self.worker_id:
                    await handler(data)
            except asyncio.CancelledError:
                raise
            except Exception as exc:
                logger.warning(
                    "RedisWsFanout reader error",
                    extra={"error": type(exc).__name__},
                )
                await asyncio.sleep(0.5)

    async def subscribe(self, channel: str, handler: FanoutHandler) -> None:
        client = self._ensure_client()
        if self._pubsub is None:
            self._pubsub = client.pubsub()
        self._handlers[channel] = handler
        await self._pubsub.subscribe(channel)
        if self._reader_task is None or self._reader_task.done():
            self._reader_task = asyncio.create_task(
                self._reader_loop(),
                name="campfire-redis-ws-fanout",
            )

    async def unsubscribe(self, channel: str) -> None:
        self._handlers.pop(channel, None)
        if self._pubsub is not None:
            await self._pubsub.unsubscribe(channel)

    async def aclose(self) -> None:
        self._closed = True
        if self._reader_task is not None and not self._reader_task.done():
            self._reader_task.cancel()
            with contextlib.suppress(asyncio.CancelledError):
                await self._reader_task
        if self._pubsub is not None:
            await self._pubsub.aclose()
            self._pubsub = None
        if self._client is not None:
            await self._client.aclose()
            self._client = None
        self._handlers.clear()

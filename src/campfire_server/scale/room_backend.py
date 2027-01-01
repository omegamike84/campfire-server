"""Pluggable multi-worker room state backends with atomic CAS / advisory locks."""

from __future__ import annotations

import asyncio
import copy
import json
from collections.abc import Callable
from datetime import UTC, datetime
from typing import Any, Protocol, TypeVar

from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import IntegrityError, OperationalError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from campfire_server.db.models import DistributedRoomState

T = TypeVar("T")

_MAX_CAS_RETRIES = 16


class RoomStateBackend(Protocol):
    """Protocol for cross-worker atomic room state persistence."""

    async def get_room(self, channel_id: str) -> dict[str, Any] | None: ...

    async def update_room_atomic(
        self,
        channel_id: str,
        mutator: Callable[[dict[str, Any]], tuple[dict[str, Any], T]],
    ) -> T: ...

    async def delete_room(self, channel_id: str) -> None: ...

    async def list_keys(self, prefix: str = "") -> list[str]: ...

    async def claim_seat_atomic(self, channel_id: str, seat_id: str, user_id: str) -> bool: ...

    async def aclose(self) -> None: ...


class InMemoryRoomBackend:
    """Single-worker in-memory room backend using per-channel ``asyncio.Lock``."""

    def __init__(self) -> None:
        self._locks: dict[str, asyncio.Lock] = {}
        self._rooms: dict[str, dict[str, Any]] = {}

    def _lock_for(self, channel_id: str) -> asyncio.Lock:
        lock = self._locks.get(channel_id)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[channel_id] = lock
        return lock

    async def get_room(self, channel_id: str) -> dict[str, Any] | None:
        key = str(channel_id).lower()
        state = self._rooms.get(key)
        return copy.deepcopy(state) if state is not None else None

    async def update_room_atomic(
        self,
        channel_id: str,
        mutator: Callable[[dict[str, Any]], tuple[dict[str, Any], T]],
    ) -> T:
        key = str(channel_id).lower()
        async with self._lock_for(key):
            current = copy.deepcopy(self._rooms.get(key, {}))
            updated, result = mutator(current)
            self._rooms[key] = copy.deepcopy(updated)
            return result

    async def delete_room(self, channel_id: str) -> None:
        key = str(channel_id).lower()
        async with self._lock_for(key):
            self._rooms.pop(key, None)

    async def list_keys(self, prefix: str = "") -> list[str]:
        norm = str(prefix).lower()
        return [k for k in list(self._rooms.keys()) if k.startswith(norm)]

    async def claim_seat_atomic(self, channel_id: str, seat_id: str, user_id: str) -> bool:
        """Atomically claim ``seat_id`` for ``user_id``. Returns ``False`` if held by another."""

        def _mutate(state: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            seats = dict(state.get("seats") or {})
            holder = seats.get(seat_id)
            if holder is not None and holder != user_id:
                return state, False
            seats[seat_id] = user_id
            state["seats"] = seats
            return state, True

        return await self.update_room_atomic(channel_id, _mutate)

    async def aclose(self) -> None:
        self._rooms.clear()
        self._locks.clear()


class PostgresRoomBackend:
    """Shared room state backed by ``distributed_room_state``.

    Uses ``pg_advisory_xact_lock`` on PostgreSQL for strict per-channel serializability,
    and atomic optimistic CAS on ``version`` on both SQLite and PostgreSQL.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        max_retries: int = _MAX_CAS_RETRIES,
    ) -> None:
        self._session_factory = session_factory
        self._max_retries = max_retries

    async def get_room(self, channel_id: str) -> dict[str, Any] | None:
        key = str(channel_id).lower()
        async with self._session_factory() as db:
            row = await db.get(DistributedRoomState, key)
            if row is None:
                return None
            return copy.deepcopy(dict(row.state_json))

    async def update_room_atomic(
        self,
        channel_id: str,
        mutator: Callable[[dict[str, Any]], tuple[dict[str, Any], T]],
    ) -> T:
        key = str(channel_id).lower()
        for attempt in range(self._max_retries):
            try:
                async with self._session_factory() as db:
                    bind = db.get_bind() if hasattr(db, "get_bind") else None
                    if bind is not None and bind.dialect.name == "postgresql":
                        await db.execute(
                            text("SELECT pg_advisory_xact_lock(hashtextextended(:ckey, 0))"),
                            {"ckey": key},
                        )
                    row = (
                        await db.execute(
                            select(DistributedRoomState).where(
                                DistributedRoomState.channel_id == key
                            )
                        )
                    ).scalar_one_or_none()
                    now = datetime.now(UTC)

                    if row is None:
                        updated, result = mutator({})
                        db.add(
                            DistributedRoomState(
                                channel_id=key,
                                state_json=copy.deepcopy(updated),
                                version=1,
                                updated_at=now,
                            )
                        )
                        try:
                            await db.commit()
                            return result
                        except IntegrityError:
                            await db.rollback()
                            if attempt + 1 >= self._max_retries:
                                raise
                            await asyncio.sleep(0.002 * (attempt + 1))
                            continue

                    expected_version = int(row.version)
                    updated, result = mutator(copy.deepcopy(dict(row.state_json)))
                    cas_res = await db.execute(
                        update(DistributedRoomState)
                        .where(
                            DistributedRoomState.channel_id == key,
                            DistributedRoomState.version == expected_version,
                        )
                        .values(
                            state_json=copy.deepcopy(updated),
                            version=expected_version + 1,
                            updated_at=now,
                        )
                    )
                    if (cas_res.rowcount or 0) == 1:
                        await db.commit()
                        return result

                    await db.rollback()
                    await asyncio.sleep(0.002 * (attempt + 1))
            except OperationalError as exc:
                if "database is locked" not in str(exc).lower() or attempt + 1 >= self._max_retries:
                    raise
                await asyncio.sleep(0.005 * (attempt + 1))

        raise RuntimeError(
            f"Exceeded {self._max_retries} CAS retries updating room state for {key}"
        )

    async def delete_room(self, channel_id: str) -> None:
        key = str(channel_id).lower()
        async with self._session_factory() as db:
            await db.execute(
                delete(DistributedRoomState).where(DistributedRoomState.channel_id == key)
            )
            await db.commit()

    async def list_keys(self, prefix: str = "") -> list[str]:
        norm = str(prefix).lower()
        async with self._session_factory() as db:
            stmt = select(DistributedRoomState.channel_id)
            if norm:
                stmt = stmt.where(DistributedRoomState.channel_id.like(f"{norm}%"))
            rows = (await db.execute(stmt)).scalars().all()
            return [str(k) for k in rows]

    async def claim_seat_atomic(self, channel_id: str, seat_id: str, user_id: str) -> bool:
        """Atomically claim ``seat_id`` for ``user_id`` across concurrent workers."""
        uid = str(user_id).lower()

        def _mutate(state: dict[str, Any]) -> tuple[dict[str, Any], bool]:
            seats = dict(state.get("seats") or {})
            holder = seats.get(seat_id)
            if holder is not None and holder != uid:
                return state, False
            seats[seat_id] = uid
            state["seats"] = seats
            return state, True

        return await self.update_room_atomic(channel_id, _mutate)

    async def aclose(self) -> None:
        return None


class RedisRoomBackend:
    """Optional Redis room state backend with lazy ``redis.asyncio`` import."""

    def __init__(self, redis_url: str, *, key_prefix: str = "campfire:room:") -> None:
        self._redis_url = redis_url
        self._key_prefix = key_prefix
        self._client: Any | None = None

    def _ensure_client(self) -> Any:
        if self._client is None:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            self._client = aioredis.from_url(self._redis_url, decode_responses=True)
        return self._client

    def _key(self, channel_id: str) -> str:
        return f"{self._key_prefix}{str(channel_id).lower()}"

    async def get_room(self, channel_id: str) -> dict[str, Any] | None:
        raw = await self._ensure_client().get(self._key(channel_id))
        if raw is None:
            return None
        parsed = json.loads(raw)
        return parsed if isinstance(parsed, dict) else None

    async def update_room_atomic(
        self,
        channel_id: str,
        mutator: Callable[[dict[str, Any]], tuple[dict[str, Any], T]],
    ) -> T:
        import redis.exceptions as redis_exc  # type: ignore[import-not-found]

        client = self._ensure_client()
        redis_key = self._key(channel_id)
        for attempt in range(_MAX_CAS_RETRIES):
            async with client.pipeline(transaction=True) as pipe:
                try:
                    await pipe.watch(redis_key)
                    raw = await pipe.get(redis_key)
                    current = json.loads(raw) if raw else {}
                    updated, result = mutator(current)
                    pipe.multi()
                    pipe.set(redis_key, json.dumps(updated, separators=(",", ":")))
                    await pipe.execute()
                    return result
                except redis_exc.WatchError:
                    await asyncio.sleep(0.002 * (attempt + 1))
                    continue
        raise RuntimeError(f"Exceeded {_MAX_CAS_RETRIES} Redis WATCH retries for {channel_id}")

    _LUA_CLAIM_SEAT = """
local raw = redis.call('GET', KEYS[1])
local state = raw and cjson.decode(raw) or {}
if type(state.seats) ~= 'table' then
    state.seats = {}
end
local holder = state.seats[ARGV[1]]
if holder ~= nil and holder ~= cjson.null and holder ~= ARGV[2] then
    return 0
end
state.seats[ARGV[1]] = ARGV[2]
redis.call('SET', KEYS[1], cjson.encode(state))
return 1
"""

    async def delete_room(self, channel_id: str) -> None:
        await self._ensure_client().delete(self._key(channel_id))

    async def list_keys(self, prefix: str = "") -> list[str]:
        norm = str(prefix).lower()
        client = self._ensure_client()
        pattern = f"{self._key_prefix}{norm}*"
        keys: list[str] = []
        async for raw_key in client.scan_iter(match=pattern):
            key_str = str(raw_key)
            if key_str.startswith(self._key_prefix):
                keys.append(key_str[len(self._key_prefix) :])
        return keys

    async def claim_seat_atomic(self, channel_id: str, seat_id: str, user_id: str) -> bool:
        """Atomically claim ``seat_id`` for ``user_id`` using a single-round-trip Lua script."""
        uid = str(user_id).lower()
        res = await self._ensure_client().eval(
            self._LUA_CLAIM_SEAT,
            1,
            self._key(channel_id),
            seat_id,
            uid,
        )
        return int(res) == 1

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

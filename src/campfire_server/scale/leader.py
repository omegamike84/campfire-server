"""Pluggable leader election backends for singleton background loops."""

from __future__ import annotations

import asyncio
import contextlib
import logging
import time
from typing import Any, Protocol

from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from campfire_server.scale.room_backend import PostgresRoomBackend

logger = logging.getLogger("campfire_server.scale.leader")


class LeaderElectionBackend(Protocol):
    """Protocol guaranteeing at most one worker runs a named singleton background loop."""

    async def try_acquire_or_renew(self, lock_name: str, ttl_seconds: float) -> bool: ...

    async def release(self, lock_name: str) -> None: ...

    async def aclose(self) -> None: ...


class InMemoryLeaderElection:
    """Single-worker leader election backend (always elected)."""

    async def try_acquire_or_renew(self, lock_name: str, ttl_seconds: float) -> bool:
        del lock_name, ttl_seconds
        return True

    async def release(self, lock_name: str) -> None:
        del lock_name

    async def aclose(self) -> None:
        return None


class PostgresLeaderElection:
    """Leader election using PostgreSQL session advisory locks (with CAS lease fallback).

    On PostgreSQL, maintains one dedicated autocommit ``psycopg.AsyncConnection`` and
    calls ``pg_try_advisory_lock(hashtextextended(lock_name, 0))`` so leadership releases
    automatically if the worker crashes. On non-PostgreSQL dialects (such as SQLite test
    harnesses), stores an atomic TTL lease under ``leader:<lock_name>`` in
    ``distributed_room_state`` via ``PostgresRoomBackend``.
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        worker_id: str,
        room_backend: PostgresRoomBackend | None = None,
    ) -> None:
        self._session_factory = session_factory
        self._worker_id = worker_id
        self._room_backend = room_backend or PostgresRoomBackend(session_factory)
        self._pg_conn: Any | None = None
        self._pg_dsn: str | None = None
        self._is_postgres: bool | None = None
        self._held_locks: set[str] = set()
        self._lock = asyncio.Lock()

    async def _probe_dialect(self) -> bool:
        if self._is_postgres is not None:
            return self._is_postgres
        async with self._session_factory() as db:
            bind = db.get_bind() if hasattr(db, "get_bind") else None
            if bind is not None and bind.dialect.name == "postgresql":
                raw_url = bind.url.render_as_string(hide_password=False)
                self._pg_dsn = raw_url.replace("postgresql+psycopg://", "postgresql://").replace(
                    "postgresql+asyncpg://", "postgresql://"
                )
                self._is_postgres = True
            else:
                self._is_postgres = False
        return self._is_postgres

    async def _ensure_pg_conn(self) -> Any | None:
        if not self._pg_dsn:
            return None
        if self._pg_conn is not None and not getattr(self._pg_conn, "closed", False):
            return self._pg_conn
        try:
            import psycopg
        except ImportError:
            logger.warning("psycopg not installed; falling back to CAS lease leader election")
            self._is_postgres = False
            return None
        try:
            self._pg_conn = await psycopg.AsyncConnection.connect(self._pg_dsn, autocommit=True)
            self._held_locks.clear()
            return self._pg_conn
        except Exception as exc:
            logger.warning(
                "leader election postgres connect failed",
                extra={"worker_id": self._worker_id, "error": type(exc).__name__},
            )
            self._pg_conn = None
            return None

    async def try_acquire_or_renew(self, lock_name: str, ttl_seconds: float) -> bool:
        async with self._lock:
            is_pg = await self._probe_dialect()
            if is_pg:
                conn = await self._ensure_pg_conn()
                if conn is not None:
                    if lock_name in self._held_locks:
                        try:
                            cur = await conn.execute("SELECT 1")
                            await cur.fetchone()
                            return True
                        except Exception:
                            with contextlib.suppress(Exception):
                                await conn.close()
                            self._pg_conn = None
                            self._held_locks.clear()
                            conn = await self._ensure_pg_conn()
                            if conn is None:
                                return False
                    try:
                        cur = await conn.execute(
                            "SELECT pg_try_advisory_lock(hashtextextended(%s, 0))",
                            (f"campfire:leader:{lock_name}",),
                        )
                        row = await cur.fetchone()
                        acquired = bool(row and row[0])
                        if acquired:
                            self._held_locks.add(lock_name)
                        return acquired
                    except Exception as exc:
                        logger.warning(
                            "pg_try_advisory_lock failed",
                            extra={"lock": lock_name, "error": type(exc).__name__},
                        )
                        with contextlib.suppress(Exception):
                            await conn.close()
                        self._pg_conn = None
                        self._held_locks.clear()
                        return False

            # SQLite / non-PostgreSQL CAS lease fallback.
            now = time.time()
            expires_at = now + max(1.0, float(ttl_seconds))
            lease_key = f"leader:{lock_name.lower()}"

            def _mutate(state: dict[str, Any]) -> tuple[dict[str, Any], bool]:
                owner = state.get("owner")
                cur_exp = float(state.get("expires_at") or 0.0)
                if owner == self._worker_id or cur_exp <= now:
                    return {"owner": self._worker_id, "expires_at": expires_at}, True
                return state, False

            acquired = await self._room_backend.update_room_atomic(lease_key, _mutate)
            if acquired:
                self._held_locks.add(lock_name)
            else:
                self._held_locks.discard(lock_name)
            return acquired

    async def release(self, lock_name: str) -> None:
        async with self._lock:
            is_pg = await self._probe_dialect()
            if is_pg and self._pg_conn is not None and not getattr(self._pg_conn, "closed", False):
                with contextlib.suppress(Exception):
                    await self._pg_conn.execute(
                        "SELECT pg_advisory_unlock(hashtextextended(%s, 0))",
                        (f"campfire:leader:{lock_name}",),
                    )
                self._held_locks.discard(lock_name)
                return

            lease_key = f"leader:{lock_name.lower()}"

            def _mutate(state: dict[str, Any]) -> tuple[dict[str, Any], bool]:
                if state.get("owner") == self._worker_id:
                    return {"owner": None, "expires_at": 0.0}, True
                return state, False

            with contextlib.suppress(Exception):
                await self._room_backend.update_room_atomic(lease_key, _mutate)
            self._held_locks.discard(lock_name)

    async def aclose(self) -> None:
        async with self._lock:
            if self._pg_conn is not None:
                with contextlib.suppress(Exception):
                    await self._pg_conn.execute("SELECT pg_advisory_unlock_all()")
                with contextlib.suppress(Exception):
                    await self._pg_conn.close()
                self._pg_conn = None
                self._held_locks.clear()
                return
            held = list(self._held_locks)
        for lock_name in held:
            await self.release(lock_name)


class RedisLeaderElection:
    """Optional Redis leader election using atomic Lua lease acquire/renew/release."""

    _LUA_ACQUIRE_OR_RENEW = """
local owner = redis.call('GET', KEYS[1])
if not owner or owner == ARGV[1] then
    redis.call('SET', KEYS[1], ARGV[1], 'PX', ARGV[2])
    return 1
end
return 0
"""

    _LUA_RELEASE = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""

    def __init__(
        self,
        redis_url: str,
        *,
        worker_id: str,
        key_prefix: str = "campfire:leader:",
    ) -> None:
        self._redis_url = redis_url
        self._worker_id = worker_id
        self._key_prefix = key_prefix
        self._client: Any | None = None
        self._held_locks: set[str] = set()

    def _ensure_client(self) -> Any:
        if self._client is None:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            self._client = aioredis.from_url(self._redis_url, decode_responses=True)
        return self._client

    async def try_acquire_or_renew(self, lock_name: str, ttl_seconds: float) -> bool:
        client = self._ensure_client()
        ttl_ms = max(1000, int(ttl_seconds * 1000))
        res = await client.eval(
            self._LUA_ACQUIRE_OR_RENEW,
            1,
            f"{self._key_prefix}{lock_name}",
            self._worker_id,
            ttl_ms,
        )
        acquired = int(res) == 1
        if acquired:
            self._held_locks.add(lock_name)
        else:
            self._held_locks.discard(lock_name)
        return acquired

    async def release(self, lock_name: str) -> None:
        if self._client is None:
            return
        with contextlib.suppress(Exception):
            await self._client.eval(
                self._LUA_RELEASE,
                1,
                f"{self._key_prefix}{lock_name}",
                self._worker_id,
            )
        self._held_locks.discard(lock_name)

    async def aclose(self) -> None:
        for lock_name in list(self._held_locks):
            await self.release(lock_name)
        if self._client is not None:
            await self._client.aclose()
            self._client = None

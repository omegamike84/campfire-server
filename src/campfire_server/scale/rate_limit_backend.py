"""Pluggable multi-worker rate limiters backed by PostgreSQL or Redis."""

from __future__ import annotations

import asyncio
import math
import time
from typing import Any

from fastapi import HTTPException, status
from sqlalchemy import delete, select, text, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession, async_sessionmaker

from campfire_server.db.models import DistributedRateLimit

_MAX_CAS_RETRIES = 12

_PG_UPSERT_RATE_LIMIT_SQL = text(
    """
    INSERT INTO distributed_rate_limits (bucket_key, window_start, hit_count, expires_at)
    VALUES (:key, :now, 1, :new_expires)
    ON CONFLICT (bucket_key) DO UPDATE SET
        window_start = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN :now
            ELSE distributed_rate_limits.window_start
        END,
        hit_count = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN 1
            WHEN distributed_rate_limits.hit_count > :limit
                THEN distributed_rate_limits.hit_count
            ELSE distributed_rate_limits.hit_count + 1
        END,
        expires_at = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN :new_expires
            ELSE distributed_rate_limits.expires_at
        END
    RETURNING hit_count, expires_at
    """
)

_PG_RECORD_HIT_SQL = text(
    """
    INSERT INTO distributed_rate_limits (bucket_key, window_start, hit_count, expires_at)
    VALUES (:key, :now, 1, :new_expires)
    ON CONFLICT (bucket_key) DO UPDATE SET
        window_start = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN :now
            ELSE distributed_rate_limits.window_start
        END,
        hit_count = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN 1
            ELSE distributed_rate_limits.hit_count + 1
        END,
        expires_at = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN :new_expires
            ELSE distributed_rate_limits.expires_at
        END
    RETURNING hit_count, expires_at
    """
)


_PG_UPSERT_WEIGHTED_RATE_LIMIT_SQL = text(
    """
    INSERT INTO distributed_rate_limits (bucket_key, window_start, hit_count, expires_at)
    VALUES (:key, :now, :weight, :new_expires)
    ON CONFLICT (bucket_key) DO UPDATE SET
        window_start = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN :now
            ELSE distributed_rate_limits.window_start
        END,
        hit_count = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN :weight
            ELSE distributed_rate_limits.hit_count + :weight
        END,
        expires_at = CASE
            WHEN distributed_rate_limits.expires_at <= :now THEN :new_expires
            ELSE distributed_rate_limits.expires_at
        END
    RETURNING hit_count, expires_at
    """
)


class PostgresRateLimiter:
    """Atomic shared-window rate limiter persisted in ``distributed_rate_limits``.

    Uses a single-roundtrip ``INSERT ... ON CONFLICT DO UPDATE ... RETURNING``
    on PostgreSQL, with an atomic CAS fallback on SQLite test harnesses.

    Note: Because buckets use fixed windows (resetting when ``expires_at <= now``),
    a client straddling a window boundary can briefly observe up to ``2x`` the
    nominal limit across the boundary (classic fixed-window burst semantics).
    """

    def __init__(
        self,
        session_factory: async_sessionmaker[AsyncSession],
        *,
        max_retries: int = _MAX_CAS_RETRIES,
    ) -> None:
        self._session_factory = session_factory
        self._max_retries = max_retries

    async def acheck(self, key: str, *, limit: int, window_seconds: float) -> None:
        """Consume one hit for ``key`` or raise HTTP 429 Too Many Requests."""
        if limit <= 0 or window_seconds <= 0:
            return
        now = time.time()
        new_expires = now + float(window_seconds)

        # Single-roundtrip PostgreSQL fast path.
        async with self._session_factory() as db:
            bind = db.get_bind() if hasattr(db, "get_bind") else None
            if bind is not None and bind.dialect.name == "postgresql":
                row = (
                    await db.execute(
                        _PG_UPSERT_RATE_LIMIT_SQL,
                        {
                            "key": key,
                            "now": now,
                            "new_expires": new_expires,
                            "limit": limit,
                        },
                    )
                ).first()
                if row is not None and int(row[0]) > limit:
                    retry_after = max(1, math.ceil(float(row[1]) - now))
                    await db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limit exceeded; please retry shortly",
                        headers={"Retry-After": str(retry_after)},
                    )
                await db.commit()
                return

        # SQLite / non-PostgreSQL fallback using optimistic CAS loop.
        for attempt in range(self._max_retries):
            async with self._session_factory() as db:
                row = (
                    await db.execute(
                        select(DistributedRateLimit).where(DistributedRateLimit.bucket_key == key)
                    )
                ).scalar_one_or_none()

                if row is None:
                    db.add(
                        DistributedRateLimit(
                            bucket_key=key,
                            window_start=now,
                            hit_count=1,
                            expires_at=new_expires,
                        )
                    )
                    try:
                        await db.commit()
                        return
                    except IntegrityError:
                        await db.rollback()
                        if attempt + 1 >= self._max_retries:
                            raise
                        await asyncio.sleep(0.001 * (attempt + 1))
                        continue

                if float(row.expires_at) <= now:
                    cas = await db.execute(
                        update(DistributedRateLimit)
                        .where(
                            DistributedRateLimit.bucket_key == key,
                            DistributedRateLimit.expires_at == row.expires_at,
                            DistributedRateLimit.hit_count == row.hit_count,
                        )
                        .values(
                            window_start=now,
                            hit_count=1,
                            expires_at=new_expires,
                        )
                    )
                    if (cas.rowcount or 0) == 1:
                        await db.commit()
                        return
                    await db.rollback()
                    continue

                current_hits = int(row.hit_count)
                if current_hits >= limit:
                    retry_after = max(1, math.ceil(float(row.expires_at) - now))
                    await db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Rate limit exceeded; please retry shortly",
                        headers={"Retry-After": str(retry_after)},
                    )

                cas = await db.execute(
                    update(DistributedRateLimit)
                    .where(
                        DistributedRateLimit.bucket_key == key,
                        DistributedRateLimit.hit_count == current_hits,
                        DistributedRateLimit.expires_at == row.expires_at,
                    )
                    .values(hit_count=current_hits + 1)
                )
                if (cas.rowcount or 0) == 1:
                    await db.commit()
                    return
                await db.rollback()
                await asyncio.sleep(0.001 * (attempt + 1))

        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit contention; please retry shortly",
            headers={"Retry-After": "1"},
        )

    async def acheck_weighted(
        self,
        key: str,
        *,
        weight: int,
        limit: int,
        window_seconds: float,
    ) -> None:
        """Atomically consume ``weight`` units for ``key`` or raise HTTP 429 (no hit on reject)."""
        if weight <= 0 or limit <= 0 or window_seconds <= 0:
            return
        now = time.time()
        new_expires = now + float(window_seconds)

        # Single-roundtrip PostgreSQL fast path; rollback ensures rejected weight is not persisted.
        async with self._session_factory() as db:
            bind = db.get_bind() if hasattr(db, "get_bind") else None
            if bind is not None and bind.dialect.name == "postgresql":
                row = (
                    await db.execute(
                        _PG_UPSERT_WEIGHTED_RATE_LIMIT_SQL,
                        {
                            "key": key,
                            "now": now,
                            "weight": weight,
                            "new_expires": new_expires,
                        },
                    )
                ).first()
                if row is not None and int(row[0]) > limit:
                    retry_after = max(1, math.ceil(float(row[1]) - now))
                    await db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Message byte rate limit exceeded; please retry shortly",
                        headers={"Retry-After": str(retry_after)},
                    )
                await db.commit()
                return

        # SQLite / non-PostgreSQL fallback using optimistic CAS loop.
        for attempt in range(self._max_retries):
            async with self._session_factory() as db:
                row = (
                    await db.execute(
                        select(DistributedRateLimit).where(DistributedRateLimit.bucket_key == key)
                    )
                ).scalar_one_or_none()

                if row is None:
                    if weight > limit:
                        retry_after = max(1, math.ceil(float(window_seconds)))
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Message byte rate limit exceeded; please retry shortly",
                            headers={"Retry-After": str(retry_after)},
                        )
                    db.add(
                        DistributedRateLimit(
                            bucket_key=key,
                            window_start=now,
                            hit_count=weight,
                            expires_at=new_expires,
                        )
                    )
                    try:
                        await db.commit()
                        return
                    except IntegrityError:
                        await db.rollback()
                        if attempt + 1 >= self._max_retries:
                            raise
                        await asyncio.sleep(0.001 * (attempt + 1))
                        continue

                if float(row.expires_at) <= now:
                    if weight > limit:
                        retry_after = max(1, math.ceil(float(window_seconds)))
                        await db.rollback()
                        raise HTTPException(
                            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                            detail="Message byte rate limit exceeded; please retry shortly",
                            headers={"Retry-After": str(retry_after)},
                        )
                    cas = await db.execute(
                        update(DistributedRateLimit)
                        .where(
                            DistributedRateLimit.bucket_key == key,
                            DistributedRateLimit.expires_at == row.expires_at,
                            DistributedRateLimit.hit_count == row.hit_count,
                        )
                        .values(
                            window_start=now,
                            hit_count=weight,
                            expires_at=new_expires,
                        )
                    )
                    if (cas.rowcount or 0) == 1:
                        await db.commit()
                        return
                    await db.rollback()
                    continue

                current_hits = int(row.hit_count)
                if current_hits + weight > limit:
                    retry_after = max(1, math.ceil(float(row.expires_at) - now))
                    await db.rollback()
                    raise HTTPException(
                        status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                        detail="Message byte rate limit exceeded; please retry shortly",
                        headers={"Retry-After": str(retry_after)},
                    )

                cas = await db.execute(
                    update(DistributedRateLimit)
                    .where(
                        DistributedRateLimit.bucket_key == key,
                        DistributedRateLimit.hit_count == current_hits,
                        DistributedRateLimit.expires_at == row.expires_at,
                    )
                    .values(hit_count=current_hits + weight)
                )
                if (cas.rowcount or 0) == 1:
                    await db.commit()
                    return
                await db.rollback()
                await asyncio.sleep(0.001 * (attempt + 1))

        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Rate limit contention; please retry shortly",
            headers={"Retry-After": "1"},
        )

    async def acheck_not_limited(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: float,
    ) -> None:
        """Raise HTTP 429 if ``key`` has reached ``limit`` without recording a hit."""
        if limit <= 0 or window_seconds <= 0:
            return
        now = time.time()
        async with self._session_factory() as db:
            row = (
                await db.execute(
                    select(DistributedRateLimit).where(DistributedRateLimit.bucket_key == key)
                )
            ).scalar_one_or_none()
            if row is not None and float(row.expires_at) > now and int(row.hit_count) >= limit:
                retry_after = max(1, math.ceil(float(row.expires_at) - now))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded; please retry shortly",
                    headers={"Retry-After": str(retry_after)},
                )

    async def arecord_hit(self, key: str, *, window_seconds: float) -> None:
        """Record one hit for ``key`` without raising HTTP 429."""
        if window_seconds <= 0:
            return
        now = time.time()
        new_expires = now + float(window_seconds)
        async with self._session_factory() as db:
            bind = db.get_bind() if hasattr(db, "get_bind") else None
            if bind is not None and bind.dialect.name == "postgresql":
                await db.execute(
                    _PG_RECORD_HIT_SQL,
                    {
                        "key": key,
                        "now": now,
                        "new_expires": new_expires,
                    },
                )
                await db.commit()
                return

        for attempt in range(self._max_retries):
            async with self._session_factory() as db:
                row = (
                    await db.execute(
                        select(DistributedRateLimit).where(DistributedRateLimit.bucket_key == key)
                    )
                ).scalar_one_or_none()
                if row is None:
                    db.add(
                        DistributedRateLimit(
                            bucket_key=key,
                            window_start=now,
                            hit_count=1,
                            expires_at=new_expires,
                        )
                    )
                    try:
                        await db.commit()
                        return
                    except IntegrityError:
                        await db.rollback()
                        if attempt + 1 >= self._max_retries:
                            return
                        await asyncio.sleep(0.001 * (attempt + 1))
                        continue
                if float(row.expires_at) <= now:
                    cas = await db.execute(
                        update(DistributedRateLimit)
                        .where(
                            DistributedRateLimit.bucket_key == key,
                            DistributedRateLimit.expires_at == row.expires_at,
                            DistributedRateLimit.hit_count == row.hit_count,
                        )
                        .values(window_start=now, hit_count=1, expires_at=new_expires)
                    )
                else:
                    cas = await db.execute(
                        update(DistributedRateLimit)
                        .where(
                            DistributedRateLimit.bucket_key == key,
                            DistributedRateLimit.expires_at == row.expires_at,
                            DistributedRateLimit.hit_count == row.hit_count,
                        )
                        .values(hit_count=int(row.hit_count) + 1)
                    )
                if (cas.rowcount or 0) == 1:
                    await db.commit()
                    return
                await db.rollback()
                await asyncio.sleep(0.001 * (attempt + 1))

    async def cleanup_expired(self, *, now: float | None = None) -> int:
        """Delete expired rows from ``distributed_rate_limits``."""
        cutoff = time.time() if now is None else now
        async with self._session_factory() as db:
            res = await db.execute(
                delete(DistributedRateLimit).where(DistributedRateLimit.expires_at <= cutoff)
            )
            await db.commit()
            return int(res.rowcount or 0)


class RedisRateLimiter:
    """Optional atomic Redis fixed-window rate limiter (lazy ``redis.asyncio`` import).

    Note: Because keys use fixed TTL windows, a client straddling a window boundary
    can briefly observe up to ``2x`` the nominal limit across the boundary.
    """

    _LUA_INCR = """
local current = redis.call('INCR', KEYS[1])
if current == 1 then
    redis.call('PEXPIRE', KEYS[1], ARGV[1])
end
local pttl = redis.call('PTTL', KEYS[1])
return {current, pttl}
"""

    _LUA_INCR_WEIGHTED = """
local weight = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local ttl_ms = tonumber(ARGV[3])
local raw = redis.call('GET', KEYS[1])
local current = raw and tonumber(raw) or 0
if current + weight > limit then
    local pttl = raw and redis.call('PTTL', KEYS[1]) or ttl_ms
    return {0, pttl}
end
local updated = redis.call('INCRBY', KEYS[1], weight)
if not raw or updated == weight then
    redis.call('PEXPIRE', KEYS[1], ttl_ms)
end
local pttl = redis.call('PTTL', KEYS[1])
return {1, pttl}
"""

    def __init__(self, redis_url: str, *, key_prefix: str = "campfire:rl:") -> None:
        self._redis_url = redis_url
        self._key_prefix = key_prefix
        self._client: Any | None = None

    def _ensure_client(self) -> Any:
        if self._client is None:
            import redis.asyncio as aioredis  # type: ignore[import-not-found]

            self._client = aioredis.from_url(self._redis_url, decode_responses=True)
        return self._client

    async def acheck(self, key: str, *, limit: int, window_seconds: float) -> None:
        if limit <= 0 or window_seconds <= 0:
            return
        client = self._ensure_client()
        ttl_ms = max(1, int(window_seconds * 1000))
        hits, pttl_ms = await client.eval(self._LUA_INCR, 1, f"{self._key_prefix}{key}", ttl_ms)
        if int(hits) > limit:
            retry_after = max(1, math.ceil(max(0, int(pttl_ms)) / 1000.0))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry shortly",
                headers={"Retry-After": str(retry_after)},
            )

    async def acheck_weighted(
        self,
        key: str,
        *,
        weight: int,
        limit: int,
        window_seconds: float,
    ) -> None:
        if weight <= 0 or limit <= 0 or window_seconds <= 0:
            return
        client = self._ensure_client()
        ttl_ms = max(1, int(window_seconds * 1000))
        allowed, pttl_ms = await client.eval(
            self._LUA_INCR_WEIGHTED,
            1,
            f"{self._key_prefix}{key}",
            weight,
            limit,
            ttl_ms,
        )
        if int(allowed) == 0:
            retry_after = max(1, math.ceil(max(0, int(pttl_ms)) / 1000.0))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Message byte rate limit exceeded; please retry shortly",
                headers={"Retry-After": str(retry_after)},
            )

    async def acheck_not_limited(
        self,
        key: str,
        *,
        limit: int,
        window_seconds: float,
    ) -> None:
        if limit <= 0 or window_seconds <= 0:
            return
        client = self._ensure_client()
        redis_key = f"{self._key_prefix}{key}"
        raw_hits = await client.get(redis_key)
        if raw_hits is None:
            return
        if int(raw_hits) >= limit:
            pttl_ms = await client.pttl(redis_key)
            retry_after = max(1, math.ceil(max(0, int(pttl_ms)) / 1000.0))
            raise HTTPException(
                status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                detail="Rate limit exceeded; please retry shortly",
                headers={"Retry-After": str(retry_after)},
            )

    async def arecord_hit(self, key: str, *, window_seconds: float) -> None:
        if window_seconds <= 0:
            return
        client = self._ensure_client()
        ttl_ms = max(1, int(window_seconds * 1000))
        await client.eval(self._LUA_INCR, 1, f"{self._key_prefix}{key}", ttl_ms)

    async def aclose(self) -> None:
        if self._client is not None:
            await self._client.aclose()
            self._client = None

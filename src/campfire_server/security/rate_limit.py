"""Lightweight in-memory sliding-window rate limiter for auth & recovery routes.

Designed for V1's single async Uvicorn worker architecture. Keyed by client IP
(and optional bucket prefix/username) with automatic stale-entry eviction and
a reset hook for automated tests.
"""

from __future__ import annotations

import math
import time
from collections import OrderedDict, deque
from threading import Lock

from fastapi import HTTPException, Request, status


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with LRU eviction."""

    def __init__(self, *, max_keys: int = 16_384) -> None:
        self._lock = Lock()
        self._buckets: OrderedDict[str, deque[float]] = OrderedDict()
        self._max_keys = max_keys

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (useful in tests)."""
        with self._lock:
            self._buckets.clear()

    def _evict_stale(self, now: float, oldest_allowed: float) -> None:
        del now
        stale_keys = [
            key
            for key, hits in self._buckets.items()
            if not hits or hits[-1] <= oldest_allowed
        ]
        for key in stale_keys:
            self._buckets.pop(key, None)

        # Bound memory if flooded by unique keys: evict least-recently-used entries.
        while len(self._buckets) >= self._max_keys:
            self._buckets.popitem(last=False)

    def check(self, key: str, *, limit: int, window_seconds: float) -> None:
        """Consume one slot for ``key`` or raise HTTP 429 Too Many Requests."""
        if limit <= 0 or window_seconds <= 0:
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            hits = self._buckets.get(key)
            if hits is None:
                if len(self._buckets) >= self._max_keys:
                    self._evict_stale(now, cutoff)
                hits = deque()
                self._buckets[key] = hits
            else:
                self._buckets.move_to_end(key)
            while hits and hits[0] <= cutoff:
                hits.popleft()
            if len(hits) >= limit:
                retry_after = max(1, math.ceil(window_seconds - (now - hits[0])))
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Rate limit exceeded; please retry shortly",
                    headers={"Retry-After": str(retry_after)},
                )
            hits.append(now)


_DEFAULT_LIMITER = SlidingWindowRateLimiter()


def get_client_ip(request: Request) -> str:
    """Resolve caller IP from the ASGI connection (never trusting arbitrary client headers)."""
    if request.client is not None and request.client.host:
        return request.client.host
    return "unknown"


def check_rate_limit(
    request: Request,
    bucket: str,
    *,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
) -> None:
    """Apply sliding-window rate limit for ``bucket`` + client IP (+ optional key)."""
    limiter: SlidingWindowRateLimiter = getattr(
        request.app.state, "rate_limiter", _DEFAULT_LIMITER
    )
    ip = get_client_ip(request)
    key = f"{bucket}:{ip}" if extra_key is None else f"{bucket}:{ip}:{extra_key}"
    limiter.check(key, limit=limit, window_seconds=window_seconds)


def reset_rate_limits(limiter: SlidingWindowRateLimiter | None = None) -> None:
    """Clear the given or default rate limiter state."""
    (limiter or _DEFAULT_LIMITER).reset()

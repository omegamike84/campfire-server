"""Lightweight in-memory sliding-window rate limiter for auth & recovery routes.

Designed for V1's single async Uvicorn worker architecture. Keyed by client IP
(and optional bucket prefix/username) with automatic stale-entry eviction and
a reset hook for automated tests.
"""

from __future__ import annotations

import ipaddress
import math
import time
from collections import OrderedDict, deque
from threading import Lock

from fastapi import HTTPException, Request, status

_EVICT_MIN_INTERVAL_SECONDS = 5.0
_SECURITY_BUCKET_PREFIXES = ("auth_mfa_", "auth_smtp_reset_")


def is_security_bucket(bucket: str) -> bool:
    """Return ``True`` for security-critical buckets isolated from general key churn."""
    return bucket.startswith(_SECURITY_BUCKET_PREFIXES)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with per-bucket LRU eviction."""

    def __init__(
        self,
        *,
        max_keys: int = 16_384,
        security_limiter: SlidingWindowRateLimiter | None = None,
        _create_security_limiter: bool = True,
    ) -> None:
        self._lock = Lock()
        # Maps key -> (timestamps_deque, bucket_window_seconds)
        self._buckets: OrderedDict[str, tuple[deque[float], float]] = OrderedDict()
        self._weighted_buckets: OrderedDict[
            str, tuple[deque[tuple[float, int]], int, float]
        ] = OrderedDict()
        self._max_keys = max_keys
        self._last_evict_monotonic: float = 0.0
        if security_limiter is not None:
            self.security_limiter: SlidingWindowRateLimiter | None = security_limiter
        elif _create_security_limiter:
            self.security_limiter = SlidingWindowRateLimiter(
                max_keys=min(max_keys, 4_096),
                _create_security_limiter=False,
            )
        else:
            self.security_limiter = None

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (and paired security limiter, if any)."""
        with self._lock:
            self._buckets.clear()
            self._weighted_buckets.clear()
            self._last_evict_monotonic = 0.0
        if self.security_limiter is not None:
            self.security_limiter.reset()

    def _evict_stale(self, now: float) -> None:
        stale_keys = [
            key
            for key, (hits, bucket_window) in self._buckets.items()
            if not hits or hits[-1] <= (now - bucket_window)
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
            entry = self._buckets.get(key)
            if entry is None:
                if len(self._buckets) >= self._max_keys:
                    if (
                        self._last_evict_monotonic == 0.0
                        or (now - self._last_evict_monotonic) >= _EVICT_MIN_INTERVAL_SECONDS
                    ):
                        self._last_evict_monotonic = now
                        self._evict_stale(now)
                    else:
                        self._buckets.popitem(last=False)
                hits: deque[float] = deque()
                self._buckets[key] = (hits, window_seconds)
            else:
                hits, existing_window = entry
                if existing_window != window_seconds:
                    self._buckets[key] = (hits, window_seconds)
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

    def check_weighted(
        self,
        key: str,
        *,
        weight: int,
        limit: int,
        window_seconds: float,
    ) -> None:
        """Consume ``weight`` units for ``key`` within ``window_seconds`` or raise 429."""
        if weight <= 0 or limit <= 0 or window_seconds <= 0:
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            entry = self._weighted_buckets.get(key)
            if entry is None:
                while len(self._weighted_buckets) >= self._max_keys:
                    self._weighted_buckets.popitem(last=False)
                events: deque[tuple[float, int]] = deque()
                total = 0
                self._weighted_buckets[key] = (events, total, window_seconds)
            else:
                events, total, _ = entry
                self._weighted_buckets.move_to_end(key)
            while events and events[0][0] <= cutoff:
                _, old_w = events.popleft()
                total -= old_w
            if total + weight > limit:
                retry_after = (
                    max(1, math.ceil(window_seconds - (now - events[0][0])))
                    if events
                    else max(1, math.ceil(window_seconds))
                )
                self._weighted_buckets[key] = (events, total, window_seconds)
                raise HTTPException(
                    status_code=status.HTTP_429_TOO_MANY_REQUESTS,
                    detail="Message byte rate limit exceeded; please retry shortly",
                    headers={"Retry-After": str(retry_after)},
                )
            events.append((now, weight))
            self._weighted_buckets[key] = (events, total + weight, window_seconds)


_DEFAULT_LIMITER = SlidingWindowRateLimiter()
_DEFAULT_SECURITY_LIMITER: SlidingWindowRateLimiter = (
    _DEFAULT_LIMITER.security_limiter
    if _DEFAULT_LIMITER.security_limiter is not None
    else SlidingWindowRateLimiter(max_keys=4_096, _create_security_limiter=False)
)


def normalize_client_ip(raw_ip: str) -> str:
    """Canonicalize IPv4 literals and collapse IPv6 addresses to their ``/64`` prefix."""
    cleaned = raw_ip.strip()
    if not cleaned:
        return "unknown"
    try:
        addr = ipaddress.ip_address(cleaned)
    except ValueError:
        return cleaned
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return str(addr.ipv4_mapped)
        return str(ipaddress.IPv6Network((addr, 64), strict=False))
    return str(addr)


def get_client_ip(request: Request) -> str:
    """Resolve caller IP from the ASGI connection (never trusting arbitrary client headers)."""
    if request.client is not None and request.client.host:
        return normalize_client_ip(request.client.host)
    return "unknown"


def get_security_rate_limiter(request: Request) -> SlidingWindowRateLimiter:
    """Return the isolated security-bucket limiter for ``request.app``."""
    base: SlidingWindowRateLimiter = getattr(
        request.app.state, "rate_limiter", _DEFAULT_LIMITER
    )
    explicit: SlidingWindowRateLimiter | None = getattr(
        request.app.state, "security_rate_limiter", None
    )
    if explicit is not None:
        return explicit
    if base.security_limiter is not None:
        return base.security_limiter
    return _DEFAULT_SECURITY_LIMITER


def check_rate_limit(
    request: Request,
    bucket: str,
    *,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
) -> None:
    """Apply sliding-window rate limit for ``bucket`` + client IP (+ optional key)."""
    if is_security_bucket(bucket):
        limiter = get_security_rate_limiter(request)
    else:
        limiter = getattr(request.app.state, "rate_limiter", _DEFAULT_LIMITER)
    ip = get_client_ip(request)
    key = f"{bucket}:{ip}" if extra_key is None else f"{bucket}:{ip}:{extra_key}"
    limiter.check(key, limit=limit, window_seconds=window_seconds)


def check_weighted_rate_limit(
    request: Request,
    bucket: str,
    *,
    weight: int,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
    include_ip: bool = False,
) -> None:
    """Apply weighted sliding-window rate limit (keyed strictly by ``extra_key`` when provided)."""
    limiter: SlidingWindowRateLimiter = getattr(
        request.app.state, "rate_limiter", _DEFAULT_LIMITER
    )
    if extra_key is not None and not include_ip:
        key = f"{bucket}:{extra_key}"
    else:
        ip = get_client_ip(request)
        key = f"{bucket}:{ip}" if extra_key is None else f"{bucket}:{ip}:{extra_key}"
    limiter.check_weighted(
        key,
        weight=weight,
        limit=limit,
        window_seconds=window_seconds,
    )


async def acheck_rate_limit(
    request: Request,
    bucket: str,
    *,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
) -> None:
    """Async rate-limit check using configured distributed backend when available."""
    dist_limiter = getattr(request.app.state, "distributed_rate_limiter", None)
    if dist_limiter is not None and not is_security_bucket(bucket):
        ip = get_client_ip(request)
        key = f"{bucket}:{ip}" if extra_key is None else f"{bucket}:{ip}:{extra_key}"
        await dist_limiter.acheck(key, limit=limit, window_seconds=window_seconds)
        return
    check_rate_limit(
        request,
        bucket,
        limit=limit,
        window_seconds=window_seconds,
        extra_key=extra_key,
    )


def reset_rate_limits(limiter: SlidingWindowRateLimiter | None = None) -> None:
    """Clear the given or default rate limiter state."""
    target = limiter or _DEFAULT_LIMITER
    target.reset()
    if limiter is None:
        _DEFAULT_SECURITY_LIMITER.reset()

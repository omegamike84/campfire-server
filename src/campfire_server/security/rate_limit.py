"""Lightweight in-memory sliding-window rate limiter for auth & recovery routes.

Designed for V1's single async Uvicorn worker architecture. Keyed by client IP
(and optional bucket prefix/username) with automatic stale-entry eviction and
a reset hook for automated tests.
"""

from __future__ import annotations

import ipaddress
import logging
import math
import time
from collections import OrderedDict, deque
from threading import Lock

from fastapi import HTTPException, status
from starlette.requests import HTTPConnection

logger = logging.getLogger("campfire_server.security.rate_limit")

_EVICT_MIN_INTERVAL_SECONDS = 5.0
_CRITICAL_SECURITY_BUCKET_PREFIXES = ("auth_mfa_", "auth_smtp_reset_")
_SECURITY_BUCKET_PREFIXES = ("auth_", "ws_auth_")
_S2S_BUCKET_PREFIXES = ("federation_s2s",)


def is_critical_security_bucket(bucket: str) -> bool:
    """Return ``True`` for MFA/reset lockout buckets isolated from even auth_login churn."""
    return bucket.startswith(_CRITICAL_SECURITY_BUCKET_PREFIXES)


def is_security_bucket(bucket: str) -> bool:
    """Return ``True`` for security-critical buckets isolated from general key churn."""
    return bucket.startswith(_SECURITY_BUCKET_PREFIXES)


def is_s2s_bucket(bucket: str) -> bool:
    """Return ``True`` for S2S federation buckets isolated from auth and general API churn."""
    return bucket.startswith(_S2S_BUCKET_PREFIXES)


class SlidingWindowRateLimiter:
    """Thread-safe in-memory sliding-window rate limiter with per-bucket LRU eviction."""

    def __init__(
        self,
        *,
        max_keys: int = 16_384,
        security_limiter: SlidingWindowRateLimiter | None = None,
        auth_limiter: SlidingWindowRateLimiter | None = None,
        s2s_limiter: SlidingWindowRateLimiter | None = None,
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
        if auth_limiter is not None:
            self.auth_limiter: SlidingWindowRateLimiter | None = auth_limiter
        elif _create_security_limiter:
            self.auth_limiter = SlidingWindowRateLimiter(
                max_keys=min(max_keys, 8_192),
                _create_security_limiter=False,
            )
        else:
            self.auth_limiter = None
        if s2s_limiter is not None:
            self.s2s_limiter: SlidingWindowRateLimiter | None = s2s_limiter
        elif _create_security_limiter:
            self.s2s_limiter = SlidingWindowRateLimiter(
                max_keys=min(max_keys, 8_192),
                _create_security_limiter=False,
            )
        else:
            self.s2s_limiter = None

    def reset(self) -> None:
        """Clear all tracked rate-limit buckets (and paired isolated limiters, if any)."""
        with self._lock:
            self._buckets.clear()
            self._weighted_buckets.clear()
            self._last_evict_monotonic = 0.0
        if self.security_limiter is not None:
            self.security_limiter.reset()
        if self.auth_limiter is not None:
            self.auth_limiter.reset()
        if self.s2s_limiter is not None:
            self.s2s_limiter.reset()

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

    def check_not_limited(self, key: str, *, limit: int, window_seconds: float) -> None:
        """Raise HTTP 429 if ``key`` has already reached ``limit`` without recording a hit."""
        if limit <= 0 or window_seconds <= 0:
            return
        now = time.monotonic()
        cutoff = now - window_seconds
        with self._lock:
            entry = self._buckets.get(key)
            if entry is None:
                return
            hits, _existing_window = entry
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

    def record_hit(self, key: str, *, window_seconds: float) -> None:
        """Record one hit for ``key`` without raising HTTP 429."""
        if window_seconds <= 0:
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


def get_client_ip(request: HTTPConnection) -> str:
    """Resolve caller IP from the ASGI connection (never trusting arbitrary client headers)."""
    if request.client is not None and request.client.host:
        return normalize_client_ip(request.client.host)
    return "unknown"


def get_security_rate_limiter(request: HTTPConnection) -> SlidingWindowRateLimiter:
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


def _build_rate_limit_key(
    request: HTTPConnection,
    bucket: str,
    *,
    extra_key: str | None = None,
    include_ip: bool = True,
) -> str:
    if not include_ip:
        return f"{bucket}:{extra_key}" if extra_key is not None else bucket
    ip = get_client_ip(request)
    return f"{bucket}:{ip}" if extra_key is None else f"{bucket}:{ip}:{extra_key}"


_DEFAULT_AUTH_LIMITER: SlidingWindowRateLimiter = (
    _DEFAULT_LIMITER.auth_limiter
    if _DEFAULT_LIMITER.auth_limiter is not None
    else SlidingWindowRateLimiter(max_keys=8_192, _create_security_limiter=False)
)
_DEFAULT_S2S_LIMITER: SlidingWindowRateLimiter = (
    _DEFAULT_LIMITER.s2s_limiter
    if _DEFAULT_LIMITER.s2s_limiter is not None
    else SlidingWindowRateLimiter(max_keys=8_192, _create_security_limiter=False)
)


def get_auth_rate_limiter(request: HTTPConnection) -> SlidingWindowRateLimiter:
    """Return the isolated auth/ws_auth limiter (separate from general/S2S & MFA lockouts)."""
    base: SlidingWindowRateLimiter = getattr(
        request.app.state, "rate_limiter", _DEFAULT_LIMITER
    )
    explicit: SlidingWindowRateLimiter | None = getattr(
        request.app.state, "auth_rate_limiter", None
    )
    if explicit is not None:
        return explicit
    if base.auth_limiter is not None:
        return base.auth_limiter
    return _DEFAULT_AUTH_LIMITER


def get_s2s_rate_limiter(request: HTTPConnection) -> SlidingWindowRateLimiter:
    """Return the isolated S2S federation limiter (separate from auth & general API buckets)."""
    base: SlidingWindowRateLimiter = getattr(
        request.app.state, "rate_limiter", _DEFAULT_LIMITER
    )
    explicit: SlidingWindowRateLimiter | None = getattr(
        request.app.state, "s2s_rate_limiter", None
    )
    if explicit is not None:
        return explicit
    if base.s2s_limiter is not None:
        return base.s2s_limiter
    return _DEFAULT_S2S_LIMITER


def _get_local_limiter(request: HTTPConnection, bucket: str) -> SlidingWindowRateLimiter:
    if is_critical_security_bucket(bucket):
        return get_security_rate_limiter(request)
    if is_security_bucket(bucket):
        return get_auth_rate_limiter(request)
    if is_s2s_bucket(bucket):
        return get_s2s_rate_limiter(request)
    return getattr(request.app.state, "rate_limiter", _DEFAULT_LIMITER)


def check_rate_limit(
    request: HTTPConnection,
    bucket: str,
    *,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
    include_ip: bool = True,
) -> None:
    """Apply sliding-window rate limit for ``bucket`` + client IP (+ optional key)."""
    limiter = _get_local_limiter(request, bucket)
    key = _build_rate_limit_key(
        request,
        bucket,
        extra_key=extra_key,
        include_ip=include_ip,
    )
    limiter.check(key, limit=limit, window_seconds=window_seconds)


def check_weighted_rate_limit(
    request: HTTPConnection,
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
    request: HTTPConnection,
    bucket: str,
    *,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
    include_ip: bool = True,
) -> None:
    """Async rate-limit check using configured distributed backend when available."""
    dist_limiter = getattr(request.app.state, "distributed_rate_limiter", None)
    if dist_limiter is not None:
        key = _build_rate_limit_key(
            request,
            bucket,
            extra_key=extra_key,
            include_ip=include_ip,
        )
        try:
            await dist_limiter.acheck(key, limit=limit, window_seconds=window_seconds)
            return
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(
                "distributed rate limiter failed; falling back to local limiter",
                extra={"bucket": bucket, "error": type(exc).__name__},
            )
    check_rate_limit(
        request,
        bucket,
        limit=limit,
        window_seconds=window_seconds,
        extra_key=extra_key,
        include_ip=include_ip,
    )


async def acheck_weighted_rate_limit(
    request: HTTPConnection,
    bucket: str,
    *,
    weight: int,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
    include_ip: bool = False,
) -> None:
    """Async weighted rate-limit check using configured distributed backend when available."""
    dist_limiter = getattr(request.app.state, "distributed_rate_limiter", None)
    if dist_limiter is not None and hasattr(dist_limiter, "acheck_weighted"):
        if extra_key is not None and not include_ip:
            key = f"{bucket}:{extra_key}"
        else:
            ip = get_client_ip(request)
            key = f"{bucket}:{ip}" if extra_key is None else f"{bucket}:{ip}:{extra_key}"
        try:
            await dist_limiter.acheck_weighted(
                key,
                weight=weight,
                limit=limit,
                window_seconds=window_seconds,
            )
            return
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(
                "distributed weighted rate limiter failed; falling back to local limiter",
                extra={"bucket": bucket, "error": type(exc).__name__},
            )
    check_weighted_rate_limit(
        request,
        bucket,
        weight=weight,
        limit=limit,
        window_seconds=window_seconds,
        extra_key=extra_key,
        include_ip=include_ip,
    )


async def acheck_not_limited(
    request: HTTPConnection,
    bucket: str,
    *,
    limit: int,
    window_seconds: float,
    extra_key: str | None = None,
    include_ip: bool = True,
) -> None:
    """Async check raising HTTP 429 if ``bucket`` reached ``limit`` without recording a hit."""
    dist_limiter = getattr(request.app.state, "distributed_rate_limiter", None)
    key = _build_rate_limit_key(
        request,
        bucket,
        extra_key=extra_key,
        include_ip=include_ip,
    )
    if dist_limiter is not None and hasattr(dist_limiter, "acheck_not_limited"):
        try:
            await dist_limiter.acheck_not_limited(
                key,
                limit=limit,
                window_seconds=window_seconds,
            )
            return
        except HTTPException:
            raise
        except Exception as exc:
            logger.warning(
                "distributed rate limiter check_not_limited failed; falling back to local limiter",
                extra={"bucket": bucket, "error": type(exc).__name__},
            )
    limiter = _get_local_limiter(request, bucket)
    limiter.check_not_limited(key, limit=limit, window_seconds=window_seconds)


async def arecord_rate_limit_hit(
    request: HTTPConnection,
    bucket: str,
    *,
    window_seconds: float,
    extra_key: str | None = None,
    include_ip: bool = True,
) -> None:
    """Async helper recording one hit for ``bucket`` without raising HTTP 429."""
    dist_limiter = getattr(request.app.state, "distributed_rate_limiter", None)
    key = _build_rate_limit_key(
        request,
        bucket,
        extra_key=extra_key,
        include_ip=include_ip,
    )
    if dist_limiter is not None and hasattr(dist_limiter, "arecord_hit"):
        try:
            await dist_limiter.arecord_hit(key, window_seconds=window_seconds)
            return
        except Exception as exc:
            logger.warning(
                "distributed rate limiter record_hit failed; falling back to local limiter",
                extra={"bucket": bucket, "error": type(exc).__name__},
            )
    limiter = _get_local_limiter(request, bucket)
    limiter.record_hit(key, window_seconds=window_seconds)


def reset_rate_limits(limiter: SlidingWindowRateLimiter | None = None) -> None:
    """Clear the given or default rate limiter state."""
    target = limiter or _DEFAULT_LIMITER
    target.reset()
    if limiter is None:
        _DEFAULT_SECURITY_LIMITER.reset()
        _DEFAULT_AUTH_LIMITER.reset()
        _DEFAULT_S2S_LIMITER.reset()

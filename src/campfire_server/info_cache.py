"""Short-TTL in-memory cache for public ``/api/v1/info`` and ``/api/v1/server-icon`` responses."""

from __future__ import annotations

import time
from typing import Any, Final

INFO_ICON_CACHE_TTL_SECONDS: Final[float] = 15.0


class InfoIconCache:
    """Thread-safe/event-loop-local 15s TTL cache for server discovery info & icon bytes."""

    def __init__(self, *, ttl_seconds: float = INFO_ICON_CACHE_TTL_SECONDS) -> None:
        self._ttl_seconds = float(ttl_seconds)
        self._info_entry: tuple[float, Any] | None = None
        self._icon_entry: tuple[float, str | None, str | None, bytes | None] | None = None

    def get_info(self) -> Any | None:
        if self._info_entry is None:
            return None
        cached_at, payload = self._info_entry
        if (time.monotonic() - cached_at) < self._ttl_seconds:
            return payload
        self._info_entry = None
        return None

    def set_info(self, payload: Any) -> None:
        self._info_entry = (time.monotonic(), payload)

    def get_icon(self) -> tuple[bool, str | None, str | None, bytes | None]:
        """Return ``(hit, sha256, mime, icon_bytes)``."""
        if self._icon_entry is None:
            return False, None, None, None
        cached_at, sha256, mime, raw = self._icon_entry
        if (time.monotonic() - cached_at) < self._ttl_seconds:
            return True, sha256, mime, raw
        self._icon_entry = None
        return False, None, None, None

    def set_icon(self, sha256: str | None, mime: str | None, raw: bytes | None) -> None:
        self._icon_entry = (time.monotonic(), sha256, mime, raw)

    def invalidate_info(self) -> None:
        self._info_entry = None

    def invalidate_icon(self) -> None:
        self._icon_entry = None

    def invalidate_all(self) -> None:
        self._info_entry = None
        self._icon_entry = None


def invalidate_info_cache(
    app_or_request: object,
    *,
    include_icon: bool = False,
) -> None:
    """Invalidate cached ``/api/v1/info`` (and optionally ``/api/v1/server-icon``)."""
    if hasattr(app_or_request, "app"):
        state = getattr(app_or_request.app, "state", None)
    elif hasattr(app_or_request, "state"):
        state = app_or_request.state
    else:
        state = app_or_request
    cache = getattr(state, "info_icon_cache", None) if state is not None else None
    if isinstance(cache, InfoIconCache):
        if include_icon:
            cache.invalidate_all()
        else:
            cache.invalidate_info()

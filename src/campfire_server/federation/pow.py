"""Phase 29 (CF-7): Stateless SHA-384 Proof-of-Work & cold-intro load tracker."""

from __future__ import annotations

import hashlib
import re
import time
from collections import deque
from threading import Lock
from typing import Any, Final

INTRO_POW_HEADER: Final[str] = "X-Campfire-Intro-PoW"
INTRO_POW_DIFFICULTY_HEADER: Final[str] = "X-Campfire-Intro-PoW-Difficulty"
INTRO_POW_PREFIX: Final[str] = "v1:"
MIN_POW_BITS: Final[int] = 16
MAX_POW_BITS: Final[int] = 24
AUTO_POW_DEFAULT_BITS: Final[int] = 18
AUTO_POW_WINDOW_SECONDS: Final[float] = 600.0
AUTO_POW_DEFAULT_THRESHOLD: Final[int] = 40

_POW_NONCE_RE: Final[re.Pattern[str]] = re.compile(r"^[A-Za-z0-9_.-]{1,64}$")


def leading_zero_bits(digest: bytes) -> int:
    """Count leading zero bits in ``digest``."""
    bits = 0
    for byte in digest:
        if byte == 0:
            bits += 8
            continue
        bits += 8 - byte.bit_length()
        break
    return bits


def compute_intro_pow_digest(
    *,
    origin_domain: str,
    target_domain: str,
    from_handle: str,
    to_username: str,
    timestamp: int | str,
    s2s_nonce: str,
    pow_nonce: str,
) -> bytes:
    """Compute SHA-384 digest binding PoW strictly to the signed S2S friend request."""
    preimage = (
        f"campfire-intro-pow-v1|"
        f"{origin_domain.strip().lower()}|"
        f"{target_domain.strip().lower()}|"
        f"{from_handle.strip().lower()}|"
        f"{to_username.strip().lower()}|"
        f"{timestamp}|"
        f"{s2s_nonce.strip()}|"
        f"{pow_nonce}"
    ).encode()
    return hashlib.sha384(preimage).digest()


def verify_intro_pow(
    header_value: str | None,
    *,
    required_bits: int,
    origin_domain: str,
    target_domain: str,
    from_handle: str,
    to_username: str,
    timestamp: int | str,
    s2s_nonce: str,
) -> bool:
    """Verify ``X-Campfire-Intro-PoW: v1:<nonce>`` satisfies ``required_bits`` leading zeros."""
    if required_bits <= 0:
        return True
    if not header_value or not isinstance(header_value, str):
        return False
    cleaned = header_value.strip()
    if not cleaned.startswith(INTRO_POW_PREFIX):
        return False
    pow_nonce = cleaned[len(INTRO_POW_PREFIX) :]
    if not _POW_NONCE_RE.fullmatch(pow_nonce):
        return False
    digest = compute_intro_pow_digest(
        origin_domain=origin_domain,
        target_domain=target_domain,
        from_handle=from_handle,
        to_username=to_username,
        timestamp=timestamp,
        s2s_nonce=s2s_nonce,
        pow_nonce=pow_nonce,
    )
    return leading_zero_bits(digest) >= required_bits


def solve_intro_pow(
    *,
    difficulty_bits: int,
    origin_domain: str,
    target_domain: str,
    from_handle: str,
    to_username: str,
    timestamp: int | str,
    s2s_nonce: str,
    max_iterations: int = 1 << 28,
) -> str:
    """Find a ``v1:<nonce>`` header meeting ``difficulty_bits`` leading SHA-384 zero bits."""
    if difficulty_bits <= 0:
        return f"{INTRO_POW_PREFIX}0"
    if difficulty_bits > MAX_POW_BITS:
        raise ValueError(f"Unsupported PoW difficulty: {difficulty_bits}")
    prefix = (
        f"campfire-intro-pow-v1|"
        f"{origin_domain.strip().lower()}|"
        f"{target_domain.strip().lower()}|"
        f"{from_handle.strip().lower()}|"
        f"{to_username.strip().lower()}|"
        f"{timestamp}|"
        f"{s2s_nonce.strip()}|"
    ).encode()
    base_hasher = hashlib.sha384(prefix)
    for counter in range(max_iterations):
        nonce_str = f"{counter:x}"
        h = base_hasher.copy()
        h.update(nonce_str.encode("ascii"))
        if leading_zero_bits(h.digest()) >= difficulty_bits:
            return f"{INTRO_POW_PREFIX}{nonce_str}"
    raise RuntimeError("Exceeded max iterations solving intro PoW")


class ColdIntroLoadTracker:
    """Thread-safe sliding-window counter driving ``s2s_intro_pow_mode='auto'``."""

    def __init__(
        self,
        *,
        window_seconds: float = AUTO_POW_WINDOW_SECONDS,
        threshold: int = AUTO_POW_DEFAULT_THRESHOLD,
    ) -> None:
        self._lock = Lock()
        self._window_seconds = float(window_seconds)
        self._threshold = int(threshold)
        self._hits: deque[float] = deque()

    def _prune(self, now: float) -> None:
        cutoff = now - self._window_seconds
        while self._hits and self._hits[0] <= cutoff:
            self._hits.popleft()

    def record(self, *, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._prune(ts)
            self._hits.append(ts)
            return len(self._hits)

    def current_count(self, *, now: float | None = None) -> int:
        ts = time.monotonic() if now is None else float(now)
        with self._lock:
            self._prune(ts)
            return len(self._hits)

    def is_high_load(self, *, now: float | None = None) -> bool:
        return self.current_count(now=now) >= self._threshold

    def reset(self) -> None:
        with self._lock:
            self._hits.clear()


def get_cold_intro_load_tracker(app_state: Any) -> ColdIntroLoadTracker:
    tracker = getattr(app_state, "cold_intro_load_tracker", None)
    if tracker is None:
        tracker = ColdIntroLoadTracker()
        app_state.cold_intro_load_tracker = tracker
    return tracker


def effective_intro_pow_bits(app_state: Any, server_cfg: Any | None) -> int:
    """Return active PoW difficulty bits considering fixed vs ``auto`` load mode."""
    if server_cfg is None:
        return 0
    configured_bits = int(getattr(server_cfg, "s2s_intro_pow_difficulty_bits", 0) or 0)
    mode = str(getattr(server_cfg, "s2s_intro_pow_mode", "fixed") or "fixed").strip().lower()
    if mode == "auto":
        tracker = get_cold_intro_load_tracker(app_state)
        if tracker.is_high_load():
            return configured_bits if configured_bits >= MIN_POW_BITS else AUTO_POW_DEFAULT_BITS
        return 0
    return configured_bits

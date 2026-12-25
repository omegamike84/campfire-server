"""Single-worker async authoritative room state manager.

Enforces:
- 30-second join token reservations against ``max_occupants`` (2..16)
- Atomic per-channel seat claiming/releasing via per-channel ``asyncio.Lock``
- Automatic release of held seats and ``toast_active`` on leave / room_finished
- Webhook-driven active LiveKit occupancy count
"""

from __future__ import annotations

import asyncio
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

DEFAULT_RESERVATION_TTL_S = 30.0
DEFAULT_KICK_EXCLUSION_TTL_S = 900.0


class SeatConflictError(Exception):
    """Raised when attempting to claim a seat already occupied by another user."""

    def __init__(self, seat_id: str, holder_user_id: str) -> None:
        self.seat_id = seat_id
        self.holder_user_id = holder_user_id
        super().__init__(f"Seat '{seat_id}' is already occupied")


@dataclass(slots=True)
class OccupantState:
    """Server-authoritative state for one active LiveKit participant."""

    user_id: str
    device_id: str = ""
    display_name: str = ""
    role: str = "member"
    seat_id: str = ""
    toast_active: bool = False
    muted: bool = False
    avatar_recipe: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "device_id": self.device_id,
            "display_name": self.display_name,
            "role": self.role,
            "seat_id": self.seat_id,
            "toast_active": self.toast_active,
            "muted": self.muted,
            "avatar_recipe": self.avatar_recipe,
        }


@dataclass(frozen=True, slots=True)
class RoomLeaveResult:
    """Delta returned when a participant leaves or is kicked from a room."""

    removed: bool
    released_seat_id: str | None
    released_toast: bool
    occupant_count: int
    max_occupants: int


@dataclass(frozen=True, slots=True)
class RoomFinishedResult:
    """Delta returned when LiveKit emits ``room_finished``."""

    released_seat_ids: list[str]
    released_toast: bool
    previous_toast_user_id: str | None
    max_occupants: int


@dataclass(frozen=True, slots=True)
class SeatClaimResult:
    """Result of an atomic seat claim."""

    seat_id: str
    user_id: str
    previous_seat_id: str | None


@dataclass(frozen=True, slots=True)
class ToastUpdateResult:
    """Result of setting or clearing a room Toast/Announce state."""

    active: bool
    actor_id: str
    previous_toast_user_id: str | None
    expires_at: datetime | None


@dataclass(slots=True)
class _ChannelRoom:
    max_occupants: int = 16
    occupants: dict[str, OccupantState] = field(default_factory=dict)
    reservations: dict[str, float] = field(default_factory=dict)
    seats: dict[str, str] = field(default_factory=dict)
    toast_user_id: str | None = None
    toast_expires_at: datetime | None = None
    kick_exclusions: dict[str, float] = field(default_factory=dict)


def _norm_id(value: str | UUID) -> str:
    return str(value).lower()


class RoomStateManager:
    """In-memory authoritative state for a single async Uvicorn worker."""

    def __init__(self, *, clock: Callable[[], float] | None = None) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._locks: dict[str, asyncio.Lock] = {}
        self._rooms: dict[str, _ChannelRoom] = {}

    def _lock_for(self, channel_key: str) -> asyncio.Lock:
        lock = self._locks.get(channel_key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[channel_key] = lock
        return lock

    def _room_for(self, channel_key: str) -> _ChannelRoom:
        room = self._rooms.get(channel_key)
        if room is None:
            room = _ChannelRoom()
            self._rooms[channel_key] = room
        return room

    def _prune_expired_reservations(self, room: _ChannelRoom, now: float) -> None:
        expired = [uid for uid, exp in room.reservations.items() if exp <= now]
        for uid in expired:
            del room.reservations[uid]

    def _prune_expired_exclusions(self, room: _ChannelRoom, now: float) -> None:
        expired = [uid for uid, exp in room.kick_exclusions.items() if exp <= now]
        for uid in expired:
            del room.kick_exclusions[uid]

    async def record_kick_exclusion(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        ttl_s: float = DEFAULT_KICK_EXCLUSION_TTL_S,
    ) -> None:
        """Record a timed non-ban kick exclusion for ``user_id`` in ``channel_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._room_for(ckey)
            now = self._clock()
            self._prune_expired_exclusions(room, now)
            room.kick_exclusions[ukey] = now + ttl_s

    async def clear_kick_exclusion(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> bool:
        """Clear an active kick exclusion for ``user_id`` in ``channel_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return False
            return room.kick_exclusions.pop(ukey, None) is not None

    def is_kicked_excluded(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> bool:
        """Return ``True`` if ``user_id`` is currently within a kick-exclusion TTL."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return False
        now = self._clock()
        self._prune_expired_exclusions(room, now)
        return _norm_id(user_id) in room.kick_exclusions

    def excluded_user_ids(self, channel_id: str | UUID) -> set[str]:
        """Return the set of normalized user IDs currently kick-excluded from ``channel_id``."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return set()
        now = self._clock()
        self._prune_expired_exclusions(room, now)
        return set(room.kick_exclusions.keys())

    def occupancy_count(self, channel_id: str | UUID) -> int:
        """Return active LiveKit occupant count (webhook-driven)."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return 0
        return len(room.occupants)

    def get_max_occupants(self, channel_id: str | UUID, default: int = 16) -> int:
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return default
        return room.max_occupants

    def active_reservation_count(self, channel_id: str | UUID) -> int:
        """Return count of non-expired pending join reservations."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return 0
        now = self._clock()
        return sum(
            1
            for uid, exp in room.reservations.items()
            if exp > now and uid not in room.occupants
        )

    async def reserve_slot(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        max_occupants: int,
        ttl_s: float = DEFAULT_RESERVATION_TTL_S,
    ) -> bool:
        """Reserve a join slot if ``occupants + pending_reservations < max_occupants``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._room_for(ckey)
            room.max_occupants = max_occupants
            now = self._clock()
            self._prune_expired_reservations(room, now)

            # Rejoining / refreshing token for an existing occupant or reservation is allowed.
            if ukey in room.occupants:
                return True
            if ukey in room.reservations:
                room.reservations[ukey] = now + ttl_s
                return True

            active_reserved = sum(1 for uid in room.reservations if uid not in room.occupants)
            if len(room.occupants) + active_reserved >= max_occupants:
                return False

            room.reservations[ukey] = now + ttl_s
            return True

    async def release_reservation(self, channel_id: str | UUID, user_id: str | UUID) -> bool:
        """Release a pending join reservation for ``user_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return False
            return room.reservations.pop(ukey, None) is not None

    async def mark_joined(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        participant_info: dict[str, Any] | None = None,
        *,
        max_occupants: int | None = None,
    ) -> tuple[OccupantState, int]:
        """Upgrade a reservation to an active occupant after LiveKit ``participant_joined``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        info = participant_info or {}
        async with self._lock_for(ckey):
            room = self._room_for(ckey)
            if max_occupants is not None:
                room.max_occupants = max_occupants
            room.reservations.pop(ukey, None)

            existing = room.occupants.get(ukey)
            seat_id = existing.seat_id if existing else ""
            # Also reflect any seat currently recorded in authoritative seat table.
            for s_id, holder in room.seats.items():
                if holder == ukey:
                    seat_id = s_id
                    break

            toast_active = room.toast_user_id == ukey
            muted = existing.muted if existing else False
            if "muted" in info:
                muted = bool(info["muted"])

            state = OccupantState(
                user_id=ukey,
                device_id=str(info.get("device_id", existing.device_id if existing else "")),
                display_name=str(
                    info.get("display_name", existing.display_name if existing else "")
                ),
                role=str(info.get("role", existing.role if existing else "member")),
                seat_id=seat_id,
                toast_active=toast_active,
                muted=muted,
                avatar_recipe=str(
                    info.get("avatar_recipe", existing.avatar_recipe if existing else "")
                ),
            )
            room.occupants[ukey] = state
            return state, len(room.occupants)

    async def mark_left(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> RoomLeaveResult:
        """Remove participant and automatically release any held seat or ``toast_active``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return RoomLeaveResult(
                    removed=False,
                    released_seat_id=None,
                    released_toast=False,
                    occupant_count=0,
                    max_occupants=16,
                )

            had_occupant = room.occupants.pop(ukey, None) is not None
            had_reservation = room.reservations.pop(ukey, None) is not None

            released_seat_id: str | None = None
            for s_id, holder in list(room.seats.items()):
                if holder == ukey:
                    del room.seats[s_id]
                    released_seat_id = s_id

            released_toast = False
            if room.toast_user_id == ukey:
                room.toast_user_id = None
                room.toast_expires_at = None
                released_toast = True

            return RoomLeaveResult(
                removed=had_occupant or had_reservation,
                released_seat_id=released_seat_id,
                released_toast=released_toast,
                occupant_count=len(room.occupants),
                max_occupants=room.max_occupants,
            )

    async def mark_room_finished(self, channel_id: str | UUID) -> RoomFinishedResult:
        """Clear all occupants, reservations, seats, and toast state for a finished room."""
        ckey = _norm_id(channel_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return RoomFinishedResult(
                    released_seat_ids=[],
                    released_toast=False,
                    previous_toast_user_id=None,
                    max_occupants=16,
                )

            released_seats = list(room.seats.keys())
            prev_toast = room.toast_user_id
            max_occ = room.max_occupants

            room.occupants.clear()
            room.reservations.clear()
            room.seats.clear()
            room.toast_user_id = None
            room.toast_expires_at = None

            self._prune_expired_exclusions(room, self._clock())
            if not room.kick_exclusions:
                self._rooms.pop(ckey, None)
                self._locks.pop(ckey, None)

            return RoomFinishedResult(
                released_seat_ids=released_seats,
                released_toast=prev_toast is not None,
                previous_toast_user_id=prev_toast,
                max_occupants=max_occ,
            )

    async def claim_seat(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        seat_id: str,
        valid_seats: frozenset[str] | set[str],
    ) -> SeatClaimResult:
        """Atomically claim ``seat_id`` for ``user_id``; moves off previous seat if held."""
        if seat_id not in valid_seats:
            raise ValueError(f"Unknown seat_id '{seat_id}'")

        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._room_for(ckey)
            current_holder = room.seats.get(seat_id)
            if current_holder is not None and current_holder != ukey:
                raise SeatConflictError(seat_id, current_holder)

            previous_seat_id: str | None = None
            for existing_seat, holder in list(room.seats.items()):
                if holder == ukey and existing_seat != seat_id:
                    del room.seats[existing_seat]
                    previous_seat_id = existing_seat

            room.seats[seat_id] = ukey
            occupant = room.occupants.get(ukey)
            if occupant is not None:
                occupant.seat_id = seat_id

            return SeatClaimResult(
                seat_id=seat_id,
                user_id=ukey,
                previous_seat_id=previous_seat_id,
            )

    async def release_seat(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        seat_id: str | None = None,
    ) -> str | None:
        """Release ``user_id``'s held seat (optionally restricted to ``seat_id``)."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return None

            released: str | None = None
            if seat_id is not None:
                if room.seats.get(seat_id) == ukey:
                    del room.seats[seat_id]
                    released = seat_id
            else:
                for existing_seat, holder in list(room.seats.items()):
                    if holder == ukey:
                        del room.seats[existing_seat]
                        released = existing_seat
                        break

            if released is not None:
                occupant = room.occupants.get(ukey)
                if occupant is not None and occupant.seat_id == released:
                    occupant.seat_id = ""
            return released

    async def set_toast(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        active: bool,
        *,
        expires_at: datetime | None = None,
    ) -> ToastUpdateResult:
        """Set or clear the authoritative Toast/Announce speaker for a channel."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._room_for(ckey)
            prev_user = room.toast_user_id

            if active:
                if prev_user is not None and prev_user != ukey:
                    prev_occ = room.occupants.get(prev_user)
                    if prev_occ is not None:
                        prev_occ.toast_active = False
                room.toast_user_id = ukey
                room.toast_expires_at = expires_at
                curr_occ = room.occupants.get(ukey)
                if curr_occ is not None:
                    curr_occ.toast_active = True
                return ToastUpdateResult(
                    active=True,
                    actor_id=ukey,
                    previous_toast_user_id=prev_user,
                    expires_at=expires_at,
                )

            # Deactivating Toast clears active room toast state.
            if prev_user is not None:
                prev_occ = room.occupants.get(prev_user)
                if prev_occ is not None:
                    prev_occ.toast_active = False
            room.toast_user_id = None
            room.toast_expires_at = None
            return ToastUpdateResult(
                active=False,
                actor_id=ukey,
                previous_toast_user_id=prev_user,
                expires_at=None,
            )

    async def set_muted(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        muted: bool,
    ) -> None:
        """Update cached muted flag for an active participant."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return
            occupant = room.occupants.get(ukey)
            if occupant is not None:
                occupant.muted = muted

    async def snapshot(
        self,
        channel_id: str | UUID,
        max_occupants: int,
        *,
        scene_id: str | None = None,
    ) -> dict[str, Any]:
        """Return a consistent late-joiner room snapshot."""
        ckey = _norm_id(channel_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return {
                    "channel_id": ckey,
                    "scene_id": scene_id,
                    "occupancy": 0,
                    "max_occupants": max_occupants,
                    "occupants": [],
                    "seats": {},
                    "toast_user_id": None,
                    "toast": None,
                }

            if room.toast_user_id is not None and room.toast_expires_at is not None:
                exp = room.toast_expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=UTC)
                if exp <= datetime.now(UTC):
                    expired_occ = room.occupants.get(room.toast_user_id)
                    if expired_occ is not None:
                        expired_occ.toast_active = False
                    room.toast_user_id = None
                    room.toast_expires_at = None

            toast_obj = (
                {
                    "active": True,
                    "actor_id": room.toast_user_id,
                    "expires_at": (
                        room.toast_expires_at.isoformat() if room.toast_expires_at else None
                    ),
                }
                if room.toast_user_id is not None
                else None
            )
            return {
                "channel_id": ckey,
                "scene_id": scene_id,
                "occupancy": len(room.occupants),
                "max_occupants": max_occupants,
                "occupants": [occ.to_dict() for occ in room.occupants.values()],
                "seats": dict(room.seats),
                "toast_user_id": room.toast_user_id,
                "toast": toast_obj,
            }

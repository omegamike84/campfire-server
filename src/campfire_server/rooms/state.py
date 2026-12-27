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


class StreamLimitError(Exception):
    """Raised when starting a new stream would exceed ``max_concurrent_streams``."""

    def __init__(self, max_concurrent: int) -> None:
        self.max_concurrent = max_concurrent
        super().__init__(
            f"Maximum concurrent streams reached ({max_concurrent}/{max_concurrent})"
        )


class SurfaceConflictError(Exception):
    """Raised when attempting to bind a surface already held by another broadcaster."""

    def __init__(self, surface_id: str, holder_user_id: str) -> None:
        self.surface_id = surface_id
        self.holder_user_id = holder_user_id
        super().__init__(f"Surface '{surface_id}' is already bound")


class StreamNotActiveError(Exception):
    """Raised when attempting to bind a surface for a user without an active stream."""

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__(f"User '{user_id}' does not have an active stream")


class NotJoinedError(Exception):
    """Raised when attempting to start a stream without an active slot or live reservation."""

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__("You must join this channel before starting a stream")


class NotInRoomError(Exception):
    """Raised when attempting to claim a seat without being an occupant or holding a reservation."""

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__("You must join this channel before claiming a seat")


@dataclass(slots=True)
class StreamSlotState:
    """Server-authoritative state for one active screen/webcam stream."""

    user_id: str
    stream_type: str
    preset: str
    max_bitrate_kbps: int
    has_audio: bool
    surface_id: str | None
    started_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "stream_type": self.stream_type,
            "preset": self.preset,
            "max_bitrate_kbps": self.max_bitrate_kbps,
            "has_audio": self.has_audio,
            "surface_id": self.surface_id,
            "started_at": self.started_at.isoformat(),
        }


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
    stopped_stream: bool = False
    released_surface_id: str | None = None


@dataclass(frozen=True, slots=True)
class RoomFinishedResult:
    """Delta returned when LiveKit emits ``room_finished``."""

    released_seat_ids: list[str]
    released_toast: bool
    previous_toast_user_id: str | None
    max_occupants: int
    stopped_stream_user_ids: list[str] = field(default_factory=list)
    released_surface_ids: list[str] = field(default_factory=list)
    stopped_stream_releases: dict[str, str | None] = field(default_factory=dict)
    released_surface_holders: dict[str, str] = field(default_factory=dict)
    removed_occupant_ids: list[str] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class StreamStartResult:
    """Result of an atomic stream start or idempotent update."""

    stream: StreamSlotState
    previous_surface_id: str | None
    bound_surface_id: str | None
    replaced_user_id: str | None


@dataclass(frozen=True, slots=True)
class StreamStopResult:
    """Result of stopping a user's active stream."""

    stopped: bool
    released_surface_id: str | None


@dataclass(frozen=True, slots=True)
class SurfaceBindResult:
    """Result of binding a broadcaster's active stream to a manifest surface."""

    surface_id: str
    user_id: str
    previous_user_id: str | None
    previous_surface_id: str | None


@dataclass(frozen=True, slots=True)
class SurfaceUnbindResult:
    """Result of unbinding a manifest surface."""

    unbound: bool
    previous_user_id: str | None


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
    streams: dict[str, StreamSlotState] = field(default_factory=dict)
    surface_bindings: dict[str, str] = field(default_factory=dict)
    toast_user_id: str | None = None
    toast_expires_at: datetime | None = None
    kick_exclusions: dict[str, float] = field(default_factory=dict)
    pending_pruned_streams: list[tuple[str, str | None]] = field(default_factory=list)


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
        for seat_id, holder in list(room.seats.items()):
            if holder not in room.occupants and holder not in room.reservations:
                del room.seats[seat_id]

    def _prune_stale_streams(self, room: _ChannelRoom) -> list[tuple[str, str | None]]:
        """Drop streams and surface bindings whose user is neither joined nor reserved."""
        pruned: list[tuple[str, str | None]] = []
        for uid in list(room.streams.keys()):
            if uid in room.occupants or uid in room.reservations:
                continue
            slot = room.streams.pop(uid)
            released_surface_id: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == uid:
                    del room.surface_bindings[surf_id]
                    released_surface_id = surf_id
            if released_surface_id is None and slot.surface_id is not None:
                released_surface_id = slot.surface_id
            pruned.append((uid, released_surface_id))

        # Defensive cleanup of any orphaned surface binding without an active occupant/reservation.
        for surf_id, holder in list(room.surface_bindings.items()):
            if holder not in room.occupants and holder not in room.reservations:
                del room.surface_bindings[surf_id]
        if pruned:
            room.pending_pruned_streams.extend(pruned)
        return pruned

    async def drain_pruned_streams(
        self,
        channel_id: str | UUID,
    ) -> list[tuple[str, str | None]]:
        """Pop and return ``(user_id, released_surface_id)`` tuples pruned since last drain."""
        ckey = _norm_id(channel_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None or not room.pending_pruned_streams:
                return []
            drained = list(room.pending_pruned_streams)
            room.pending_pruned_streams.clear()
            return drained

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

    def occupant_ids(self, channel_id: str | UUID) -> set[str]:
        """Return normalized user IDs currently active or holding a live reservation."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return set()
        self._prune_expired_reservations(room, self._clock())
        return set(room.occupants.keys()) | set(room.reservations.keys())

    def all_active_occupant_ids(self) -> set[str]:
        """Return normalized user IDs active or reserved in ANY channel room."""
        now = self._clock()
        found: set[str] = set()
        for room in list(self._rooms.values()):
            self._prune_expired_reservations(room, now)
            found.update(room.occupants.keys())
            found.update(room.reservations.keys())
        return found

    def active_channel_ids_for_user(self, user_id: str | UUID) -> list[str]:
        """Return normalized channel IDs where ``user_id`` holds any room/stream state."""
        ukey = _norm_id(user_id)
        now = self._clock()
        found: list[str] = []
        for ckey, room in list(self._rooms.items()):
            self._prune_expired_reservations(room, now)
            if (
                ukey in room.occupants
                or ukey in room.reservations
                or ukey in room.streams
                or room.toast_user_id == ukey
                or any(holder == ukey for holder in room.seats.values())
                or any(holder == ukey for holder in room.surface_bindings.values())
            ):
                found.append(ckey)
        return found

    def stats(self) -> dict[str, int]:
        """Return aggregate active rooms, occupants, and streams across all channels."""
        now = self._clock()
        active_rooms = 0
        active_occupants = 0
        active_streams = 0
        for room in list(self._rooms.values()):
            self._prune_expired_reservations(room, now)
            occ_count = len(room.occupants)
            stream_count = len(room.streams)
            if occ_count > 0 or stream_count > 0:
                active_rooms += 1
            active_occupants += occ_count
            active_streams += stream_count
        return {
            "active_rooms": active_rooms,
            "active_occupants": active_occupants,
            "active_streams": active_streams,
        }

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
            self._prune_stale_streams(room)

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

    async def has_active_or_reserved(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> bool:
        """Return ``True`` if ``user_id`` is an active occupant or holds a live reservation."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return False
            self._prune_expired_reservations(room, self._clock())
            return ukey in room.occupants or ukey in room.reservations

    async def mark_left(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> RoomLeaveResult:
        """Remove participant and release held seat, toast, stream, and surface binding."""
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
                    stopped_stream=False,
                    released_surface_id=None,
                )

            had_occupant = room.occupants.pop(ukey, None) is not None
            had_reservation = room.reservations.pop(ukey, None) is not None

            released_seat_id: str | None = None
            for s_id, holder in list(room.seats.items()):
                if holder == ukey:
                    del room.seats[s_id]
                    released_seat_id = s_id

            stopped_stream = room.streams.pop(ukey, None) is not None
            released_surface_id: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == ukey:
                    del room.surface_bindings[surf_id]
                    released_surface_id = surf_id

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
                stopped_stream=stopped_stream,
                released_surface_id=released_surface_id,
            )

    async def mark_room_finished(self, channel_id: str | UUID) -> RoomFinishedResult:
        """Clear all occupants, reservations, seats, streams, surfaces, and toast state."""
        ckey = _norm_id(channel_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return RoomFinishedResult(
                    released_seat_ids=[],
                    released_toast=False,
                    previous_toast_user_id=None,
                    max_occupants=16,
                    stopped_stream_user_ids=[],
                    released_surface_ids=[],
                )

            released_seats = list(room.seats.keys())
            stopped_streams = sorted(room.streams.keys())
            stopped_stream_releases = {
                uid: room.streams[uid].surface_id for uid in stopped_streams
            }
            released_surface_holders = dict(room.surface_bindings)
            released_surfaces = sorted(released_surface_holders.keys())
            removed_occupants = sorted(set(room.occupants.keys()) | set(room.streams.keys()))
            prev_toast = room.toast_user_id
            max_occ = room.max_occupants

            room.occupants.clear()
            room.reservations.clear()
            room.seats.clear()
            room.streams.clear()
            room.surface_bindings.clear()
            room.pending_pruned_streams.clear()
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
                stopped_stream_user_ids=stopped_streams,
                released_surface_ids=released_surfaces,
                stopped_stream_releases=stopped_stream_releases,
                released_surface_holders=released_surface_holders,
                removed_occupant_ids=removed_occupants,
            )

    async def prune_idle_rooms(self) -> int:
        """Remove empty rooms (no occupants, reservations, streams, or active exclusions)."""
        pruned_count = 0
        for ckey in list(self._rooms.keys()):
            lock = self._locks.get(ckey)
            if lock is None:
                continue
            async with lock:
                room = self._rooms.get(ckey)
                if room is None:
                    if self._locks.get(ckey) is lock:
                        self._locks.pop(ckey, None)
                    continue
                now = self._clock()
                self._prune_expired_reservations(room, now)
                self._prune_stale_streams(room)
                self._prune_expired_exclusions(room, now)
                if (
                    not room.occupants
                    and not room.reservations
                    and not room.streams
                    and not room.kick_exclusions
                ):
                    room.seats.clear()
                    room.surface_bindings.clear()
                    room.pending_pruned_streams.clear()
                    room.toast_user_id = None
                    room.toast_expires_at = None
                    self._rooms.pop(ckey, None)
                    if self._locks.get(ckey) is lock:
                        self._locks.pop(ckey, None)
                    pruned_count += 1
        return pruned_count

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
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)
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

    async def start_stream(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        *,
        stream_type: str,
        preset: str,
        max_bitrate_kbps: int,
        has_audio: bool,
        max_concurrent_streams: int,
        surface_id: str | None = None,
        force_surface_override: bool = False,
        require_active_or_reserved: bool = False,
    ) -> StreamStartResult:
        """Atomically start or update a user's stream and optional surface binding."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._room_for(ckey)
            now = self._clock()
            self._prune_expired_reservations(room, now)
            self._prune_stale_streams(room)
            if (
                require_active_or_reserved
                and ukey not in room.occupants
                and ukey not in room.reservations
            ):
                raise NotJoinedError(ukey)

            existing = room.streams.get(ukey)

            if existing is None and len(room.streams) >= max_concurrent_streams:
                raise StreamLimitError(max_concurrent_streams)

            replaced_user_id: str | None = None
            if surface_id is not None:
                current_holder = room.surface_bindings.get(surface_id)
                if current_holder is not None and current_holder != ukey:
                    if not force_surface_override:
                        raise SurfaceConflictError(surface_id, current_holder)
                    replaced_user_id = current_holder

            # Identify any previous surface held by this user.
            previous_surface_id: str | None = None
            for surf_id, holder in room.surface_bindings.items():
                if holder == ukey:
                    previous_surface_id = surf_id
                    break
            if previous_surface_id is None and existing is not None:
                previous_surface_id = existing.surface_id

            released_previous_surface: str | None = None
            bound_surface_id: str | None = None

            if previous_surface_id is not None and previous_surface_id != surface_id:
                if room.surface_bindings.get(previous_surface_id) == ukey:
                    del room.surface_bindings[previous_surface_id]
                released_previous_surface = previous_surface_id

            if surface_id is not None:
                if replaced_user_id is not None:
                    displaced = room.streams.get(replaced_user_id)
                    if displaced is not None and displaced.surface_id == surface_id:
                        displaced.surface_id = None
                already_bound_to_self = room.surface_bindings.get(surface_id) == ukey
                room.surface_bindings[surface_id] = ukey
                if not already_bound_to_self or replaced_user_id is not None:
                    bound_surface_id = surface_id

            slot = StreamSlotState(
                user_id=ukey,
                stream_type=stream_type,
                preset=preset,
                max_bitrate_kbps=max_bitrate_kbps,
                has_audio=has_audio,
                surface_id=surface_id,
                started_at=existing.started_at if existing is not None else datetime.now(UTC),
            )
            room.streams[ukey] = slot

            return StreamStartResult(
                stream=slot,
                previous_surface_id=released_previous_surface,
                bound_surface_id=bound_surface_id,
                replaced_user_id=replaced_user_id,
            )

    async def stop_stream(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> StreamStopResult:
        """Stop ``user_id``'s active stream and clear any surface binding held by them."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return StreamStopResult(stopped=False, released_surface_id=None)

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)

            stopped = room.streams.pop(ukey, None) is not None
            released_surface_id: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == ukey:
                    del room.surface_bindings[surf_id]
                    released_surface_id = surf_id

            return StreamStopResult(
                stopped=stopped,
                released_surface_id=released_surface_id,
            )

    async def bind_surface(
        self,
        channel_id: str | UUID,
        surface_id: str,
        broadcaster_user_id: str | UUID,
        *,
        force_override: bool = False,
    ) -> SurfaceBindResult:
        """Bind an active broadcaster's stream to ``surface_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(broadcaster_user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                raise StreamNotActiveError(ukey)

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)
            if ukey not in room.streams:
                raise StreamNotActiveError(ukey)

            current_holder = room.surface_bindings.get(surface_id)
            displaced_user_id: str | None = None
            if current_holder is not None and current_holder != ukey:
                if not force_override:
                    raise SurfaceConflictError(surface_id, current_holder)
                displaced_user_id = current_holder

            released_previous_surface: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == ukey and surf_id != surface_id:
                    del room.surface_bindings[surf_id]
                    released_previous_surface = surf_id

            if displaced_user_id is not None:
                displaced = room.streams.get(displaced_user_id)
                if displaced is not None and displaced.surface_id == surface_id:
                    displaced.surface_id = None

            room.surface_bindings[surface_id] = ukey
            room.streams[ukey].surface_id = surface_id

            return SurfaceBindResult(
                surface_id=surface_id,
                user_id=ukey,
                previous_user_id=displaced_user_id,
                previous_surface_id=released_previous_surface,
            )

    async def unbind_surface(
        self,
        channel_id: str | UUID,
        surface_id: str,
        actor_user_id: str | UUID,
        *,
        is_staff: bool = False,
    ) -> SurfaceUnbindResult:
        """Unbind ``surface_id`` (holder or staff only)."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(actor_user_id)
        async with self._lock_for(ckey):
            room = self._rooms.get(ckey)
            if room is None:
                return SurfaceUnbindResult(unbound=False, previous_user_id=None)

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)

            holder = room.surface_bindings.get(surface_id)
            if holder is None:
                return SurfaceUnbindResult(unbound=False, previous_user_id=None)
            if holder != ukey and not is_staff:
                raise PermissionError(f"Not authorized to unbind surface '{surface_id}'")

            del room.surface_bindings[surface_id]
            stream = room.streams.get(holder)
            if stream is not None and stream.surface_id == surface_id:
                stream.surface_id = None

            return SurfaceUnbindResult(unbound=True, previous_user_id=holder)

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
                    "streams": [],
                    "surface_bindings": {},
                    "toast_user_id": None,
                    "toast": None,
                }

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)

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
            sorted_streams = sorted(
                room.streams.values(),
                key=lambda s: (s.started_at, s.user_id),
            )
            return {
                "channel_id": ckey,
                "scene_id": scene_id,
                "occupancy": len(room.occupants),
                "max_occupants": max_occupants,
                "occupants": [occ.to_dict() for occ in room.occupants.values()],
                "seats": dict(room.seats),
                "streams": [s.to_dict() for s in sorted_streams],
                "surface_bindings": dict(room.surface_bindings),
                "toast_user_id": room.toast_user_id,
                "toast": toast_obj,
            }

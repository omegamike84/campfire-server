"""Single-worker async authoritative DM call state manager (Phase 9.8).

Tracks ringing and active 1:1 (local & federated) and Group DM calls strictly
in memory. Ringing calls expire automatically via ``expire_stale_rings()``.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID, uuid4

if TYPE_CHECKING:
    from campfire_server.scale.room_backend import RoomStateBackend

CallType = Literal["audio", "video"]
CallStatus = Literal["ringing", "active"]

DEFAULT_RING_TIMEOUT_SECONDS = 40.0
MIN_RING_TIMEOUT_SECONDS = 15.0
MAX_RING_TIMEOUT_SECONDS = 60.0
DEFAULT_REMOTE_ACTIVE_LEASE_SECONDS = 4 * 3600.0  # 4 hours
_DMCALL_KEY_PREFIX = "dmcall:"


class DmCallConflictError(ValueError):
    """Raised when a call already exists or ``call_id`` does not match."""


class DmCallNotFoundError(KeyError):
    """Raised when no ringing or active call exists for ``dm_id``."""


class DmCallForbiddenError(PermissionError):
    """Raised when a caller is not an invited or accepted participant in the call."""


@dataclass(slots=True)
class DmCall:
    """In-memory state for one ringing or active DM call."""

    call_id: UUID
    dm_id: UUID
    initiator_id: UUID
    initiator_handle: str
    call_type: CallType
    status: CallStatus
    host_domain: str
    host_api_base_url: str
    is_federated: bool
    is_group: bool
    ring_expires_at: float
    ringing_user_ids: set[UUID] = field(default_factory=set)
    accepted_user_ids: set[UUID] = field(default_factory=set)
    declined_user_ids: set[UUID] = field(default_factory=set)
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))
    remote_active_expires_at: float | None = None


def _clamp_ring_timeout(ring_timeout_seconds: float) -> float:
    return max(MIN_RING_TIMEOUT_SECONDS, min(MAX_RING_TIMEOUT_SECONDS, float(ring_timeout_seconds)))


def _copy_call(call: DmCall) -> DmCall:
    return DmCall(
        call_id=call.call_id,
        dm_id=call.dm_id,
        initiator_id=call.initiator_id,
        initiator_handle=call.initiator_handle,
        call_type=call.call_type,
        status=call.status,
        host_domain=call.host_domain,
        host_api_base_url=call.host_api_base_url,
        is_federated=call.is_federated,
        is_group=call.is_group,
        ring_expires_at=call.ring_expires_at,
        ringing_user_ids=set(call.ringing_user_ids),
        accepted_user_ids=set(call.accepted_user_ids),
        declined_user_ids=set(call.declined_user_ids),
        created_at=call.created_at,
        remote_active_expires_at=call.remote_active_expires_at,
    )


def _is_call_expired(call: DmCall, now_mono: float) -> bool:
    return (call.status == "ringing" and now_mono >= call.ring_expires_at) or (
        call.status == "active"
        and call.remote_active_expires_at is not None
        and now_mono >= call.remote_active_expires_at
    )


def _dmcall_key(dm_id: UUID) -> str:
    return f"{_DMCALL_KEY_PREFIX}{str(dm_id).lower()}"


def _serialize_call(call: DmCall, *, now_mono: float, now_wall: float) -> dict[str, Any]:
    ring_exp_wall = now_wall + (call.ring_expires_at - now_mono)
    remote_exp_wall = (
        now_wall + (call.remote_active_expires_at - now_mono)
        if call.remote_active_expires_at is not None
        else None
    )
    return {
        "call_id": str(call.call_id),
        "dm_id": str(call.dm_id),
        "initiator_id": str(call.initiator_id),
        "initiator_handle": call.initiator_handle,
        "call_type": call.call_type,
        "status": call.status,
        "host_domain": call.host_domain,
        "host_api_base_url": call.host_api_base_url,
        "is_federated": bool(call.is_federated),
        "is_group": bool(call.is_group),
        "ring_expires_at_wall": ring_exp_wall,
        "ringing_user_ids": sorted(str(u) for u in call.ringing_user_ids),
        "accepted_user_ids": sorted(str(u) for u in call.accepted_user_ids),
        "declined_user_ids": sorted(str(u) for u in call.declined_user_ids),
        "created_at": call.created_at.isoformat(),
        "remote_active_expires_at_wall": remote_exp_wall,
    }


def _deserialize_call(data: dict[str, Any], *, now_mono: float, now_wall: float) -> DmCall | None:
    if not data or "call_id" not in data or "dm_id" not in data:
        return None
    ring_exp_wall = float(data["ring_expires_at_wall"])
    remote_raw = data.get("remote_active_expires_at_wall")
    remote_exp_mono = now_mono + (float(remote_raw) - now_wall) if remote_raw is not None else None
    return DmCall(
        call_id=UUID(str(data["call_id"])),
        dm_id=UUID(str(data["dm_id"])),
        initiator_id=UUID(str(data["initiator_id"])),
        initiator_handle=str(data["initiator_handle"]),
        call_type=data["call_type"],
        status=data["status"],
        host_domain=str(data["host_domain"]),
        host_api_base_url=str(data["host_api_base_url"]),
        is_federated=bool(data.get("is_federated", False)),
        is_group=bool(data.get("is_group", False)),
        ring_expires_at=now_mono + (ring_exp_wall - now_wall),
        ringing_user_ids={UUID(str(u)) for u in data.get("ringing_user_ids", ())},
        accepted_user_ids={UUID(str(u)) for u in data.get("accepted_user_ids", ())},
        declined_user_ids={UUID(str(u)) for u in data.get("declined_user_ids", ())},
        created_at=datetime.fromisoformat(str(data["created_at"])),
        remote_active_expires_at=remote_exp_mono,
    )


class DmCallManager:
    """Coordinates ringing, accepted, declined, ended, and timed-out DM calls."""

    def __init__(
        self,
        *,
        active_lease_seconds: float = DEFAULT_REMOTE_ACTIVE_LEASE_SECONDS,
        backend: RoomStateBackend | None = None,
    ) -> None:
        self._calls: dict[UUID, DmCall] = {}
        self._lock = asyncio.Lock()
        self._active_lease_seconds = max(1.0, float(active_lease_seconds))
        self._backend = backend

    def get_call(self, dm_id: UUID) -> DmCall | None:
        call = self._calls.get(dm_id)
        if call is None or _is_call_expired(call, time.monotonic()):
            return None
        return _copy_call(call)

    async def aget_call(self, dm_id: UUID) -> DmCall | None:
        """Authoritative async lookup across ``backend`` when configured."""
        if self._backend is None:
            return self.get_call(dm_id)
        raw = await self._backend.get_room(_dmcall_key(dm_id))
        if not raw:
            self._calls.pop(dm_id, None)
            return None
        now_mono = time.monotonic()
        now_wall = time.time()
        call = _deserialize_call(raw, now_mono=now_mono, now_wall=now_wall)
        if call is None or _is_call_expired(call, now_mono):
            self._calls.pop(dm_id, None)
            return None
        self._calls[dm_id] = call
        return _copy_call(call)

    async def _mutate_call(self, dm_id: UUID, fn: Any) -> Any:
        if self._backend is None:
            async with self._lock:
                updated, result, delete_key = fn(self._calls.get(dm_id))
                if delete_key or updated is None:
                    self._calls.pop(dm_id, None)
                else:
                    self._calls[dm_id] = updated
                return result
        key = _dmcall_key(dm_id)
        deleted_flag = False

        def _backend_mut(state: dict[str, Any]) -> tuple[dict[str, Any], Any]:
            nonlocal deleted_flag
            now_mono = time.monotonic()
            now_wall = time.time()
            current = _deserialize_call(state, now_mono=now_mono, now_wall=now_wall)
            updated, result, delete_key = fn(current)
            if delete_key or updated is None:
                deleted_flag = True
                self._calls.pop(dm_id, None)
                return {}, result
            self._calls[dm_id] = updated
            return _serialize_call(updated, now_mono=now_mono, now_wall=now_wall), result

        result = await self._backend.update_room_atomic(key, _backend_mut)
        if deleted_flag:
            await self._backend.delete_room(key)
        return result

    async def start_call(
        self,
        *,
        dm_id: UUID,
        initiator_id: UUID,
        initiator_handle: str,
        call_type: CallType,
        host_domain: str,
        host_api_base_url: str,
        ringing_user_ids: set[UUID],
        is_federated: bool = False,
        is_group: bool = False,
        call_id: UUID | None = None,
        ring_timeout_seconds: float = DEFAULT_RING_TIMEOUT_SECONDS,
    ) -> DmCall:
        timeout_s = _clamp_ring_timeout(ring_timeout_seconds)

        def _fn(existing: DmCall | None) -> tuple[DmCall | None, DmCall, bool]:
            now_mono = time.monotonic()
            if existing is not None and not _is_call_expired(existing, now_mono):
                raise DmCallConflictError("A call is already ringing or active on this DM")
            call = DmCall(
                call_id=call_id or uuid4(),
                dm_id=dm_id,
                initiator_id=initiator_id,
                initiator_handle=initiator_handle,
                call_type=call_type,
                status="ringing",
                host_domain=host_domain.strip().lower(),
                host_api_base_url=host_api_base_url.strip().rstrip("/"),
                is_federated=is_federated,
                is_group=is_group,
                ring_expires_at=now_mono + timeout_s,
                ringing_user_ids={uid for uid in ringing_user_ids if uid != initiator_id},
                accepted_user_ids={initiator_id},
                declined_user_ids=set(),
                created_at=datetime.now(UTC),
            )
            return call, _copy_call(call), False

        return await self._mutate_call(dm_id, _fn)

    async def accept_call_with_prev(
        self,
        dm_id: UUID,
        user_id: UUID,
        call_id: UUID | None = None,
    ) -> tuple[DmCall, DmCall]:
        def _fn(call: DmCall | None) -> tuple[DmCall | None, tuple[DmCall, DmCall], bool]:
            now_mono = time.monotonic()
            if call is None:
                raise DmCallNotFoundError("No active or ringing call on this DM")
            if _is_call_expired(call, now_mono):
                raise DmCallNotFoundError("DM call has expired")
            if call_id is not None and call.call_id != call_id:
                raise DmCallConflictError("call_id does not match the current DM call")
            prev = _copy_call(call)
            call.ringing_user_ids.discard(user_id)
            call.declined_user_ids.discard(user_id)
            call.accepted_user_ids.add(user_id)
            call.status = "active"
            if call.is_federated and call.remote_active_expires_at is None:
                call.remote_active_expires_at = now_mono + self._active_lease_seconds
            return call, (_copy_call(call), prev), False

        return await self._mutate_call(dm_id, _fn)

    async def accept_call(
        self,
        dm_id: UUID,
        user_id: UUID,
        call_id: UUID | None = None,
    ) -> DmCall:
        updated, _prev = await self.accept_call_with_prev(dm_id, user_id, call_id=call_id)
        return updated

    async def revert_accept(
        self,
        dm_id: UUID,
        user_id: UUID,
        *,
        prev: DmCall,
    ) -> DmCall | None:
        """Roll back an accept transition if remote S2S relay fails (guarded by ``call_id``)."""

        def _fn(call: DmCall | None) -> tuple[DmCall | None, DmCall | None, bool]:
            if call is None or call.call_id != prev.call_id:
                return call, None, False
            if user_id in prev.ringing_user_ids:
                call.ringing_user_ids.add(user_id)
            else:
                call.ringing_user_ids.discard(user_id)
            if user_id in prev.accepted_user_ids:
                call.accepted_user_ids.add(user_id)
            else:
                call.accepted_user_ids.discard(user_id)
            if user_id in prev.declined_user_ids:
                call.declined_user_ids.add(user_id)
            else:
                call.declined_user_ids.discard(user_id)
            call.status = prev.status
            call.remote_active_expires_at = prev.remote_active_expires_at
            return call, _copy_call(call), False

        return await self._mutate_call(dm_id, _fn)

    async def decline_call(
        self,
        dm_id: UUID,
        user_id: UUID,
        call_id: UUID | None = None,
    ) -> tuple[DmCall, bool]:
        def _fn(call: DmCall | None) -> tuple[DmCall | None, tuple[DmCall, bool], bool]:
            now_mono = time.monotonic()
            if call is None:
                raise DmCallNotFoundError("No active or ringing call on this DM")
            if _is_call_expired(call, now_mono):
                raise DmCallNotFoundError("DM call has expired")
            if call_id is not None and call.call_id != call_id:
                raise DmCallConflictError("call_id does not match the current DM call")
            if user_id not in (call.ringing_user_ids | call.accepted_user_ids):
                raise DmCallForbiddenError("Not a participant in this DM call")
            call.ringing_user_ids.discard(user_id)
            call.accepted_user_ids.discard(user_id)
            call.declined_user_ids.add(user_id)

            remaining_count = len(call.accepted_user_ids | call.ringing_user_ids)
            ended = (not call.is_group) or (remaining_count < 2)
            snapshot = _copy_call(call)
            return (None if ended else call), (snapshot, ended), ended

        return await self._mutate_call(dm_id, _fn)

    async def leave_or_end_call(
        self,
        dm_id: UUID,
        user_id: UUID,
        call_id: UUID | None = None,
    ) -> tuple[DmCall, bool]:
        def _fn(call: DmCall | None) -> tuple[DmCall | None, tuple[DmCall, bool], bool]:
            now_mono = time.monotonic()
            if call is None:
                raise DmCallNotFoundError("No active or ringing call on this DM")
            if _is_call_expired(call, now_mono):
                raise DmCallNotFoundError("DM call has expired")
            if call_id is not None and call.call_id != call_id:
                raise DmCallConflictError("call_id does not match the current DM call")
            if user_id not in (call.ringing_user_ids | call.accepted_user_ids):
                raise DmCallForbiddenError("Not a participant in this DM call")

            is_initiator_cancel = call.status == "ringing" and user_id == call.initiator_id
            call.ringing_user_ids.discard(user_id)
            call.accepted_user_ids.discard(user_id)
            remaining_count = len(call.accepted_user_ids | call.ringing_user_ids)

            ended = (not call.is_group) or is_initiator_cancel or (remaining_count < 2)
            snapshot = _copy_call(call)
            return (None if ended else call), (snapshot, ended), ended

        return await self._mutate_call(dm_id, _fn)

    async def force_end_call(
        self,
        dm_id: UUID,
        *,
        expected_call_id: UUID | None = None,
    ) -> DmCall | None:
        def _fn(current: DmCall | None) -> tuple[DmCall | None, DmCall | None, bool]:
            if current is None:
                return None, None, True
            if expected_call_id is not None and current.call_id != expected_call_id:
                return current, None, False
            return None, _copy_call(current), True

        return await self._mutate_call(dm_id, _fn)

    async def remove_user(self, dm_id: UUID, user_id: UUID) -> tuple[DmCall | None, bool]:
        def _fn(call: DmCall | None) -> tuple[DmCall | None, tuple[DmCall | None, bool], bool]:
            if call is None:
                return None, (None, False), True
            call.ringing_user_ids.discard(user_id)
            call.accepted_user_ids.discard(user_id)
            remaining_count = len(call.accepted_user_ids | call.ringing_user_ids)
            ended = (not call.is_group) or (remaining_count < 2)
            snapshot = _copy_call(call)
            return (None if ended else call), (snapshot, ended), ended

        return await self._mutate_call(dm_id, _fn)

    async def expire_stale_rings(self, *, now_monotonic: float | None = None) -> list[DmCall]:
        cutoff = time.monotonic() if now_monotonic is None else now_monotonic
        expired: list[DmCall] = []
        if self._backend is not None:
            keys = await self._backend.list_keys(_DMCALL_KEY_PREFIX)
            for key in keys:
                dm_id_str = key[len(_DMCALL_KEY_PREFIX) :]
                try:
                    dm_id = UUID(dm_id_str)
                except ValueError:
                    continue

                def _expire_fn(
                    call: DmCall | None,
                    _cutoff: float = cutoff,
                ) -> tuple[DmCall | None, DmCall | None, bool]:
                    if call is None:
                        return None, None, True
                    if _is_call_expired(call, _cutoff):
                        return None, _copy_call(call), True
                    return call, None, False

                popped = await self._mutate_call(dm_id, _expire_fn)
                if popped is not None:
                    expired.append(popped)
            return expired
        async with self._lock:
            stale_dm_ids = [
                dm_id
                for dm_id, call in self._calls.items()
                if _is_call_expired(call, cutoff)
            ]
            for dm_id in stale_dm_ids:
                call = self._calls.pop(dm_id)
                expired.append(_copy_call(call))
        return expired

    @staticmethod
    def to_public_dict(call: DmCall) -> dict[str, Any]:
        remaining_s = max(0.0, call.ring_expires_at - time.monotonic())
        return {
            "call_id": str(call.call_id),
            "dm_id": str(call.dm_id),
            "initiator_id": str(call.initiator_id),
            "initiator_handle": call.initiator_handle,
            "call_type": call.call_type,
            "status": call.status,
            "host_domain": call.host_domain,
            "host_api_base_url": call.host_api_base_url,
            "is_federated": call.is_federated,
            "is_group": call.is_group,
            "ring_expires_in_seconds": round(remaining_s, 1) if call.status == "ringing" else 0.0,
            "ringing_user_ids": sorted(str(uid) for uid in call.ringing_user_ids),
            "accepted_user_ids": sorted(str(uid) for uid in call.accepted_user_ids),
            "declined_user_ids": sorted(str(uid) for uid in call.declined_user_ids),
            "created_at": call.created_at.isoformat(),
        }

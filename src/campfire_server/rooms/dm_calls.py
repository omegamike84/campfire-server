"""Single-worker async authoritative DM call state manager (Phase 9.8).

Tracks ringing and active 1:1 (local & federated) and Group DM calls strictly
in memory. Ringing calls expire automatically via ``expire_stale_rings()``.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import Any, Literal
from uuid import UUID, uuid4

CallType = Literal["audio", "video"]
CallStatus = Literal["ringing", "active"]

DEFAULT_RING_TIMEOUT_SECONDS = 40.0
MIN_RING_TIMEOUT_SECONDS = 15.0
MAX_RING_TIMEOUT_SECONDS = 60.0


class DmCallConflictError(ValueError):
    """Raised when a call already exists or ``call_id`` does not match."""


class DmCallNotFoundError(KeyError):
    """Raised when no ringing or active call exists for ``dm_id``."""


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
    )


class DmCallManager:
    """Coordinates ringing, accepted, declined, ended, and timed-out DM calls."""

    def __init__(self) -> None:
        self._calls: dict[UUID, DmCall] = {}
        self._lock = asyncio.Lock()

    def get_call(self, dm_id: UUID) -> DmCall | None:
        call = self._calls.get(dm_id)
        return _copy_call(call) if call is not None else None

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
        now_mono = time.monotonic()
        async with self._lock:
            existing = self._calls.get(dm_id)
            if existing is not None:
                if existing.status == "ringing" and now_mono >= existing.ring_expires_at:
                    self._calls.pop(dm_id, None)
                else:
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
            self._calls[dm_id] = call
            return _copy_call(call)

    async def accept_call(
        self,
        dm_id: UUID,
        user_id: UUID,
        call_id: UUID | None = None,
    ) -> DmCall:
        async with self._lock:
            call = self._calls.get(dm_id)
            if call is None:
                raise DmCallNotFoundError("No active or ringing call on this DM")
            if call_id is not None and call.call_id != call_id:
                raise DmCallConflictError("call_id does not match the current DM call")
            call.ringing_user_ids.discard(user_id)
            call.declined_user_ids.discard(user_id)
            call.accepted_user_ids.add(user_id)
            call.status = "active"
            return _copy_call(call)

    async def decline_call(
        self,
        dm_id: UUID,
        user_id: UUID,
        call_id: UUID | None = None,
    ) -> tuple[DmCall, bool]:
        async with self._lock:
            call = self._calls.get(dm_id)
            if call is None:
                raise DmCallNotFoundError("No active or ringing call on this DM")
            if call_id is not None and call.call_id != call_id:
                raise DmCallConflictError("call_id does not match the current DM call")
            call.ringing_user_ids.discard(user_id)
            call.accepted_user_ids.discard(user_id)
            call.declined_user_ids.add(user_id)

            remaining_count = len(call.accepted_user_ids | call.ringing_user_ids)
            ended = (not call.is_group) or (remaining_count < 2)
            snapshot = _copy_call(call)
            if ended:
                self._calls.pop(dm_id, None)
            return snapshot, ended

    async def leave_or_end_call(
        self,
        dm_id: UUID,
        user_id: UUID,
        call_id: UUID | None = None,
    ) -> tuple[DmCall, bool]:
        async with self._lock:
            call = self._calls.get(dm_id)
            if call is None:
                raise DmCallNotFoundError("No active or ringing call on this DM")
            if call_id is not None and call.call_id != call_id:
                raise DmCallConflictError("call_id does not match the current DM call")

            is_initiator_cancel = call.status == "ringing" and user_id == call.initiator_id
            call.ringing_user_ids.discard(user_id)
            call.accepted_user_ids.discard(user_id)
            remaining_count = len(call.accepted_user_ids | call.ringing_user_ids)

            ended = (not call.is_group) or is_initiator_cancel or (remaining_count < 2)
            snapshot = _copy_call(call)
            if ended:
                self._calls.pop(dm_id, None)
            return snapshot, ended

    async def force_end_call(self, dm_id: UUID) -> DmCall | None:
        async with self._lock:
            call = self._calls.pop(dm_id, None)
            return _copy_call(call) if call is not None else None

    async def remove_user(self, dm_id: UUID, user_id: UUID) -> tuple[DmCall | None, bool]:
        async with self._lock:
            call = self._calls.get(dm_id)
            if call is None:
                return None, False
            call.ringing_user_ids.discard(user_id)
            call.accepted_user_ids.discard(user_id)
            remaining_count = len(call.accepted_user_ids | call.ringing_user_ids)
            ended = (not call.is_group) or (remaining_count < 2)
            snapshot = _copy_call(call)
            if ended:
                self._calls.pop(dm_id, None)
            return snapshot, ended

    async def expire_stale_rings(self, *, now_monotonic: float | None = None) -> list[DmCall]:
        cutoff = time.monotonic() if now_monotonic is None else now_monotonic
        expired: list[DmCall] = []
        async with self._lock:
            stale_dm_ids = [
                dm_id
                for dm_id, call in self._calls.items()
                if call.status == "ringing" and cutoff >= call.ring_expires_at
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

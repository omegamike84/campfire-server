"""Phase 21 Batch 2 tests: shared RoomStateManager, DmCallManager, guest scopes, leader."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

import pytest

from campfire_server.rooms.dm_calls import DmCallManager
from campfire_server.rooms.state import RoomStateManager, SeatConflictError
from campfire_server.routers.federation import (
    _get_guest_channel_scope,
    _set_guest_channel_scope,
)
from campfire_server.scale import PostgresLeaderElection, PostgresRoomBackend
from tests.test_phase16_scale_pq_and_workers import _make_sqlite_async_factory


def test_cross_worker_room_cap_seats_and_persistent_kicks(tmp_path: Path) -> None:
    eng, _sf, af = _make_sqlite_async_factory(tmp_path, "b2_rooms.db")
    try:

        async def _run() -> None:
            rb_a = PostgresRoomBackend(af)
            rb_b = PostgresRoomBackend(af)
            rm_a = RoomStateManager(backend=rb_a)
            rm_b = RoomStateManager(backend=rb_b)

            ch_id = uuid4()
            # 16 seats split across Worker A and Worker B -> 17th rejected!
            for idx in range(16):
                mgr = rm_a if idx % 2 == 0 else rm_b
                ok = await mgr.reserve_slot(ch_id, uuid4(), max_occupants=16)
                assert ok is True, f"Slot {idx} should succeed"

            extra_uid = uuid4()
            assert await rm_b.reserve_slot(ch_id, extra_uid, max_occupants=16) is False
            assert len(await rm_a.aoccupant_ids(ch_id)) == 16

            # Cross-worker seat conflict.
            u1, u2 = uuid4(), uuid4()
            ch_seat = uuid4()
            assert await rm_a.reserve_slot(ch_seat, u1, max_occupants=16) is True
            assert await rm_b.reserve_slot(ch_seat, u2, max_occupants=16) is True
            await rm_a.claim_seat(ch_seat, u1, "log_1", {"log_1", "log_2"})
            with pytest.raises(SeatConflictError):
                await rm_b.claim_seat(ch_seat, u2, "log_1", {"log_1", "log_2"})

            # Cross-worker kick exclusion persists across worker restart.
            kicked_uid = uuid4()
            await rm_a.record_kick_exclusion(ch_seat, kicked_uid, ttl_s=300.0)
            assert await rm_b.ais_kicked_excluded(ch_seat, kicked_uid) is True
            assert str(kicked_uid).lower() in await rm_b.aexcluded_user_ids(ch_seat)

            rm_restarted = RoomStateManager(backend=PostgresRoomBackend(af))
            assert await rm_restarted.ais_kicked_excluded(ch_seat, kicked_uid) is True

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_cross_worker_dm_call_lifecycle(tmp_path: Path) -> None:
    eng, _sf, af = _make_sqlite_async_factory(tmp_path, "b2_calls.db")
    try:

        async def _run() -> None:
            dm_a = DmCallManager(backend=PostgresRoomBackend(af))
            dm_b = DmCallManager(backend=PostgresRoomBackend(af))

            dm_id = uuid4()
            alice = uuid4()
            bob = uuid4()

            started = await dm_a.start_call(
                dm_id=dm_id,
                initiator_id=alice,
                initiator_handle="alice@w1.local",
                call_type="audio",
                host_domain="w1.local",
                host_api_base_url="https://w1.local",
                ringing_user_ids={bob},
            )
            seen_b = await dm_b.aget_call(dm_id)
            assert seen_b is not None
            assert seen_b.call_id == started.call_id
            assert seen_b.status == "ringing"

            accepted = await dm_b.accept_call(dm_id, bob, call_id=started.call_id)
            assert accepted.status == "active"

            seen_a = await dm_a.aget_call(dm_id)
            assert seen_a is not None
            assert seen_a.status == "active"
            assert bob in seen_a.accepted_user_ids

            _snap, ended = await dm_a.leave_or_end_call(dm_id, alice, call_id=started.call_id)
            assert ended is True
            assert await dm_b.aget_call(dm_id) is None

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_cross_worker_guest_channel_scopes(tmp_path: Path) -> None:
    eng, _sf, af = _make_sqlite_async_factory(tmp_path, "b2_gscopes.db")
    try:

        async def _run() -> None:
            class _StateA:
                room_backend = PostgresRoomBackend(af)

            class _StateB:
                room_backend = PostgresRoomBackend(af)

            sa, sb = _StateA(), _StateB()
            sid = uuid4()
            ch = uuid4()
            await _set_guest_channel_scope(
                sa, sid, ch, datetime.now(UTC) + timedelta(minutes=10)
            )
            assert await _get_guest_channel_scope(sb, sid) == ch

            expired_sid = uuid4()
            await _set_guest_channel_scope(
                sa, expired_sid, ch, datetime.now(UTC) - timedelta(seconds=5)
            )
            assert await _get_guest_channel_scope(sb, expired_sid) is None

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_postgres_leader_election_exclusivity_and_handoff(tmp_path: Path) -> None:
    eng, _sf, af = _make_sqlite_async_factory(tmp_path, "b2_leader.db")
    try:

        async def _run() -> None:
            l1 = PostgresLeaderElection(af, worker_id="w-1", room_backend=PostgresRoomBackend(af))
            l2 = PostgresLeaderElection(af, worker_id="w-2", room_backend=PostgresRoomBackend(af))

            results = await asyncio.gather(
                l1.try_acquire_or_renew("discovery_sync", ttl_seconds=30.0),
                l2.try_acquire_or_renew("discovery_sync", ttl_seconds=30.0),
            )
            assert results.count(True) == 1
            assert results.count(False) == 1

            leader = l1 if results[0] else l2
            follower = l2 if results[0] else l1

            # Leader can renew; follower remains blocked.
            assert await leader.try_acquire_or_renew("discovery_sync", ttl_seconds=30.0) is True
            assert await follower.try_acquire_or_renew("discovery_sync", ttl_seconds=30.0) is False

            # Release transfers leadership cleanly.
            await leader.release("discovery_sync")
            assert await follower.try_acquire_or_renew("discovery_sync", ttl_seconds=30.0) is True

            await l1.aclose()
            await l2.aclose()

        asyncio.run(_run())
    finally:
        eng.dispose()

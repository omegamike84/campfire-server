"""Phase 23 Wave 23.3 second-pass security audit regression tests."""

from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from uuid import uuid4

import pytest
from fastapi import HTTPException

from campfire_server.rooms.state import RoomStateManager, VisitKeyEnvelopeRecord
from campfire_server.routers.dm_calls import CallWsRelayRegistry


def test_area1_visit_epoch_bump_clears_stale_envelopes() -> None:
    async def _run() -> None:
        mgr = RoomStateManager()
        cid = str(uuid4())
        now = datetime.now(UTC)
        # Fill 200 envelopes on epoch 1, then bump to epoch 2 and insert 200 more.
        # Without stale-epoch cleanup this exceeds MAX_VISIT_KEY_ENVELOPES_STORED (256).
        recs_e1 = [
            VisitKeyEnvelopeRecord(
                channel_id=cid,
                visit_epoch=1,
                sender_user_id="u1",
                sender_device_id="d1",
                sender_ik_sig_pub=b"p",
                recipient_device_id=f"d1_{i}",
                kem_ciphertext=b"k",
                wrapped_key=b"w",
                sender_sig=b"s",
                created_at=now,
            )
            for i in range(200)
        ]
        await mgr.store_visit_key_envelopes(cid, 1, recs_e1)
        recs_e2 = [
            VisitKeyEnvelopeRecord(
                channel_id=cid,
                visit_epoch=2,
                sender_user_id="u1",
                sender_device_id="d1",
                sender_ik_sig_pub=b"p",
                recipient_device_id=f"d2_{i}",
                kem_ciphertext=b"k",
                wrapped_key=b"w",
                sender_sig=b"s",
                created_at=now,
            )
            for i in range(200)
        ]
        stored = await mgr.store_visit_key_envelopes(cid, 2, recs_e2)
        assert len(stored) == 200
        assert len(mgr._rooms[cid].visit_envelopes) == 200

    asyncio.run(_run())


def test_area1_party_epoch_floors_capped_on_prune() -> None:
    mgr = RoomStateManager()
    cid = str(uuid4())
    for i in range(400):
        mgr._party_epoch_floors[(cid, f"party-{i}")] = i + 1
    mgr._cap_party_epoch_floors(cid, max_per_channel=256)
    remaining = [k for k in mgr._party_epoch_floors if k[0] == cid]
    assert len(remaining) == 256


def test_area4_call_ws_relay_per_user_cap() -> None:
    reg = CallWsRelayRegistry()
    uid = uuid4()
    other_uid = uuid4()
    reg.register(
        dm_id=uuid4(),
        call_id=uuid4(),
        user_id=uid,
        remote_ws_url="wss://peer.example/rtc",
        host_domain="peer.example",
    )
    reg.register(
        dm_id=uuid4(),
        call_id=uuid4(),
        user_id=uid,
        remote_ws_url="wss://peer.example/rtc",
        host_domain="peer.example",
    )
    # 3rd relay for the same user MUST fail with 429!
    with pytest.raises(HTTPException) as exc:
        reg.register(
            dm_id=uuid4(),
            call_id=uuid4(),
            user_id=uid,
            remote_ws_url="wss://peer.example/rtc",
            host_domain="peer.example",
        )
    assert exc.value.status_code == 429
    # Another user still gets their slot cleanly.
    e_other = reg.register(
        dm_id=uuid4(),
        call_id=uuid4(),
        user_id=other_uid,
        remote_ws_url="wss://peer.example/rtc",
        host_domain="peer.example",
    )
    assert e_other.user_id == other_uid

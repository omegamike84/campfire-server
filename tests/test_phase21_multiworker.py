"""Phase 21 multi-worker integration gate across two independent FastAPI worker apps."""

from __future__ import annotations

import asyncio
import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient

from campfire_server.config import Settings
from campfire_server.db import Channel, ChannelMember, User
from campfire_server.main import create_app
from campfire_server.rooms import LiveKitService
from campfire_server.scale import InMemoryBus, InMemoryWsFanout
from campfire_server.ws_hub import AppWsHub
from tests.test_phase16_scale_pq_and_workers import _make_sqlite_async_factory


class _DummyWebSocket:
    def __init__(self) -> None:
        self.sent: list[str] = []
        self.closed_codes: list[tuple[int, str]] = []

    async def send_text(self, data: str) -> None:
        self.sent.append(data)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed_codes.append((code, reason))


class _FakeLk(LiveKitService):
    def __init__(self, cfg: Settings) -> None:
        super().__init__(cfg)

    @property
    def is_rpc_configured(self) -> bool:
        return True

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        del room_name, max_participants


def _build_two_workers(tmp_path: Path, name: str):
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, name)
    shared_secret = secrets.token_hex(32)
    lk_key = "lk_mw_key_21"
    lk_secret = "lk_mw_secret_21_minimum_length_1234567890"
    bus = InMemoryBus()

    def _make(wid: str):
        cfg = Settings(
            dev_mode=False,
            secret_key=shared_secret,
            livekit_api_key=lk_key,
            livekit_api_secret=lk_secret,
            uploads_dir=tmp_path / f"uploads_{wid}",
            home_domain="mw.local",
            scale_backend="postgres",
            worker_id=wid,
        )
        hub = AppWsHub(fanout_backend=InMemoryWsFanout(worker_id=wid, bus=bus))
        app = create_app(
            settings=cfg,
            session_factory=async_factory,
            livekit_service=_FakeLk(cfg),
            ws_hub=hub,
        )
        return app, hub

    app1, hub1 = _make("worker-1")
    app2, hub2 = _make("worker-2")
    return eng, sync_factory, app1, hub1, app2, hub2


def test_phase21_multiworker_exit_criteria(tmp_path: Path) -> None:
    eng, sync_factory, app1, hub1, app2, hub2 = _build_two_workers(tmp_path, "mw_gate.db")
    try:
        with TestClient(app1) as c1, TestClient(app2) as c2:
            # 1. Cross-worker standard rate limiting (webfinger: 60/60s/IP)
            for _ in range(30):
                assert c1.get("/.well-known/webfinger?resource=acct:x@mw.local").status_code in (
                    400,
                    404,
                )
            for _ in range(30):
                assert c2.get("/.well-known/webfinger?resource=acct:x@mw.local").status_code in (
                    400,
                    404,
                )
            assert c2.get("/.well-known/webfinger?resource=acct:x@mw.local").status_code == 429

        async def _async_checks() -> None:
            await hub1.start_fanout()
            await hub2.start_fanout()
            # 2. Cross-worker weighted rate limiting (no poison on reject)
            lim1 = app1.state.distributed_rate_limiter
            lim2 = app2.state.distributed_rate_limiter
            await lim1.acheck_weighted(
                "msg_bytes:mw-u1", weight=70, limit=100, window_seconds=60
            )
            try:
                await lim2.acheck_weighted(
                    "msg_bytes:mw-u1", weight=40, limit=100, window_seconds=60
                )
                raise AssertionError("Expected 429")
            except Exception as exc:
                assert getattr(exc, "status_code", None) == 429
            await lim2.acheck_weighted(
                "msg_bytes:mw-u1", weight=30, limit=100, window_seconds=60
            )

            # 3. 16-occupant room cap split across Worker 1 and Worker 2
            ch_cap = uuid4()
            for i in range(16):
                mgr = app1.state.room_state if i % 2 == 0 else app2.state.room_state
                assert await mgr.reserve_slot(ch_cap, uuid4(), max_occupants=16) is True
            assert (
                await app2.state.room_state.reserve_slot(ch_cap, uuid4(), max_occupants=16)
                is False
            )

            # 4. Kick exclusion on Worker 1 enforced on Worker 2
            kicked = uuid4()
            await app1.state.room_state.record_kick_exclusion(ch_cap, kicked, ttl_s=300.0)
            assert await app2.state.room_state.ais_kicked_excluded(ch_cap, kicked) is True

            # 5. DM call ring on Worker 1 -> accept on Worker 2 -> end on Worker 1
            dm_id, alice, bob = uuid4(), uuid4(), uuid4()
            call = await app1.state.dm_calls.start_call(
                dm_id=dm_id,
                initiator_id=alice,
                initiator_handle="alice@mw.local",
                call_type="audio",
                host_domain="mw.local",
                host_api_base_url="https://mw.local",
                ringing_user_ids={bob},
            )
            assert (await app2.state.dm_calls.aget_call(dm_id)) is not None
            accepted = await app2.state.dm_calls.accept_call(dm_id, bob, call_id=call.call_id)
            assert accepted.status == "active"
            _snap, ended = await app1.state.dm_calls.leave_or_end_call(
                dm_id, alice, call_id=call.call_id
            )
            assert ended is True
            assert await app2.state.dm_calls.aget_call(dm_id) is None

            # 6. Instant bot grant/revoke + auth-cache invalidation + compact >64 fanout
            bot_id = uuid4()
            user_id = uuid4()
            dev_id = uuid4()
            sess_id = uuid4()
            now = datetime.now(UTC)
            ch_big = uuid4()
            member_ids: set[Any] = {user_id}
            with sync_factory() as db:
                db.add(
                    Channel(
                        id=ch_big,
                        name="big-priv",
                        type="text",
                        is_private=True,
                    )
                )
                u_rows = [
                    User(
                        id=user_id,
                        username="big-u0",
                        home_domain="mw.local",
                        auth_salt=b"\x01" * 16,
                        password_hash="ph",
                        recovery_salt=b"\x02" * 16,
                        recovery_auth_hash="rh",
                        display_name="Big U0",
                        role="member",
                        status="active",
                        is_banned=False,
                        is_bot=False,
                        is_remote=False,
                        mfa_enabled=False,
                        created_at=now,
                    )
                ]
                for idx in range(1, 70):
                    uid = uuid4()
                    member_ids.add(uid)
                    u_rows.append(
                        User(
                            id=uid,
                            username=f"big-u{idx}",
                            home_domain="mw.local",
                            auth_salt=b"\x01" * 16,
                            password_hash="ph",
                            recovery_salt=b"\x02" * 16,
                            recovery_auth_hash="rh",
                            display_name=f"Big U{idx}",
                            role="member",
                            status="active",
                            is_banned=False,
                            is_bot=False,
                            is_remote=False,
                            mfa_enabled=False,
                            created_at=now,
                        )
                    )
                db.add_all(u_rows)
                db.flush()
                db.add_all(
                    [ChannelMember(channel_id=ch_big, user_id=uid) for uid in member_ids]
                )
                db.commit()

            ws_user = _DummyWebSocket()
            ws_bot = _DummyWebSocket()
            c_user, _ = hub2.register(ws_user, user_id, dev_id, "ju")  # type: ignore[arg-type]
            c_bot, _ = hub2.register(ws_bot, bot_id, uuid4(), "jb", is_bot=True)  # type: ignore[arg-type]

            # Track wire events emitted by hub1 to prove compact resolve_members=True.
            captured: list[dict[str, Any]] = []
            orig_publish = hub1._fanout_backend.publish  # type: ignore[union-attr]

            async def _spy_publish(chan: str, evt: dict[str, Any]) -> None:
                captured.append(evt)
                await orig_publish(chan, evt)

            hub1._fanout_backend.publish = _spy_publish  # type: ignore[union-attr]

            await hub1.agrant_bot_channel(bot_id, ch_big)
            await hub1.broadcast_channel(
                ch_big, member_ids, "message_created", {"id": "big-1"}
            )
            await hub1.flush_fanout()
            await asyncio.sleep(0.05)

            compact_evts = [
                e
                for e in captured
                if e.get("op") == "broadcast_channel" and e.get("channel_id") == str(ch_big)
            ]
            assert len(compact_evts) == 1
            assert compact_evts[0].get("resolve_members") is True
            assert compact_evts[0].get("member_user_ids") is None

            # Revoke bot on Worker 1 -> Worker 2 stops delivering immediately.
            await hub1.arevoke_bot_channel(bot_id, ch_big)
            await hub1.broadcast_channel(
                ch_big, member_ids, "message_created", {"id": "big-2"}
            )
            await hub1.flush_fanout()
            await asyncio.sleep(0.05)

            # Auth cache invalidation on Worker 1 evicts Worker 2 cache.
            fake_user = User(
                id=user_id,
                username="big-u0",
                home_domain="mw.local",
                display_name="Big U0",
                role="member",
                status="active",
                is_banned=False,
                is_bot=False,
                is_remote=False,
                mfa_enabled=False,
                created_at=now,
            )
            exp = now + timedelta(minutes=10)
            app2.state.auth_cache.set(sess_id, dev_id, fake_user, exp)
            assert app2.state.auth_cache.get(sess_id, dev_id, user_id, now) is not None
            await hub1.ainvalidate_auth_cache(user_id=user_id)
            await asyncio.sleep(0.05)
            assert app2.state.auth_cache.get(sess_id, dev_id, user_id, now) is None

            await hub2.close_connection(c_user, drain=True)
            await hub2.close_connection(c_bot, drain=True)

            assert [json.loads(f)["payload"]["id"] for f in ws_user.sent] == [
                "big-1",
                "big-2",
            ]
            assert [json.loads(f)["payload"]["id"] for f in ws_bot.sent] == ["big-1"]

            # 7. Leader election allows strictly 1 of 2 workers to run singleton loops.
            leaders = await asyncio.gather(
                app1.state.leader_election.try_acquire_or_renew(
                    "discovery_sync", ttl_seconds=30.0
                ),
                app2.state.leader_election.try_acquire_or_renew(
                    "discovery_sync", ttl_seconds=30.0
                ),
            )
            assert leaders.count(True) == 1
            assert leaders.count(False) == 1
            await hub1.stop_fanout()
            await hub2.stop_fanout()

        asyncio.run(_async_checks())
    finally:
        eng.dispose()

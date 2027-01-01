"""Phase 21 Batch 1 tests: async weighted rate limits, WS grant/cache fanout, O(1) index."""

from __future__ import annotations

import asyncio
import json
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from campfire_server.config import Settings
from campfire_server.db import User
from campfire_server.main import create_app
from campfire_server.rooms import LiveKitService
from campfire_server.scale import InMemoryBus, InMemoryWsFanout, PostgresRateLimiter
from campfire_server.security.deps import AuthSessionCache, invalidate_auth_cache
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


class _NoopLiveKit(LiveKitService):
    def __init__(self) -> None:
        super().__init__(
            Settings(
                dev_mode=False,
                secret_key=secrets.token_hex(32),
                livekit_api_key="lk_test_key_21",
                livekit_api_secret="lk_test_secret_21_minimum_len_1234567890",
            )
        )


def test_postgres_rate_limiter_weighted_cross_worker_and_no_poison(tmp_path: Path) -> None:
    eng, _sf, af = _make_sqlite_async_factory(tmp_path, "rl_weighted.db")
    try:

        async def _run() -> None:
            lim_a = PostgresRateLimiter(af)
            lim_b = PostgresRateLimiter(af)
            key = "msg_bytes:user-1"

            await lim_a.acheck_weighted(key, weight=60, limit=100, window_seconds=60)
            # Oversized payload rejected across worker B WITHOUT consuming the remaining 40 bytes.
            with pytest.raises(HTTPException) as exc_info:
                await lim_b.acheck_weighted(key, weight=50, limit=100, window_seconds=60)
            assert exc_info.value.status_code == 429
            assert "Retry-After" in (exc_info.value.headers or {})

            # Remaining 40 bytes still fit cleanly.
            await lim_b.acheck_weighted(key, weight=40, limit=100, window_seconds=60)

            # One more byte exceeds the budget.
            with pytest.raises(HTTPException) as exc_info2:
                await lim_a.acheck_weighted(key, weight=1, limit=100, window_seconds=60)
            assert exc_info2.value.status_code == 429

            # Weight > limit on a brand new key also fails without poisoning.
            with pytest.raises(HTTPException):
                await lim_a.acheck_weighted(
                    "msg_bytes:new", weight=200, limit=100, window_seconds=60
                )
            await lim_b.acheck_weighted("msg_bytes:new", weight=100, limit=100, window_seconds=60)

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_router_rate_limits_use_distributed_backend_cross_worker(tmp_path: Path) -> None:
    eng, _sf, af = _make_sqlite_async_factory(tmp_path, "router_rl.db")
    try:
        cfg_a = Settings(
            dev_mode=False,
            secret_key=secrets.token_hex(32),
            livekit_api_key="lk_test_key_21",
            livekit_api_secret="lk_test_secret_21_minimum_len_1234567890",
            uploads_dir=tmp_path / "up_a",
            home_domain="w1.local",
            scale_backend="postgres",
            experimental_scale=True,
        )
        cfg_b = Settings(
            dev_mode=False,
            secret_key=cfg_a.secret_key,
            livekit_api_key="lk_test_key_21",
            livekit_api_secret="lk_test_secret_21_minimum_len_1234567890",
            uploads_dir=tmp_path / "up_b",
            home_domain="w1.local",
            scale_backend="postgres",
            experimental_scale=True,
        )
        app_a = create_app(settings=cfg_a, session_factory=af, livekit_service=_NoopLiveKit())
        app_b = create_app(settings=cfg_b, session_factory=af, livekit_service=_NoopLiveKit())
        # Hit an unauthenticated rate-limited router endpoint (webfinger: 60/60s/IP)
        # split across Worker A and Worker B -> 61st request hits 429 globally.
        with TestClient(app_a) as ca, TestClient(app_b) as cb:
            for _ in range(30):
                r = ca.get("/.well-known/webfinger?resource=acct:nobody@w1.local")
                assert r.status_code in (400, 404)
            for _ in range(30):
                r = cb.get("/.well-known/webfinger?resource=acct:nobody@w1.local")
                assert r.status_code in (400, 404)
            r61 = ca.get("/.well-known/webfinger?resource=acct:nobody@w1.local")
            assert r61.status_code == 429
    finally:
        eng.dispose()


def test_ws_hub_grant_and_auth_cache_invalidation_fanout() -> None:
    async def _run() -> None:
        bus = InMemoryBus()
        cache1 = AuthSessionCache()
        cache2 = AuthSessionCache()
        hub1 = AppWsHub(fanout_backend=InMemoryWsFanout(worker_id="w1", bus=bus))
        hub2 = AppWsHub(fanout_backend=InMemoryWsFanout(worker_id="w2", bus=bus))
        hub1.set_auth_cache(cache1)
        hub2.set_auth_cache(cache2)
        await hub1.start_fanout()
        await hub2.start_fanout()

        bot_id = uuid4()
        guest_id = uuid4()
        user_id = uuid4()
        dev_id = uuid4()
        sess_id = uuid4()
        ch_pub = uuid4()
        ch_priv = uuid4()

        ws_bot = _DummyWebSocket()
        ws_guest = _DummyWebSocket()
        c_bot, _ = hub2.register(ws_bot, bot_id, uuid4(), "jb", is_bot=True)  # type: ignore[arg-type]
        c_guest, _ = hub2.register(
            ws_guest, guest_id, uuid4(), "jg", is_guest=True, home_domain="peer.example"  # type: ignore[arg-type]
        )

        # Grant bot & guest on worker 1 -> takes effect on worker 2 immediately.
        await hub1.agrant_bot_channel(bot_id, ch_priv)
        await hub1.agrant_guest_channel(guest_id, ch_pub, home_domain="peer.example")
        await hub1.broadcast_channel(ch_priv, {user_id}, "message_created", {"id": "p1"})
        await hub1.broadcast_channel(ch_pub, None, "message_created", {"id": "pub1"})

        # Replace grants via aset_bot_channels / aset_guest_channels on worker 1.
        await hub1.aset_bot_channels(bot_id, {ch_pub})
        await hub1.aset_guest_channels(guest_id, "peer.example", set())
        await hub1.broadcast_channel(ch_priv, {user_id}, "message_created", {"id": "p2"})
        await hub1.broadcast_channel(ch_pub, None, "message_created", {"id": "pub2"})

        # Auth cache invalidation scheduled via security.deps.invalidate_auth_cache
        now = datetime.now(UTC)
        exp = now + timedelta(minutes=10)
        fake_user = User(
            id=user_id,
            username="cached",
            home_domain="w1.local",
            display_name="Cached",
            role="member",
            status="active",
            is_banned=False,
            is_bot=False,
            is_remote=False,
            mfa_enabled=False,
            created_at=now,
        )
        cache1.set(sess_id, dev_id, fake_user, exp)
        cache2.set(sess_id, dev_id, fake_user, exp)
        assert cache2.get(sess_id, dev_id, user_id, now) is not None

        class _State:
            auth_cache = cache1
            ws_hub = hub1

        class _App:
            state = _State()

        invalidate_auth_cache(_App(), user_id=user_id)
        await asyncio.sleep(0.05)
        assert cache1.get(sess_id, dev_id, user_id, now) is None
        assert cache2.get(sess_id, dev_id, user_id, now) is None

        await hub2.close_connection(c_bot, drain=True)
        await hub2.close_connection(c_guest, drain=True)
        await hub1.stop_fanout()
        await hub2.stop_fanout()

        bot_ids = [json.loads(f)["payload"]["id"] for f in ws_bot.sent]
        guest_ids = [json.loads(f)["payload"]["id"] for f in ws_guest.sent]
        assert bot_ids == ["p1", "pub2"]
        assert guest_ids == ["pub1"]

    asyncio.run(_run())


def test_ws_hub_channel_index_accuracy_and_isolation() -> None:
    async def _run() -> None:
        hub = AppWsHub()
        reg1, reg2, bot_granted, bot_ungranted, guest_granted, guest_ungranted = (
            uuid4() for _ in range(6)
        )
        ch_a = uuid4()
        ch_b = uuid4()

        sockets: dict[Any, _DummyWebSocket] = {}
        conns = []
        for uid, kw in (
            (reg1, {}),
            (reg2, {}),
            (bot_granted, {"is_bot": True}),
            (bot_ungranted, {"is_bot": True}),
            (guest_granted, {"is_guest": True, "home_domain": "g.example"}),
            (guest_ungranted, {"is_guest": True, "home_domain": "g.example"}),
        ):
            ws = _DummyWebSocket()
            sockets[uid] = ws
            conn, _ = hub.register(ws, uid, uuid4(), f"j-{uid}", **kw)  # type: ignore[arg-type]
            conns.append(conn)

        hub.grant_bot_channel(bot_granted, ch_a)
        hub.grant_guest_channel(guest_granted, ch_a, home_domain="g.example")

        # Public channel A reaches reg1, reg2, bot_granted, guest_granted ONLY.
        sent_pub = await hub.broadcast_channel(ch_a, None, "message_created", {"c": "pub-a"})
        assert sent_pub == 4
        # Private channel A with {reg1} reaches reg1 + bot_granted ONLY (not reg2, not guests).
        sent_priv = await hub.broadcast_channel(
            ch_a, {reg1}, "message_created", {"c": "priv-a"}
        )
        assert sent_priv == 2
        # Channel B reaches reg1, reg2 ONLY.
        sent_b = await hub.broadcast_channel(ch_b, None, "message_created", {"c": "pub-b"})
        assert sent_b == 2

        # Revoke bot & clear guest -> index removes them immediately; cleared guest
        # MUST NOT be promoted into regular users while its socket is still open.
        hub.revoke_bot_channel(bot_granted, ch_a)
        hub.clear_guest_channels(guest_granted)
        sent_a2 = await hub.broadcast_channel(ch_a, {reg1}, "message_created", {"c": "priv-a2"})
        assert sent_a2 == 1

        # broadcast_all excludes bots and guests (including cleared guests) by default.
        sent_all = await hub.broadcast_all("presence_updated", {"ok": True})
        assert sent_all == 2

        for c in conns:
            await hub.close_connection(c, drain=True)

        assert [json.loads(f)["payload"]["c"] for f in sockets[reg1].sent[:3]] == [
            "pub-a",
            "priv-a",
            "pub-b",
        ]
        assert [json.loads(f)["payload"]["c"] for f in sockets[bot_granted].sent] == [
            "pub-a",
            "priv-a",
        ]
        assert sockets[bot_ungranted].sent == []
        assert sockets[guest_ungranted].sent == []
        assert [json.loads(f)["payload"]["c"] for f in sockets[guest_granted].sent[:1]] == [
            "pub-a"
        ]

    asyncio.run(_run())

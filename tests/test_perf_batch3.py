"""Focused tests for Batch 3 server performance & scalability remediation."""

from __future__ import annotations

import asyncio
import base64
import importlib.util
import io
import json
import os
import time
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from unittest.mock import MagicMock, patch
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session as SyncSession

from campfire_server.db.models import User, UserIdentityKey
from campfire_server.db.session import create_engine_and_sessionmaker
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.webhooks import MAX_WEBHOOK_BODY_BYTES
from campfire_server.security.rate_limit import SlidingWindowRateLimiter, normalize_client_ip
from campfire_server.ws_hub import AppWsHub
from tests.test_security_batch1 import _FakeClock, _set_role, _sign_envelope
from tests.test_security_fixes import _b64, _build_env, _register

_SERVER_ROOT = Path(__file__).resolve().parents[1]


class _FakeWs:
    """Minimal WebSocket stub tracking received text frames and optional stall."""

    def __init__(self, *, stall_seconds: float = 0.0, fail: bool = False) -> None:
        self.stall_seconds = stall_seconds
        self.fail = fail
        self.frames: list[str] = []

    async def send_text(self, data: str) -> None:
        if self.stall_seconds > 0:
            await asyncio.sleep(self.stall_seconds)
        if self.fail:
            raise RuntimeError("broken pipe")
        self.frames.append(data)


async def test_ws_hub_broadcast_preserializes_once_and_evicts_stalled_socket() -> None:
    hub = AppWsHub(send_timeout_seconds=0.1)
    healthy_1 = _FakeWs()
    healthy_2 = _FakeWs()
    stalled = _FakeWs(stall_seconds=2.0)
    broken = _FakeWs(fail=True)

    u1, u2, u3, u4 = uuid4(), uuid4(), uuid4(), uuid4()
    hub.register(healthy_1, u1, uuid4(), "jti-1")  # type: ignore[arg-type]
    hub.register(healthy_2, u2, uuid4(), "jti-2")  # type: ignore[arg-type]
    hub.register(stalled, u3, uuid4(), "jti-3")  # type: ignore[arg-type]
    hub.register(broken, u4, uuid4(), "jti-4")  # type: ignore[arg-type]

    dumps_calls = 0
    real_dumps = json.dumps

    def _counting_dumps(*args: Any, **kwargs: Any) -> str:
        nonlocal dumps_calls
        dumps_calls += 1
        return real_dumps(*args, **kwargs)

    t0 = time.monotonic()
    with patch("campfire_server.ws_hub.json.dumps", side_effect=_counting_dumps):
        sent = await hub.broadcast_all("message_created", {"seq": 42})
    elapsed = time.monotonic() - t0

    assert dumps_calls == 1
    assert sent == 4  # non-blocking enqueue succeeds for all 4 before writer tasks run
    assert elapsed < 0.05

    # Yield so healthy and broken writers complete immediately, and stalled hits 0.1s timeout.
    await asyncio.sleep(0.2)

    assert len(healthy_1.frames) == 1
    assert len(healthy_2.frames) == 1
    assert healthy_1.frames[0] == healthy_2.frames[0]
    parsed = json.loads(healthy_1.frames[0])
    assert parsed["type"] == "message_created"
    assert parsed["payload"] == {"seq": 42}
    # Stalled and broken sockets must have been evicted; healthy sockets remain.
    assert hub.connection_count(u1) == 1
    assert hub.connection_count(u2) == 1
    assert hub.connection_count(u3) == 0
    assert hub.connection_count(u4) == 0
    await hub.disconnect_user(u1)
    await hub.disconnect_user(u2)


async def test_ws_hub_broadcast_channel_preserializes_once() -> None:
    hub = AppWsHub(send_timeout_seconds=0.1)
    ws1, ws2, ws3 = _FakeWs(), _FakeWs(), _FakeWs()
    u1, u2, u3 = uuid4(), uuid4(), uuid4()
    hub.register(ws1, u1, uuid4(), "jti-1")  # type: ignore[arg-type]
    hub.register(ws2, u2, uuid4(), "jti-2")  # type: ignore[arg-type]
    hub.register(ws3, u3, uuid4(), "jti-3")  # type: ignore[arg-type]

    dumps_calls = 0
    real_dumps = json.dumps

    def _counting_dumps(*args: Any, **kwargs: Any) -> str:
        nonlocal dumps_calls
        dumps_calls += 1
        return real_dumps(*args, **kwargs)

    with patch("campfire_server.ws_hub.json.dumps", side_effect=_counting_dumps):
        sent = await hub.broadcast_channel(
            uuid4(),
            {str(u1), str(u2)},
            "seat_updated",
            {"seat_id": "log_1"},
        )

    assert dumps_calls == 1
    assert sent == 2
    await asyncio.sleep(0.05)
    assert len(ws1.frames) == 1
    assert len(ws2.frames) == 1
    assert len(ws3.frames) == 0
    await hub.disconnect_user(u1)
    await hub.disconnect_user(u2)
    await hub.disconnect_user(u3)


def test_bulk_upload_cek_envelopes_and_validation() -> None:
    db, _settings, app = _build_env()
    with TestClient(app) as client:
        owner = _register(client, "owner_b3")
        _set_role(db, owner["user_id"], "owner")
        members = [_register(client, f"mem{i}_b3") for i in range(4)]
        outsider = _register(client, "outsider_b3")
        revoked = _register(client, "revoked_b3")

        # Mark revoked user's device revoked directly.
        with SyncSession(db.engine) as s:
            key = (
                s.query(UserIdentityKey)
                .filter(UserIdentityKey.device_id == revoked["device_id"])
                .one()
            )
            key.revoked_at = datetime.now(UTC)
            s.commit()

        # Create private channel with owner + 4 members.
        ch_resp = client.post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "priv-bulk",
                "type": "text",
                "is_private": True,
                "member_ids": [str(m["user_id"]) for m in members],
                "creator_device_id": str(owner["device_id"]),
            },
        )
        assert ch_resp.status_code == 201, ch_resp.text
        ch_id = UUID(ch_resp.json()["id"])

        cek = os.urandom(32)

        def _env_for(target: dict[str, Any]) -> dict[str, str]:
            return _sign_envelope(
                channel_id=ch_id,
                epoch=1,
                sender_device_id=owner["device_id"],
                sender_sig_priv=owner["sig_kp"].private_key,
                recipient_device_id=target["device_id"],
                recipient_kem_pub=target["kem_kp"].public_key,
                cek=cek,
            )

        # Duplicate recipient_device_id inside the same batch -> 422.
        dup_item = _env_for(members[0])
        r_dup_batch = client.post(
            f"/api/v1/channels/{ch_id}/envelopes",
            headers=owner["headers"],
            json={
                "epoch": 1,
                "sender_device_id": str(owner["device_id"]),
                "envelopes": [dup_item, dup_item],
            },
        )
        assert r_dup_batch.status_code == 422

        # Revoked recipient device -> 404.
        r_revoked = client.post(
            f"/api/v1/channels/{ch_id}/envelopes",
            headers=owner["headers"],
            json={
                "epoch": 1,
                "sender_device_id": str(owner["device_id"]),
                "envelopes": [_env_for(members[0]), _env_for(revoked)],
            },
        )
        assert r_revoked.status_code == 404

        # Non-member recipient in private channel -> 403.
        r_outsider = client.post(
            f"/api/v1/channels/{ch_id}/envelopes",
            headers=owner["headers"],
            json={
                "epoch": 1,
                "sender_device_id": str(owner["device_id"]),
                "envelopes": [_env_for(members[0]), _env_for(outsider)],
            },
        )
        assert r_outsider.status_code == 403

        # Invalid signature -> 400.
        bad_env = _env_for(members[1])
        bad_sig = bytearray(base64.b64decode(bad_env["sender_sig"]))
        bad_sig[0] ^= 0xFF
        bad_env["sender_sig"] = _b64(bytes(bad_sig))
        r_bad_sig = client.post(
            f"/api/v1/channels/{ch_id}/envelopes",
            headers=owner["headers"],
            json={
                "epoch": 1,
                "sender_device_id": str(owner["device_id"]),
                "envelopes": [_env_for(members[0]), bad_env],
            },
        )
        assert r_bad_sig.status_code == 400

        # Valid multi-recipient batch (owner + 4 members = 5 envelopes) -> 201.
        batch = [_env_for(owner), *(_env_for(m) for m in members)]
        r_ok = client.post(
            f"/api/v1/channels/{ch_id}/envelopes",
            headers=owner["headers"],
            json={
                "epoch": 1,
                "sender_device_id": str(owner["device_id"]),
                "envelopes": batch,
            },
        )
        assert r_ok.status_code == 201, r_ok.text
        assert r_ok.json()["stored_count"] == 5

        # Re-uploading an already-stored envelope -> 409.
        r_dup_stored = client.post(
            f"/api/v1/channels/{ch_id}/envelopes",
            headers=owner["headers"],
            json={
                "epoch": 1,
                "sender_device_id": str(owner["device_id"]),
                "envelopes": [_env_for(members[0])],
            },
        )
        assert r_dup_stored.status_code == 409


def test_webhook_rejects_oversized_body_with_413() -> None:
    _db, _settings, app = _build_env()
    oversized = b"x" * (MAX_WEBHOOK_BODY_BYTES + 1)
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/webhooks/livekit",
            content=oversized,
            headers={"Authorization": "Bearer dummy"},
        )
        assert resp.status_code == 413

        # Also test streaming without Content-Length header.
        def _chunked() -> Any:
            chunk = b"y" * 65536
            for _ in range(5):
                yield chunk

        resp_stream = client.post(
            "/api/v1/webhooks/livekit",
            content=_chunked(),
            headers={"Authorization": "Bearer dummy"},
        )
        assert resp_stream.status_code == 413


def test_rate_limiter_ipv6_slash64_and_cross_bucket_eviction() -> None:
    assert normalize_client_ip("2001:0db8:0001:0002::1") == "2001:db8:1:2::/64"
    assert normalize_client_ip("2001:db8:1:2:ffff:1111:2222:3333") == "2001:db8:1:2::/64"
    assert normalize_client_ip("2001:db8:1:3::1") == "2001:db8:1:3::/64"
    assert normalize_client_ip("::ffff:192.0.2.10") == "192.0.2.10"
    assert normalize_client_ip("198.51.100.7") == "198.51.100.7"
    assert normalize_client_ip("testclient") == "testclient"

    # Cross-bucket eviction: short-window call must NOT evict an active longer-window bucket.
    limiter = SlidingWindowRateLimiter(max_keys=2)
    fake_now = 100.0
    with patch("campfire_server.security.rate_limit.time.monotonic", side_effect=lambda: fake_now):
        limiter.check("long_bucket", limit=1, window_seconds=3600.0)
        limiter.check("short_bucket", limit=5, window_seconds=5.0)
        # Advance 10s: short_bucket is stale (10 > 5), long_bucket is STILL active (10 < 3600).
        fake_now = 110.0
        # Adding a 3rd key triggers _evict_stale; short_bucket must be evicted, long_bucket kept!
        limiter.check("new_short", limit=5, window_seconds=5.0)
        with pytest.raises(HTTPException) as exc_info:
            limiter.check("long_bucket", limit=1, window_seconds=3600.0)
        assert exc_info.value.status_code == 429

    # IPv6 addresses in the same /64 share a rate limit bucket.
    _db, _settings, app = _build_env()
    from campfire_server.security.rate_limit import check_rate_limit

    class _FakeClient:
        def __init__(self, host: str) -> None:
            self.host = host

    class _FakeReq:
        def __init__(self, host: str) -> None:
            self.app = app
            self.client = _FakeClient(host)

    check_rate_limit(_FakeReq("2001:db8:abcd:0001::1"), "ipv6_test", limit=2, window_seconds=60)  # type: ignore[arg-type]
    check_rate_limit(_FakeReq("2001:db8:abcd:0001::99"), "ipv6_test", limit=2, window_seconds=60)  # type: ignore[arg-type]
    with pytest.raises(HTTPException) as exc_info:
        check_rate_limit(
            _FakeReq("2001:db8:abcd:0001:dead:beef::5"),  # type: ignore[arg-type]
            "ipv6_test",
            limit=2,
            window_seconds=60,
        )
    assert exc_info.value.status_code == 429
    # A different /64 gets its own bucket.
    check_rate_limit(_FakeReq("2001:db8:abcd:0002::1"), "ipv6_test", limit=2, window_seconds=60)  # type: ignore[arg-type]


async def test_room_finished_prunes_empty_room_and_preserves_kick_exclusions() -> None:
    clock = _FakeClock(start=500.0)
    mgr = RoomStateManager(clock=clock)

    ch_empty = uuid4()
    u1 = uuid4()
    await mgr.mark_joined(ch_empty, u1, {"display_name": "Alice"})
    assert str(ch_empty) in mgr._rooms
    assert str(ch_empty) in mgr._locks
    await mgr.mark_room_finished(ch_empty)
    assert str(ch_empty) not in mgr._rooms
    assert str(ch_empty) not in mgr._locks

    ch_kicked = uuid4()
    kicked_user = uuid4()
    await mgr.mark_joined(ch_kicked, u1, {"display_name": "Alice"})
    await mgr.record_kick_exclusion(ch_kicked, kicked_user, ttl_s=60.0)
    await mgr.mark_room_finished(ch_kicked)
    assert str(ch_kicked) in mgr._rooms
    assert mgr.is_kicked_excluded(ch_kicked, kicked_user) is True
    assert mgr.occupancy_count(ch_kicked) == 0

    # After exclusion TTL expires, room_finished prunes both _rooms and _locks.
    clock.advance(61.0)
    await mgr.mark_room_finished(ch_kicked)
    assert str(ch_kicked) not in mgr._rooms
    assert str(ch_kicked) not in mgr._locks


def test_create_channel_rejects_unknown_or_banned_member_ids() -> None:
    db, _settings, app = _build_env()
    with TestClient(app) as client:
        owner = _register(client, "owner_chval")
        _set_role(db, owner["user_id"], "owner")
        banned_user = _register(client, "banned_chval")
        with SyncSession(db.engine) as s:
            u = s.get(User, banned_user["user_id"])
            assert u is not None
            u.is_banned = True
            u.status = "banned"
            s.commit()

        r_unknown = client.post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "bad-unknown",
                "type": "text",
                "is_private": True,
                "member_ids": [str(uuid4())],
            },
        )
        assert r_unknown.status_code == 400

        r_banned = client.post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "bad-banned",
                "type": "text",
                "is_private": True,
                "member_ids": [str(banned_user["user_id"])],
            },
        )
        assert r_banned.status_code == 400


def test_migration_0003_offline_postgres_sql_and_sqlite_roundtrip(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    # 1. Offline PostgreSQL SQL generation for upgrade & downgrade.
    cfg = Config(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", "postgresql+psycopg://u:p@localhost/db")

    buf_up = io.StringIO()
    cfg.stdout = buf_up
    command.upgrade(cfg, "0002_phase1_security_hardening:0003_phase1_perf_indexes", sql=True)
    sql_up = buf_up.getvalue() or capsys.readouterr().out
    assert "ix_channel_members_user_id" in sql_up
    assert "ix_messages_channel_active_created_id_desc" in sql_up
    assert "deleted_at IS NULL" in sql_up
    assert "ix_sessions_expires_at" in sql_up

    buf_down = io.StringIO()
    cfg.stdout = buf_down
    command.downgrade(cfg, "0003_phase1_perf_indexes:0002_phase1_security_hardening", sql=True)
    sql_down = buf_down.getvalue() or capsys.readouterr().out
    assert "DROP INDEX ix_sessions_expires_at" in sql_down
    assert "DROP INDEX ix_messages_channel_active_created_id_desc" in sql_down
    assert "DROP INDEX ix_channel_members_user_id" in sql_down

    # 2. Online SQLite upgrade/downgrade roundtrip directly on the migration module.
    mig_path = _SERVER_ROOT / "alembic" / "versions" / "0003_phase1_perf_indexes.py"
    spec = importlib.util.spec_from_file_location("mig_0003", mig_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)

    engine = create_engine(f"sqlite:///{tmp_path / 'mig0003.db'}")
    with engine.begin() as conn:
        conn.exec_driver_sql("CREATE TABLE channel_members (channel_id TEXT, user_id TEXT)")
        conn.exec_driver_sql(
            "CREATE TABLE messages (id TEXT, channel_id TEXT, created_at TEXT, deleted_at TEXT)"
        )
        conn.exec_driver_sql("CREATE TABLE sessions (id TEXT, expires_at TEXT)")
        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mod.upgrade()

        insp = inspect(conn)
        assert any(
            i["name"] == "ix_channel_members_user_id"
            for i in insp.get_indexes("channel_members")
        )
        assert any(
            i["name"] == "ix_messages_channel_active_created_id_desc"
            for i in insp.get_indexes("messages")
        )
        assert any(i["name"] == "ix_sessions_expires_at" for i in insp.get_indexes("sessions"))

        ctx = MigrationContext.configure(conn)
        with Operations.context(ctx):
            mod.downgrade()

        insp = inspect(conn)
        assert not any(
            i["name"] == "ix_channel_members_user_id" for i in insp.get_indexes("channel_members")
        )
        assert not any(
            i["name"] == "ix_messages_channel_active_created_id_desc"
            for i in insp.get_indexes("messages")
        )
        assert not any(i["name"] == "ix_sessions_expires_at" for i in insp.get_indexes("sessions"))
    engine.dispose()


def test_db_engine_pool_options_postgres_vs_sqlite() -> None:
    pg_engine, _ = create_engine_and_sessionmaker("postgresql+psycopg://u:p@localhost:5432/db")
    try:
        assert pg_engine.pool._recycle == 1800  # type: ignore[attr-defined]
        assert pg_engine.pool._timeout == 30  # type: ignore[attr-defined]
    finally:
        asyncio.run(pg_engine.dispose())

    mock_engine = MagicMock()
    with patch(
        "campfire_server.db.session.create_async_engine", return_value=mock_engine
    ) as create_mock:
        create_engine_and_sessionmaker("sqlite+aiosqlite:///:memory:")
        _, kwargs = create_mock.call_args
        assert "pool_recycle" not in kwargs
        assert "pool_timeout" not in kwargs

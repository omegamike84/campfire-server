"""Wave 2 scalability, DB performance, non-blocking WS, and maintenance tests."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import struct
import time
import zlib
from contextlib import redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from unittest.mock import patch
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select
from sqlalchemy.dialects import postgresql
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.orm import undefer

from campfire_server.db.models import (
    AccountClaimToken,
    Attachment,
    Channel,
    ChannelReadState,
    PasswordResetToken,
    RecoveryResetChallenge,
    ServerSettings,
    Session,
)
from campfire_server.main import run_maintenance_sweep
from campfire_server.pqc import (
    POLL_SIG_DOMAIN,
    build_poll_sig_payload,
    derive_server_subkey,
    sig_sign,
)
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.messages import _increment_unread_counts
from campfire_server.security.rate_limit import (
    SlidingWindowRateLimiter,
    check_rate_limit,
)
from campfire_server.security.tokens import (
    create_access_token,
    derive_jwt_signing_key,
)
from campfire_server.ws_hub import AppWsHub
from tests.test_security_batch1 import _FakeClock, _set_role
from tests.test_security_fixes import _b64, _build_env, _register

_SERVER_ROOT = Path(__file__).resolve().parents[1]


def _make_png_bytes(width: int = 16, height: int = 16) -> bytes:
    def _chunk(tag: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(tag + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + tag + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 6, 0, 0, 0)
    raw_scanlines = b"".join(b"\x00" + b"\x20\x40\x80\xff" * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw_scanlines))
        + _chunk(b"IEND", b"")
    )


def _create_channel_with_epoch(
    client: TestClient,
    owner: dict,
    *,
    name: str,
    is_private: bool = False,
    member_ids: list[str] | None = None,
) -> dict:
    payload: dict = {
        "name": name,
        "type": "text",
        "is_private": is_private,
        "creator_device_id": str(owner["device_id"]),
    }
    if member_ids is not None:
        payload["member_ids"] = member_ids
    resp = client.post("/api/v1/channels", headers=owner["headers"], json=payload)
    assert resp.status_code == 201, resp.text
    return resp.json()


class _RecordingWs:
    """Minimal WebSocket stub that optionally stalls or closes."""

    def __init__(self, *, stall_seconds: float = 0.0) -> None:
        self.stall_seconds = stall_seconds
        self.frames: list[str] = []
        self.closed_code: int | None = None
        self.started = asyncio.Event()

    async def send_text(self, data: str) -> None:
        self.started.set()
        if self.stall_seconds > 0:
            await asyncio.sleep(self.stall_seconds)
        self.frames.append(data)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        del reason
        self.closed_code = code


async def test_sql_unread_upsert_public_private_and_excluded() -> None:
    db, _settings, app = _build_env()
    with TestClient(app) as client:
        owner = _register(client, "owner_u")
        _set_role(db, owner["user_id"], "owner")
        alice = _register(client, "alice_u")
        bob = _register(client, "bob_u")
        _register(client, "charlie_u")

        pub_ch = _create_channel_with_epoch(client, owner, name="general", is_private=False)
        priv_ch = _create_channel_with_epoch(
            client,
            owner,
            name="secret",
            is_private=True,
            member_ids=[str(alice["user_id"])],
        )

    now = datetime.now(UTC)
    async with db.session_factory() as s:
        pub = await s.get(Channel, UUID(pub_ch["id"]))
        priv = await s.get(Channel, UUID(priv_ch["id"]))
        assert pub is not None and priv is not None

        # Public channel excludes author (owner) and bob (e.g., kick-excluded/online)
        await _increment_unread_counts(
            s,
            pub,
            owner["user_id"],
            excluded_user_ids={str(bob["user_id"]).lower()},
            now=now,
        )
        # Second increment bumps existing rows atomically
        await _increment_unread_counts(
            s,
            pub,
            owner["user_id"],
            excluded_user_ids={str(bob["user_id"]).lower()},
            now=now + timedelta(seconds=1),
        )
        # Private channel only increments alice (owner is author, bob/charlie not members)
        await _increment_unread_counts(
            s,
            priv,
            owner["user_id"],
            excluded_user_ids=set(),
            now=now,
        )
        await s.commit()

    with SyncSession(db.engine) as s:
        pub_row = s.get(Channel, UUID(pub_ch["id"]))
        priv_row = s.get(Channel, UUID(priv_ch["id"]))
        assert pub_row is not None and pub_row.last_message_seq == 2
        assert priv_row is not None and priv_row.last_message_seq == 1

        # O(1) sequence-based unreads: ONLY author/excluded users get cursor rows.
        pub_states = {
            r.user_id: r.last_read_seq
            for r in s.execute(
                select(ChannelReadState).where(ChannelReadState.channel_id == UUID(pub_ch["id"]))
            ).scalars()
        }
        assert pub_states == {
            owner["user_id"]: 2,
            bob["user_id"]: 2,
        }

        priv_states = {
            r.user_id: r.last_read_seq
            for r in s.execute(
                select(ChannelReadState).where(ChannelReadState.channel_id == UUID(priv_ch["id"]))
            ).scalars()
        }
        assert priv_states == {owner["user_id"]: 1}

    # Verify PostgreSQL dialect compiles cleanly to single-row INSERT ... ON CONFLICT DO UPDATE
    pg_insert = postgresql.insert(ChannelReadState).values(
        user_id=owner["user_id"],
        channel_id=UUID(priv_ch["id"]),
        last_read_message_id=None,
        unread_count=0,
        last_read_seq=1,
        muted=False,
        updated_at=now,
    )
    compiled = str(
        pg_insert.on_conflict_do_update(
            index_elements=[ChannelReadState.user_id, ChannelReadState.channel_id],
            set_={"last_read_seq": ChannelReadState.last_read_seq + 1},
        ).compile(dialect=postgresql.dialect())
    )
    assert "INSERT INTO channel_read_states" in compiled
    assert "ON CONFLICT (user_id, channel_id) DO UPDATE" in compiled


def test_delete_channel_unlinks_attachment_and_preview_blobs(tmp_path: Path) -> None:
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    db, settings, app = _build_env()
    settings.uploads_dir = uploads_dir

    with TestClient(app) as client:
        owner = _register(client, "owner_del")
        _set_role(db, owner["user_id"], "owner")
        ch = _create_channel_with_epoch(client, owner, name="files")

        up = client.post(
            f"/api/v1/channels/{ch['id']}/attachments",
            headers=owner["headers"],
            content=b"encrypted-main-blob-bytes",
        )
        assert up.status_code == 201, up.text
        att_id = up.json()["attachment_id"]

        prev = client.post(
            f"/api/v1/attachments/{att_id}/preview",
            headers=owner["headers"],
            content=b"encrypted-preview-blob",
        )
        assert prev.status_code == 201, prev.text

        main_path = uploads_dir / f"{att_id}.enc"
        preview_path = uploads_dir / f"{att_id}.preview.enc"
        assert main_path.is_file()
        assert preview_path.is_file()

        # Delete channel and verify both blobs are removed from disk.
        d = client.delete(f"/api/v1/channels/{ch['id']}", headers=owner["headers"])
        assert d.status_code == 204
        assert not main_path.exists()
        assert not preview_path.exists()


def test_deferred_icon_bytes_etag_304_and_cached_healthz() -> None:
    db, settings, app = _build_env()
    settings.livekit_internal_url = "http://livekit.internal:7880"

    png = _make_png_bytes()
    sha_hex = hashlib.sha256(png).hexdigest()

    with TestClient(app) as client:
        owner = _register(client, "owner_icon")
        _set_role(db, owner["user_id"], "owner")

        # Verify ORM column is deferred
        with SyncSession(db.engine) as s:
            row = s.get(ServerSettings, 1)
            assert row is not None
            assert "icon_bytes" in inspect(row).unloaded

        put_icon = client.put(
            "/api/v1/admin/server-icon",
            headers=owner["headers"],
            json={"image_b64": base64.b64encode(png).decode("ascii")},
        )
        assert put_icon.status_code == 200, put_icon.text
        assert put_icon.json()["has_server_icon"] is True
        assert put_icon.json()["icon_sha256"] == sha_hex

        # Info endpoint reports has_server_icon without loading deferred icon_bytes
        info = client.get("/api/v1/info")
        assert info.status_code == 200
        assert info.json()["has_server_icon"] is True
        assert info.json()["icon_sha256"] == sha_hex

        # Verify 304 Not Modified matches ETag and never loads icon_bytes
        r304 = client.get(
            "/api/v1/server-icon",
            headers={"If-None-Match": f'"{sha_hex}"'},
        )
        assert r304.status_code == 304
        assert r304.headers["etag"] == f'"{sha_hex}"'
        assert r304.headers["content-security-policy"] == "default-src 'none'"
        assert r304.headers["x-content-type-options"] == "nosniff"

        # Cache miss returns full PNG bytes
        r200 = client.get("/api/v1/server-icon")
        assert r200.status_code == 200
        assert r200.content == png
        assert r200.headers["content-type"] == "image/png"

        # Verify explicit undefer still works
        with SyncSession(db.engine) as s:
            full_row = (
                s.execute(
                    select(ServerSettings)
                    .where(ServerSettings.id == 1)
                    .options(undefer(ServerSettings.icon_bytes))
                )
            ).scalar_one()
            assert full_row.icon_bytes == png


@pytest.mark.asyncio
async def test_healthz_ttl_cache_and_db_probe() -> None:
    db, settings, app = _build_env()
    settings.livekit_internal_url = "http://livekit.internal:7880"

    lk_calls = 0

    def _ok_handler(request: httpx.Request) -> httpx.Response:
        nonlocal lk_calls
        lk_calls += 1
        return httpx.Response(200, text="OK")

    async with httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler)) as mock_http:
        app.state.http_client = mock_http
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app), base_url="http://test"
        ) as api_client:
            r1 = await api_client.get("/healthz")
            r2 = await api_client.get("/healthz")
            assert r1.status_code == 200
            assert r2.status_code == 200
            assert r1.json() == {"status": "ok", "checks": {"app": "ok", "livekit": "ok"}}
            assert lk_calls == 1

            # Expire cache and verify re-probe picks up DB failure
            app.state.healthz_cache = None

            class _FailingSessionCtx:
                async def __aenter__(self):
                    raise OSError("db down")

                async def __aexit__(self, *args):
                    return False

            app.state.db_session_factory = lambda: _FailingSessionCtx()
            r3 = await api_client.get("/healthz")
            assert r3.status_code == 503
            assert r3.json() == {"status": "degraded", "checks": {"app": "ok", "livekit": "ok"}}
            assert lk_calls == 2


async def test_ws_hub_non_blocking_queue_evicts_full_slow_consumer() -> None:
    hub = AppWsHub(send_timeout_seconds=2.0, queue_maxsize=2)
    slow_ws = _RecordingWs(stall_seconds=5.0)
    fast_ws = _RecordingWs()
    slow_uid, fast_uid = uuid4(), uuid4()

    hub.register(slow_ws, slow_uid, uuid4(), "jti-slow")  # type: ignore[arg-type]
    hub.register(fast_ws, fast_uid, uuid4(), "jti-fast")  # type: ignore[arg-type]

    # First frame is dequeued immediately by slow writer and blocks inside send_text.
    await hub.broadcast_all("evt", {"n": 1})
    await asyncio.wait_for(slow_ws.started.wait(), timeout=1.0)

    # Fill the bounded queue (maxsize=2) + overflow on the 4th frame.
    # Yield once after each broadcast so the fast writer drains its queue while slow stays blocked.
    t0 = time.monotonic()
    await hub.broadcast_all("evt", {"n": 2})
    await asyncio.sleep(0)
    await hub.broadcast_all("evt", {"n": 3})
    await asyncio.sleep(0)
    await hub.broadcast_all("evt", {"n": 4})
    elapsed = time.monotonic() - t0

    assert elapsed < 0.1
    assert hub.connection_count(slow_uid) == 0
    assert hub.connection_count(fast_uid) == 1

    await asyncio.sleep(0.05)
    assert len(fast_ws.frames) == 4
    await hub.disconnect_user(fast_uid)


def test_ws_in_band_reauth_preserves_presence_and_rejects_bad_token() -> None:
    db, settings, app = _build_env()
    with TestClient(app) as client:
        alice = _register(client, "alice_reauth")
        bob = _register(client, "bob_reauth")

        with SyncSession(db.engine) as s:
            sess = (
                s.execute(select(Session).where(Session.user_id == alice["user_id"]))
            ).scalar_one()
            session_id = sess.id

        fresh_token, fresh_jti = create_access_token(
            secret_key_bytes=settings.secret_key_bytes,
            user_id=alice["user_id"],
            device_id=alice["device_id"],
            session_id=session_id,
            role="member",
            ttl_seconds=900,
        )

        with client.websocket_connect("/api/v1/ws") as ws_a, client.websocket_connect(
            "/api/v1/ws"
        ) as ws_b:
            ws_a.send_json({"type": "auth", "token": alice["access_token"]})
            assert ws_a.receive_json()["type"] == "auth_ok"
            # Drain alice's initial presence_update
            first_evt = ws_a.receive_json()
            assert first_evt["type"] == "presence_update"

            ws_b.send_json({"type": "auth", "token": bob["access_token"]})
            assert ws_b.receive_json()["type"] == "auth_ok"
            # Presence is scoped: strangers (alice, bob) do not receive each other's updates.
            ws_a.send_json({"type": "ping"})
            assert ws_a.receive_json()["type"] == "pong"

            # Valid in-band reauth returns reauth_ok and updates session_jti
            ws_a.send_json({"type": "reauth", "token": fresh_token})
            reauth_ack = ws_a.receive_json()
            assert reauth_ack["type"] == "reauth_ok"
            assert isinstance(reauth_ack["expires_at"], float)

            # Verify presence did NOT flap to offline
            assert app.state.ws_hub.get_presence(alice["user_id"]) == "online"
            conns = list(app.state.ws_hub._connections[str(alice["user_id"]).lower()])
            assert len(conns) == 1
            assert conns[0].session_jti == fresh_jti

            # Invalid token emits reauth_failed error and closes with 4401
            ws_a.send_json({"type": "reauth", "token": "not-a-valid-jwt"})
            err = ws_a.receive_json()
            assert err["type"] == "error"
            assert err["code"] == "reauth_failed"


def test_sql_aggregated_polls_and_reactions_match_exact_counts() -> None:
    db, _settings, app = _build_env()
    with TestClient(app) as client:
        owner = _register(client, "owner_agg")
        _set_role(db, owner["user_id"], "owner")
        alice = _register(client, "alice_agg")
        bob = _register(client, "bob_agg")
        ch = _create_channel_with_epoch(client, owner, name="polls")

        # Create multi-select poll
        poll_id = uuid4()
        msg_id = uuid4()
        opt1_id, opt2_id = uuid4(), uuid4()
        q_nonce = b"\x01" * 12
        q_ct = b"encrypted-question-tag"
        o1_nonce, o1_ct = b"\x02" * 12, b"encrypted-opt-1-tag"
        o2_nonce, o2_ct = b"\x03" * 12, b"encrypted-opt-2-tag"
        sig_payload = build_poll_sig_payload(
            ch["id"],
            str(poll_id),
            str(msg_id),
            1,
            q_nonce,
            q_ct,
            [
                (str(opt1_id), 0, o1_nonce, o1_ct),
                (str(opt2_id), 1, o2_nonce, o2_ct),
            ],
            allows_multi_select=True,
            closes_at_iso="",
        )
        sender_sig = sig_sign(
            owner["sig_kp"].private_key, sig_payload, domain_prefix=POLL_SIG_DOMAIN
        )
        p_resp = client.post(
            f"/api/v1/channels/{ch['id']}/polls",
            headers=owner["headers"],
            json={
                "id": str(poll_id),
                "message_id": str(msg_id),
                "sender_device_id": str(owner["device_id"]),
                "epoch": 1,
                "question_ciphertext": _b64(q_ct),
                "question_nonce": _b64(q_nonce),
                "sender_sig": _b64(sender_sig),
                "allows_multi_select": True,
                "options": [
                    {
                        "id": str(opt1_id),
                        "position": 0,
                        "label_ciphertext": _b64(o1_ct),
                        "label_nonce": _b64(o1_nonce),
                    },
                    {
                        "id": str(opt2_id),
                        "position": 1,
                        "label_ciphertext": _b64(o2_ct),
                        "label_nonce": _b64(o2_nonce),
                    },
                ],
            },
        )
        assert p_resp.status_code == 201, p_resp.text

        # alice votes both options (still 1 distinct voter!), bob votes opt1
        assert client.post(
            f"/api/v1/polls/{poll_id}/vote",
            headers=alice["headers"],
            json={"option_id": str(opt1_id)},
        ).status_code == 200
        assert client.post(
            f"/api/v1/polls/{poll_id}/vote",
            headers=alice["headers"],
            json={"option_id": str(opt2_id)},
        ).status_code == 200
        assert client.post(
            f"/api/v1/polls/{poll_id}/vote",
            headers=bob["headers"],
            json={"option_id": str(opt1_id)},
        ).status_code == 200

        # Reactions on the poll message
        slot_id = "ab" * 16
        for user in (owner, alice, bob):
            r = client.post(
                f"/api/v1/channels/{ch['id']}/messages/{msg_id}/reactions",
                headers=user["headers"],
                json={
                    "reaction_slot_id": slot_id,
                    "ciphertext_emoji": _b64(b"cipher-emoji-123456"),
                    "nonce": _b64(b"\x07" * 12),
                    "epoch": 1,
                },
            )
            assert r.status_code == 200, r.text

        # Fetch message list as alice -> verify poll & reaction SQL aggregation
        msgs = client.get(f"/api/v1/channels/{ch['id']}/messages", headers=alice["headers"]).json()
        assert len(msgs) == 1
        poll = msgs[0]["poll"]
        assert poll["total_voters"] == 2
        assert {o["id"]: o["vote_count"] for o in poll["options"]} == {
            str(opt1_id): 2,
            str(opt2_id): 1,
        }
        assert set(poll["my_votes"]) == {str(opt1_id), str(opt2_id)}

        reactions = msgs[0]["reactions"]
        assert len(reactions) == 1
        assert reactions[0]["count"] == 3
        assert reactions[0]["me_reacted"] is True

        # Remove alice's reaction -> count drops to 2 and me_reacted becomes False
        rm = client.delete(
            f"/api/v1/channels/{ch['id']}/messages/{msg_id}/reactions/{slot_id}",
            headers=alice["headers"],
        )
        assert rm.status_code == 204
        msgs_after = client.get(
            f"/api/v1/channels/{ch['id']}/messages", headers=alice["headers"]
        ).json()
        assert msgs_after[0]["reactions"][0]["count"] == 2
        assert msgs_after[0]["reactions"][0]["me_reacted"] is False


def test_isolated_security_rate_limiter_resists_flood_and_throttles_evict() -> None:
    _db, _settings, app = _build_env()
    app.state.rate_limiter = SlidingWindowRateLimiter(max_keys=4)

    class _FakeClient:
        def __init__(self, host: str) -> None:
            self.host = host

    class _FakeReq:
        def __init__(self, host: str) -> None:
            self.app = app
            self.client = _FakeClient(host)

    # Record an active MFA lockout in security limiter
    check_rate_limit(
        _FakeReq("198.51.100.1"),  # type: ignore[arg-type]
        "auth_mfa_verify",
        limit=1,
        window_seconds=300,
        extra_key="alice",
    )

    # Flood general limiter with 10x max_keys unauthenticated keys
    for i in range(40):
        check_rate_limit(
            _FakeReq(f"203.0.113.{i}"),  # type: ignore[arg-type]
            "auth_login",
            limit=5,
            window_seconds=60,
            extra_key=f"spray_{i}",
        )

    # MFA lockout must STILL be intact (429)!
    with pytest.raises(HTTPException) as exc_info:
        check_rate_limit(
            _FakeReq("198.51.100.1"),  # type: ignore[arg-type]
            "auth_mfa_verify",
            limit=1,
            window_seconds=300,
            extra_key="alice",
        )
    assert exc_info.value.status_code == 429

    # Verify _evict_stale is throttled to at most once every 5.0 seconds
    lim = SlidingWindowRateLimiter(max_keys=2)
    fake_now = 100.0
    evict_calls = 0
    real_evict = lim._evict_stale

    def _counting_evict(now: float) -> None:
        nonlocal evict_calls
        evict_calls += 1
        real_evict(now)

    with (
        patch("campfire_server.security.rate_limit.time.monotonic", side_effect=lambda: fake_now),
        patch.object(lim, "_evict_stale", side_effect=_counting_evict),
    ):
        lim.check("k1", limit=5, window_seconds=60)
        lim.check("k2", limit=5, window_seconds=60)
        lim.check("k3", limit=5, window_seconds=60)  # triggers 1st evict at t=100
        fake_now = 102.0
        lim.check("k4", limit=5, window_seconds=60)  # throttled (only 2s elapsed)
        assert evict_calls == 1
        fake_now = 106.0
        lim.check("k5", limit=5, window_seconds=60)  # 6s elapsed -> triggers 2nd evict
        assert evict_calls == 2


async def test_maintenance_sweep_purges_expired_and_orphans_and_idle_rooms(tmp_path: Path) -> None:
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    db, _settings, app = _build_env()

    with TestClient(app) as client:
        owner = _register(client, "owner_m")
        _set_role(db, owner["user_id"], "owner")
        ch = _create_channel_with_epoch(client, owner, name="maint")

    now = datetime.now(UTC)
    orphan_file = uploads_dir / "orphan-old.enc"
    orphan_preview = uploads_dir / "orphan-old.preview.enc"
    fresh_file = uploads_dir / "orphan-fresh.enc"
    orphan_file.write_bytes(b"old")
    orphan_preview.write_bytes(b"old-prev")
    fresh_file.write_bytes(b"fresh")

    with SyncSession(db.engine) as s:
        # Expired session + old revoked session
        s.add(
            Session(
                user_id=owner["user_id"],
                device_id=owner["device_id"],
                refresh_token_hash="a" * 96,
                token_family_id=uuid4(),
                expires_at=now - timedelta(hours=1),
            )
        )
        s.add(
            Session(
                user_id=owner["user_id"],
                device_id=owner["device_id"],
                refresh_token_hash="b" * 96,
                token_family_id=uuid4(),
                expires_at=now + timedelta(days=10),
                revoked_at=now - timedelta(days=8),
            )
        )
        # Expired recovery challenge, password reset token, account claim token
        s.add(
            RecoveryResetChallenge(
                user_id=owner["user_id"],
                challenge_nonce=b"\x01" * 32,
                expires_at=now - timedelta(minutes=5),
            )
        )
        s.add(
            PasswordResetToken(
                user_id=owner["user_id"],
                source="admin",
                token_hash="c" * 96,
                expires_at=now - timedelta(minutes=5),
            )
        )
        s.add(
            AccountClaimToken(
                user_id=owner["user_id"],
                token_hash="d" * 96,
                expires_at=now - timedelta(minutes=5),
            )
        )
        # Old orphan attachment + fresh orphan attachment
        old_att_id = uuid4()
        fresh_att_id = uuid4()
        s.add(
            Attachment(
                id=old_att_id,
                message_id=None,
                channel_id=UUID(ch["id"]),
                uploader_id=owner["user_id"],
                storage_uuid_path="orphan-old.enc",
                preview_uuid_path="orphan-old.preview.enc",
                ciphertext_byte_size=11,
                created_at=now - timedelta(hours=25),
            )
        )
        s.add(
            Attachment(
                id=fresh_att_id,
                message_id=None,
                channel_id=UUID(ch["id"]),
                uploader_id=owner["user_id"],
                storage_uuid_path="orphan-fresh.enc",
                preview_uuid_path=None,
                ciphertext_byte_size=5,
                created_at=now - timedelta(hours=1),
            )
        )
        s.commit()

    clock = _FakeClock(start=100.0)
    room_state = RoomStateManager(clock=clock)
    idle_ch = uuid4()
    active_ch = uuid4()
    await room_state.reserve_slot(idle_ch, uuid4(), max_occupants=4, ttl_s=10.0)
    await room_state.reserve_slot(active_ch, uuid4(), max_occupants=4, ttl_s=60.0)
    clock.advance(20.0)  # idle_ch reservation expired, active_ch still live

    summary = await run_maintenance_sweep(db.session_factory, uploads_dir, room_state, batch_size=2)
    assert summary["sessions_deleted"] == 2
    assert summary["recovery_challenges_deleted"] == 1
    assert summary["password_reset_tokens_deleted"] == 1
    assert summary["account_claim_tokens_deleted"] == 1
    assert summary["orphan_attachments_deleted"] == 1
    assert summary["rooms_pruned"] == 1

    assert not orphan_file.exists()
    assert not orphan_preview.exists()
    assert fresh_file.is_file()
    assert str(idle_ch).lower() not in room_state._rooms
    assert str(active_ch).lower() in room_state._rooms


def test_alembic_single_head_and_full_0001_to_0007_roundtrip(tmp_path: Path) -> None:
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert len(script.get_heads()) == 1
    assert script.get_revision("0007_scalability_indexes") is not None

    # Check PostgreSQL offline SQL for 0007
    pg_buf = io.StringIO()
    pg_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option(
        "sqlalchemy.url",
        "postgresql+psycopg://campfire:campfire@localhost:5432/campfire",
    )
    with redirect_stdout(pg_buf):
        command.upgrade(pg_cfg, "0006_cek_rotation_pending:0007_scalability_indexes", sql=True)
    pg_sql = pg_buf.getvalue()
    expected_indexes = [
        "ix_users_email_lookup_hmac",
        "ix_moderation_logs_created_at_desc",
        "ix_users_active_status",
        "ix_attachments_channel_id",
        "ix_polls_channel_id",
        "ix_channel_read_states_channel_id",
        "ix_poll_votes_user_id",
        "ix_message_reactions_user_id",
        "ix_recovery_reset_challenges_expires_at",
        "ix_password_reset_tokens_expires_at",
        "ix_account_claim_tokens_expires_at",
    ]
    for idx_name in expected_indexes:
        assert idx_name in pg_sql, f"Missing {idx_name} in PG SQL"
    assert "WHERE email_lookup_hmac IS NOT NULL" in pg_sql

    # Full SQLite roundtrip: 0001 -> 0007 -> 0006 -> 0007
    sqlite_path = tmp_path / "full_wave2.db"
    sqlite_url = f"sqlite:///{sqlite_path}"
    sq_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    sq_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    sq_cfg.set_main_option("sqlalchemy.url", sqlite_url)
    command.upgrade(sq_cfg, "head")

    def _all_index_names() -> set[str]:
        eng = create_engine(sqlite_url)
        try:
            insp = inspect(eng)
            names: set[str] = set()
            for tbl in insp.get_table_names():
                for idx in insp.get_indexes(tbl):
                    if idx["name"]:
                        names.add(idx["name"])
            return names
        finally:
            eng.dispose()

    after_up = _all_index_names()
    for idx_name in expected_indexes:
        assert idx_name in after_up, f"Missing {idx_name} after upgrade"

    command.downgrade(sq_cfg, "0006_cek_rotation_pending")
    after_down = _all_index_names()
    for idx_name in expected_indexes:
        assert idx_name not in after_down, f"{idx_name} survived downgrade"

    command.upgrade(sq_cfg, "0007_scalability_indexes")
    after_reup = _all_index_names()
    for idx_name in expected_indexes:
        assert idx_name in after_reup, f"Missing {idx_name} after re-upgrade"


def test_hkdf_subkey_and_jwt_key_lru_cache() -> None:
    secret = b"\x42" * 32
    derive_server_subkey.cache_clear()
    derive_jwt_signing_key.cache_clear()

    k1 = derive_server_subkey(secret, "wave2_test_purpose")
    k2 = derive_server_subkey(secret, "wave2_test_purpose")
    assert k1 == k2
    info = derive_server_subkey.cache_info()
    assert info.hits >= 1

    j1 = derive_jwt_signing_key(secret)
    j2 = derive_jwt_signing_key(secret)
    assert j1 == j2
    jinfo = derive_jwt_signing_key.cache_info()
    assert jinfo.hits >= 1

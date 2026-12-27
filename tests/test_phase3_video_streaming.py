"""Phase 3 Wave 1 tests: video channels, authoritative streaming, surfaces & cleanup."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import timedelta
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from livekit import api as livekit_api
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    Channel,
    ServerSettings,
    User,
)
from campfire_server.db.bootstrap import (
    DEFAULT_CAMPFIRE_CHANNEL_NAME,
    DEFAULT_TEXT_CHANNEL_NAME,
    DEFAULT_VIDEO_CHANNEL_NAME,
    ensure_server_initialized,
    ensure_server_initialized_sync,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import (
    LiveKitService,
    RoomManifestRegistry,
    RoomStateManager,
)
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.ws_hub import AppWsHub

TEST_LK_KEY = "campfire-phase3-lk-key"
TEST_LK_SECRET = "campfire-phase3-livekit-secret-not-placeholder-32ch"


class _AsyncSessionAdapter:
    def __init__(self, sync_session: SyncSession) -> None:
        self._s = sync_session

    def add(self, instance: object) -> None:
        self._s.add(instance)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.execute(statement, *args, **kwargs)

    async def get(self, entity: Any, ident: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.get(entity, ident, *args, **kwargs)

    async def flush(self) -> None:
        self._s.flush()

    async def commit(self) -> None:
        self._s.commit()

    async def rollback(self) -> None:
        self._s.rollback()

    async def refresh(self, instance: object) -> None:
        self._s.refresh(instance)

    async def delete(self, instance: object) -> None:
        self._s.delete(instance)

    async def close(self) -> None:
        self._s.close()


class _SqliteTestDb:
    def __init__(self) -> None:
        self.engine: Engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        @event.listens_for(self.engine, "connect")
        def _enable_fks(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        Base.metadata.create_all(self.engine)

    @asynccontextmanager
    async def session_factory(self):
        raw = SyncSession(self.engine, expire_on_commit=False)
        adapter = _AsyncSessionAdapter(raw)
        try:
            yield adapter
        finally:
            await adapter.close()

    def dispose(self) -> None:
        self.engine.dispose()


class FakeLiveKitService(LiveKitService):
    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self.attribute_updates: list[tuple[str, str, dict[str, str]]] = []
        self.removed_participants: list[tuple[str, str]] = []

    @property
    def is_rpc_configured(self) -> bool:
        return True

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        self.attribute_updates.append((room_name, identity, dict(attributes)))

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed_participants.append((room_name, identity))


class FakeClock:
    def __init__(self, start: float = 2000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _make_settings() -> Settings:
    return Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        require_invite=False,
        livekit_public_url="wss://campfire.test/livekit",
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        log_level="WARNING",
    )


def _sign_webhook(body_text: str) -> str:
    body_hash_b64 = base64.b64encode(hashlib.sha256(body_text.encode("utf-8")).digest()).decode(
        "ascii"
    )
    return (
        livekit_api.AccessToken(TEST_LK_KEY, TEST_LK_SECRET)
        .with_ttl(timedelta(minutes=5))
        .with_sha256(body_hash_b64)
        .to_jwt()
    )


def _build_env():
    db = _SqliteTestDb()
    settings = _make_settings()
    fake_lk = FakeLiveKitService(settings)
    fake_clock = FakeClock()
    room_state = RoomStateManager(clock=fake_clock)
    manifests = RoomManifestRegistry()
    ws_hub = AppWsHub()
    app = create_app(
        settings,
        session_factory=db.session_factory,
        livekit_service=fake_lk,
        room_manifests=manifests,
        room_state=room_state,
        ws_hub=ws_hub,
    )
    return db, settings, fake_lk, fake_clock, room_state, manifests, ws_hub, app


def _register_user(client: TestClient, username: str) -> dict[str, Any]:
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    device_id = uuid4()
    auth_salt = os.urandom(16)
    recovery_salt = os.urandom(16)
    pw_keys = derive_password_keys(f"pw-{username}".encode(), auth_salt)
    rec_keys = derive_recovery_keys(f"rec-{username}".encode(), recovery_salt)
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(device_id, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(recovery_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(os.urandom(32)),
            "ik_sig_pub": _b64(sig_kp.public_key),
            "dk_kem_pub": _b64(kem_kp.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(os.urandom(64)),
                "recovery_wrapped_vault": _b64(os.urandom(64)),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "user_id": UUID(data["user"]["id"]),
        "username": username,
        "device_id": device_id,
        "access_token": data["access_token"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
    }


def _set_role_sync(db: _SqliteTestDb, user_id: UUID, role: str) -> None:
    with SyncSession(db.engine) as s:
        user = s.get(User, user_id)
        assert user is not None
        user.role = role
        s.commit()


def _get_channel_by_name(db: _SqliteTestDb, name: str) -> Channel:
    with SyncSession(db.engine) as s:
        ch = s.execute(select(Channel).where(Channel.name == name)).scalar_one()
        return ch


def _update_stream_settings(
    db: _SqliteTestDb,
    *,
    max_stream_bitrate_kbps: int,
    max_concurrent_streams: int,
) -> None:
    with SyncSession(db.engine) as s:
        row = s.get(ServerSettings, 1)
        assert row is not None
        row.max_stream_bitrate_kbps = max_stream_bitrate_kbps
        row.max_concurrent_streams = max_concurrent_streams
        s.commit()


def _collect_until_type(ws, expected_type: str, max_frames: int = 15) -> dict[str, Any]:
    for _ in range(max_frames):
        msg = ws.receive_json()
        if msg.get("type") == expected_type:
            return msg
    raise AssertionError(f"Did not receive WS event {expected_type!r} within {max_frames} frames")


def test_bootstrap_seeds_lounge_idempotently_async_and_sync() -> None:
    db = _SqliteTestDb()
    settings = _make_settings()
    pub = sig_keygen().public_key
    try:
        # Async bootstrap run twice
        async def _run_async() -> None:
            async with db.session_factory() as s:
                await ensure_server_initialized(s, settings, pub)
                await ensure_server_initialized(s, settings, pub)

        asyncio.run(_run_async())

        # Sync bootstrap run twice on already-seeded DB
        with SyncSession(db.engine) as s:
            ensure_server_initialized_sync(s, settings, pub)
            ensure_server_initialized_sync(s, settings, pub)
            channels = s.execute(select(Channel).order_by(Channel.position.asc())).scalars().all()
            assert [(c.name, c.type, c.position) for c in channels] == [
                (DEFAULT_TEXT_CHANNEL_NAME, "text", 0),
                (DEFAULT_VIDEO_CHANNEL_NAME, "video", 1),
                (DEFAULT_CAMPFIRE_CHANNEL_NAME, "campfire", 2),
            ]
            lounge = channels[1]
            assert lounge.scene_id is None
            assert lounge.max_occupants == 16
            assert lounge.is_private is False
            assert lounge.federation_access == "local_only"
            assert lounge.current_key_epoch == 1
    finally:
        db.dispose()

    # Sync bootstrap on a fresh DB with pre-existing Forest Camp at position=1 leaves it untouched
    db2 = _SqliteTestDb()
    try:
        with SyncSession(db2.engine) as s:
            s.add(
                Channel(
                    name=DEFAULT_CAMPFIRE_CHANNEL_NAME,
                    type="campfire",
                    position=1,
                    is_private=False,
                    federation_access="local_only",
                    current_key_epoch=1,
                    scene_id="forest_camp_v1",
                    max_occupants=16,
                )
            )
            s.commit()
            ensure_server_initialized_sync(s, settings, pub)
            campfire = s.execute(
                select(Channel).where(Channel.name == DEFAULT_CAMPFIRE_CHANNEL_NAME)
            ).scalar_one()
            lounge = s.execute(
                select(Channel).where(Channel.name == DEFAULT_VIDEO_CHANNEL_NAME)
            ).scalar_one()
            assert campfire.position == 1
            assert lounge.type == "video"
            assert lounge.position == 1
    finally:
        db2.dispose()


def test_video_channel_join_leave_and_text_channel_rejected() -> None:
    db, _settings, _fake_lk, _clock, room_state, manifests, _ws_hub, app = _build_env()
    try:
        assert manifests.valid_screen_ids("forest_camp_v1") == frozenset({"Screen_main"})
        assert manifests.valid_screen_ids("unknown_scene") == frozenset()

        with TestClient(app) as client:
            alice = _register_user(client, "alice")
            general = _get_channel_by_name(db, DEFAULT_TEXT_CHANNEL_NAME)
            lounge = _get_channel_by_name(db, DEFAULT_VIDEO_CHANNEL_NAME)

            # Text channel rejected on join, streams, and surfaces
            assert (
                client.post(
                    f"/api/v1/channels/{general.id}/join",
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            assert (
                client.post(
                    f"/api/v1/channels/{general.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "screen", "preset": "720p30"},
                ).status_code
                == 422
            )
            assert (
                client.post(
                    f"/api/v1/channels/{general.id}/streams/stop",
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            assert (
                client.put(
                    f"/api/v1/channels/{general.id}/surfaces/Screen_main",
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            assert (
                client.delete(
                    f"/api/v1/channels/{general.id}/surfaces/Screen_main",
                    headers=alice["headers"],
                ).status_code
                == 422
            )

            # Video channel joins cleanly with scene_id=None and empty streams/surface_bindings
            join_resp = client.post(
                f"/api/v1/channels/{lounge.id}/join",
                headers=alice["headers"],
            )
            assert join_resp.status_code == 200, join_resp.text
            snap = join_resp.json()["room_snapshot"]
            assert snap["scene_id"] is None
            assert snap["streams"] == []
            assert snap["surface_bindings"] == {}

            # Webhook participant_joined updates occupancy
            joined_body = json.dumps(
                {
                    "event": "participant_joined",
                    "room": {"name": f"channel:{lounge.id}"},
                    "participant": {"identity": str(alice["user_id"])},
                }
            )
            wh = client.post(
                "/api/v1/webhooks/livekit",
                content=joined_body,
                headers={"Authorization": f"Bearer {_sign_webhook(joined_body)}"},
            )
            assert wh.status_code == 200
            assert room_state.occupancy_count(lounge.id) == 1

            # Explicit leave releases occupancy
            leave_resp = client.post(
                f"/api/v1/channels/{lounge.id}/leave",
                headers=alice["headers"],
            )
            assert leave_resp.status_code == 200
            assert leave_resp.json()["left"] is True
            assert leave_resp.json()["occupant_count"] == 0
    finally:
        db.dispose()


def test_stream_lifecycle_concurrency_cap_and_bitrate_clamp() -> None:
    db, _settings, fake_lk, _clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice")
            bob = _register_user(client, "bob")
            charlie = _register_user(client, "charlie")
            lounge = _get_channel_by_name(db, DEFAULT_VIDEO_CHANNEL_NAME)

            # Cap to 2 concurrent streams and 3200 kbps (< 4000 triggers 1080p60 -> 720p30 clamp)
            _update_stream_settings(
                db, max_stream_bitrate_kbps=3200, max_concurrent_streams=2
            )

            # Must join before starting a stream
            unjoined = client.post(
                f"/api/v1/channels/{lounge.id}/streams/start",
                headers=alice["headers"],
                json={"stream_type": "screen", "preset": "1080p60", "has_audio": True},
            )
            assert unjoined.status_code == 403

            for u in (alice, bob, charlie):
                assert (
                    client.post(
                        f"/api/v1/channels/{lounge.id}/join",
                        headers=u["headers"],
                    ).status_code
                    == 200
                )

            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": bob["access_token"]})
                assert ws.receive_json()["type"] == "auth_ok"

                # Alice requests 1080p60 -> clamped to 720p30 @ 2500 kbps
                s1 = client.post(
                    f"/api/v1/channels/{lounge.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "screen", "preset": "1080p60", "has_audio": True},
                )
                assert s1.status_code == 200, s1.text
                body1 = s1.json()
                assert body1["preset"] == "1080p60"
                assert body1["effective_preset"] == "720p30"
                assert body1["max_bitrate_kbps"] == 2500
                assert body1["has_audio"] is True
                assert body1["surface_id"] is None

                evt = _collect_until_type(ws, "stream_started")
                assert evt["payload"]["user_id"] == str(alice["user_id"])
                assert evt["payload"]["effective_preset"] == "720p30"
                assert evt["payload"]["max_bitrate_kbps"] == 2500

                # Surface binding rejected on video channel
                assert (
                    client.post(
                        f"/api/v1/channels/{lounge.id}/streams/start",
                        headers=alice["headers"],
                        json={"surface_id": "Screen_main"},
                    ).status_code
                    == 422
                )

                # Lower bitrate below 2500 -> capped directly
                _update_stream_settings(
                    db, max_stream_bitrate_kbps=1800, max_concurrent_streams=2
                )

                # Idempotent re-start by Alice updates existing stream without hitting cap
                s1_again = client.post(
                    f"/api/v1/channels/{lounge.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "webcam", "preset": "720p30", "has_audio": False},
                )
                assert s1_again.status_code == 200
                assert s1_again.json()["stream_type"] == "webcam"
                assert s1_again.json()["max_bitrate_kbps"] == 1800
                assert s1_again.json()["started_at"] == body1["started_at"]

                # Bob fills the 2nd slot
                s2 = client.post(
                    f"/api/v1/channels/{lounge.id}/streams/start",
                    headers=bob["headers"],
                    json={"stream_type": "screen", "preset": "720p30"},
                )
                assert s2.status_code == 200

                # Charlie exceeds max_concurrent_streams=2 -> 409
                s3 = client.post(
                    f"/api/v1/channels/{lounge.id}/streams/start",
                    headers=charlie["headers"],
                    json={"stream_type": "screen", "preset": "720p30"},
                )
                assert s3.status_code == 409

                # Late-joiner snapshot includes both active streams
                dave_join = client.post(
                    f"/api/v1/channels/{lounge.id}/join",
                    headers=_register_user(client, "dave")["headers"],
                )
                assert dave_join.status_code == 200
                snap_streams = dave_join.json()["room_snapshot"]["streams"]
                assert len(snap_streams) == 2
                assert {s["user_id"] for s in snap_streams} == {
                    str(alice["user_id"]),
                    str(bob["user_id"]),
                }

                # Alice stops -> LiveKit attrs cleared & WS event emitted -> Charlie can now start
                stop = client.post(
                    f"/api/v1/channels/{lounge.id}/streams/stop",
                    headers=alice["headers"],
                )
                assert stop.status_code == 200
                assert stop.json()["stopped"] is True
                stopped_evt = _collect_until_type(ws, "stream_stopped")
                assert stopped_evt["payload"]["user_id"] == str(alice["user_id"])
                assert fake_lk.attribute_updates[-1][2] == {
                    "stream_active": "false",
                    "stream_surface_id": "",
                    "stream_preset": "",
                }

                s3_ok = client.post(
                    f"/api/v1/channels/{lounge.id}/streams/start",
                    headers=charlie["headers"],
                    json={"stream_type": "screen", "preset": "720p30"},
                )
                assert s3_ok.status_code == 200
    finally:
        db.dispose()


def test_surface_binding_validation_conflicts_override_and_snapshot() -> None:
    db, _settings, fake_lk, _clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice")
            bob = _register_user(client, "bob")
            mod = _register_user(client, "mod")
            _set_role_sync(db, mod["user_id"], "moderator")
            campfire = _get_channel_by_name(db, DEFAULT_CAMPFIRE_CHANNEL_NAME)

            for u in (alice, bob, mod):
                assert (
                    client.post(
                        f"/api/v1/channels/{campfire.id}/join",
                        headers=u["headers"],
                    ).status_code
                    == 200
                )

            # Invalid surface ID rejected with 422
            assert (
                client.put(
                    f"/api/v1/channels/{campfire.id}/surfaces/Screen_nope",
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            # Binding without an active stream rejected with 409
            assert (
                client.put(
                    f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                    headers=alice["headers"],
                ).status_code
                == 409
            )

            # Alice starts stream bound to Screen_main
            a_start = client.post(
                f"/api/v1/channels/{campfire.id}/streams/start",
                headers=alice["headers"],
                json={"stream_type": "screen", "preset": "1080p60", "surface_id": "Screen_main"},
            )
            assert a_start.status_code == 200
            assert a_start.json()["effective_preset"] == "1080p60"
            assert a_start.json()["max_bitrate_kbps"] == 6000
            assert a_start.json()["surface_id"] == "Screen_main"

            # Bob starts unbound stream
            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/streams/start",
                    headers=bob["headers"],
                    json={"stream_type": "screen", "preset": "720p30"},
                ).status_code
                == 200
            )

            # Bob cannot steal Alice's surface (409) or bind Alice's stream (403) or unbind (403)
            assert (
                client.put(
                    f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                    headers=bob["headers"],
                ).status_code
                == 409
            )
            assert (
                client.put(
                    f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                    headers=bob["headers"],
                    json={"broadcaster_user_id": str(alice["user_id"])},
                ).status_code
                == 403
            )
            assert (
                client.delete(
                    f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                    headers=bob["headers"],
                ).status_code
                == 403
            )

            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": alice["access_token"]})
                assert ws.receive_json()["type"] == "auth_ok"

                # Moderator overrides Screen_main to Bob's stream -> 200
                override = client.put(
                    f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                    headers=mod["headers"],
                    json={"broadcaster_user_id": str(bob["user_id"])},
                )
                assert override.status_code == 200, override.text
                odata = override.json()
                assert odata["user_id"] == str(bob["user_id"])
                assert odata["previous_user_id"] == str(alice["user_id"])

                unbound_evt = _collect_until_type(ws, "stream_surface_unbound")
                assert unbound_evt["payload"]["user_id"] == str(alice["user_id"])
                bound_evt = _collect_until_type(ws, "stream_surface_bound")
                assert bound_evt["payload"]["user_id"] == str(bob["user_id"])

                # Snapshot reflects Alice displaced (surface_id=None) and Bob holding Screen_main
                late = client.post(
                    f"/api/v1/channels/{campfire.id}/join",
                    headers=_register_user(client, "latecomer")["headers"],
                )
                snap = late.json()["room_snapshot"]
                assert snap["surface_bindings"] == {"Screen_main": str(bob["user_id"])}
                by_uid = {s["user_id"]: s for s in snap["streams"]}
                assert by_uid[str(alice["user_id"])]["surface_id"] is None
                assert by_uid[str(bob["user_id"])]["surface_id"] == "Screen_main"

                # Moderator unbinds Screen_main
                unbind = client.delete(
                    f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                    headers=mod["headers"],
                )
                assert unbind.status_code == 200
                assert unbind.json()["unbound"] is True
                assert unbind.json()["previous_user_id"] == str(bob["user_id"])
                unbind_evt = _collect_until_type(ws, "stream_surface_unbound")
                assert unbind_evt["payload"]["surface_id"] == "Screen_main"
                assert unbind_evt["payload"]["user_id"] == str(bob["user_id"])
                assert fake_lk.attribute_updates[-1][2] == {"stream_surface_id": ""}
    finally:
        db.dispose()


def test_stream_cleanup_on_leave_kick_ban_and_webhooks() -> None:
    db, _settings, _fake_lk, _clock, room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register_user(client, "owner")
            _set_role_sync(db, owner["user_id"], "owner")
            campfire = _get_channel_by_name(db, DEFAULT_CAMPFIRE_CHANNEL_NAME)

            def _join_and_stream(user: dict[str, Any], surface_id: str | None = None) -> None:
                assert (
                    client.post(
                        f"/api/v1/channels/{campfire.id}/join",
                        headers=user["headers"],
                    ).status_code
                    == 200
                )
                assert (
                    client.post(
                        f"/api/v1/channels/{campfire.id}/streams/start",
                        headers=user["headers"],
                        json={"stream_type": "screen", "surface_id": surface_id},
                    ).status_code
                    == 200
                )

            with client.websocket_connect("/api/v1/ws") as owner_ws:
                owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert owner_ws.receive_json()["type"] == "auth_ok"

                # 1. /leave cleanup
                app.state.rate_limiter = SlidingWindowRateLimiter()
                u_leave = _register_user(client, "uleave")
                _join_and_stream(u_leave, surface_id="Screen_main")
                assert (
                    client.post(
                        f"/api/v1/channels/{campfire.id}/leave",
                        headers=u_leave["headers"],
                    ).status_code
                    == 200
                )
                evt_u = _collect_until_type(owner_ws, "stream_surface_unbound")
                assert evt_u["payload"]["user_id"] == str(u_leave["user_id"])
                evt_s = _collect_until_type(owner_ws, "stream_stopped")
                assert evt_s["payload"]["user_id"] == str(u_leave["user_id"])

                # 2. kick cleanup
                app.state.rate_limiter = SlidingWindowRateLimiter()
                u_kick = _register_user(client, "ukick")
                _join_and_stream(u_kick, surface_id="Screen_main")
                kick_resp = client.post(
                    f"/api/v1/channels/{campfire.id}/moderation/kick",
                    headers=owner["headers"],
                    json={"target_user_id": str(u_kick["user_id"]), "ban": False},
                )
                assert kick_resp.status_code == 200
                evt_ku = _collect_until_type(owner_ws, "stream_surface_unbound")
                assert evt_ku["payload"]["user_id"] == str(u_kick["user_id"])
                evt_ks = _collect_until_type(owner_ws, "stream_stopped")
                assert evt_ks["payload"]["user_id"] == str(u_kick["user_id"])

                # 3. admin ban cleanup
                app.state.rate_limiter = SlidingWindowRateLimiter()
                u_ban = _register_user(client, "uban")
                _join_and_stream(u_ban, surface_id="Screen_main")
                ban_resp = client.post(
                    f"/api/v1/admin/users/{u_ban['user_id']}/ban",
                    headers=owner["headers"],
                )
                assert ban_resp.status_code == 200
                evt_bu = _collect_until_type(owner_ws, "stream_surface_unbound")
                assert evt_bu["payload"]["user_id"] == str(u_ban["user_id"])
                evt_bs = _collect_until_type(owner_ws, "stream_stopped")
                assert evt_bs["payload"]["user_id"] == str(u_ban["user_id"])

                # 4. participant_left webhook cleanup
                app.state.rate_limiter = SlidingWindowRateLimiter()
                u_left_wh = _register_user(client, "uleftwh")
                _join_and_stream(u_left_wh, surface_id="Screen_main")
                left_body = json.dumps(
                    {
                        "event": "participant_left",
                        "room": {"name": f"channel:{campfire.id}"},
                        "participant": {"identity": str(u_left_wh["user_id"])},
                    }
                )
                assert (
                    client.post(
                        "/api/v1/webhooks/livekit",
                        content=left_body,
                        headers={"Authorization": f"Bearer {_sign_webhook(left_body)}"},
                    ).status_code
                    == 200
                )
                evt_wu = _collect_until_type(owner_ws, "stream_surface_unbound")
                assert evt_wu["payload"]["user_id"] == str(u_left_wh["user_id"])
                evt_ws = _collect_until_type(owner_ws, "stream_stopped")
                assert evt_ws["payload"]["user_id"] == str(u_left_wh["user_id"])

                # 5. room_finished webhook cleanup
                app.state.rate_limiter = SlidingWindowRateLimiter()
                u_fin = _register_user(client, "ufin")
                _join_and_stream(u_fin, surface_id="Screen_main")
                fin_body = json.dumps(
                    {
                        "event": "room_finished",
                        "room": {"name": f"channel:{campfire.id}"},
                    }
                )
                assert (
                    client.post(
                        "/api/v1/webhooks/livekit",
                        content=fin_body,
                        headers={"Authorization": f"Bearer {_sign_webhook(fin_body)}"},
                    ).status_code
                    == 200
                )
                evt_fu = _collect_until_type(owner_ws, "stream_surface_unbound")
                assert evt_fu["payload"]["surface_id"] == "Screen_main"
                assert evt_fu["payload"]["user_id"] == str(u_fin["user_id"])
                evt_fs = _collect_until_type(owner_ws, "stream_stopped")
                assert evt_fs["payload"]["user_id"] == str(u_fin["user_id"])
                assert evt_fs["payload"]["released_surface_id"] == "Screen_main"

            snap = asyncio.run(room_state.snapshot(campfire.id, 16, scene_id="forest_camp_v1"))
            assert snap["streams"] == []
            assert snap["surface_bindings"] == {}
    finally:
        db.dispose()


def test_info_and_settings_updated_expose_stream_limits() -> None:
    db, _settings, _fake_lk, _clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register_user(client, "owner")
            _set_role_sync(db, owner["user_id"], "owner")

            info = client.get("/api/v1/info")
            assert info.status_code == 200
            assert info.json()["max_stream_bitrate_kbps"] == 6000
            assert info.json()["max_concurrent_streams"] == 4

            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert ws.receive_json()["type"] == "auth_ok"

                # Updating only stream limits MUST still emit server_settings_updated
                patch = client.patch(
                    "/api/v1/admin/settings",
                    headers=owner["headers"],
                    json={
                        "max_stream_bitrate_kbps": 3500,
                        "max_concurrent_streams": 2,
                    },
                )
                assert patch.status_code == 200, patch.text
                ws_evt = _collect_until_type(ws, "server_settings_updated")
                assert ws_evt["payload"]["max_stream_bitrate_kbps"] == 3500
                assert ws_evt["payload"]["max_concurrent_streams"] == 2

            info2 = client.get("/api/v1/info")
            assert info2.status_code == 200
            assert info2.json()["max_stream_bitrate_kbps"] == 3500
            assert info2.json()["max_concurrent_streams"] == 2
    finally:
        db.dispose()


def test_ghost_stream_pruned_after_reservation_expiry() -> None:
    db, _settings, _fake_lk, fake_clock, room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice")
            bob = _register_user(client, "bob")
            campfire = _get_channel_by_name(db, DEFAULT_CAMPFIRE_CHANNEL_NAME)

            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/join",
                    headers=alice["headers"],
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "screen", "surface_id": "Screen_main"},
                ).status_code
                == 200
            )

            # Advance past 30s reservation TTL without participant_joined webhook
            fake_clock.advance(31.0)

            # snapshot() prunes Alice's stale stream & surface binding
            snap = asyncio.run(room_state.snapshot(campfire.id, 16, scene_id="forest_camp_v1"))
            assert snap["streams"] == []
            assert snap["surface_bindings"] == {}

            # Alice can no longer start a stream until re-joining (atomic NotJoinedError -> 403)
            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "screen"},
                ).status_code
                == 403
            )

            # Bob joins and claims Screen_main cleanly with zero conflict
            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/join",
                    headers=bob["headers"],
                ).status_code
                == 200
            )
            bob_start = client.post(
                f"/api/v1/channels/{campfire.id}/streams/start",
                headers=bob["headers"],
                json={"stream_type": "screen", "surface_id": "Screen_main"},
            )
            assert bob_start.status_code == 200, bob_start.text
            assert bob_start.json()["surface_id"] == "Screen_main"
    finally:
        db.dispose()


def test_staff_mfa_enforced_for_surface_override_and_unbind() -> None:
    db, _settings, _fake_lk, _clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice")
            mod = _register_user(client, "mod")
            _set_role_sync(db, mod["user_id"], "moderator")
            campfire = _get_channel_by_name(db, DEFAULT_CAMPFIRE_CHANNEL_NAME)

            with SyncSession(db.engine) as s:
                row = s.get(ServerSettings, 1)
                assert row is not None
                row.require_mfa_for_staff = True
                s.commit()

            for u in (alice, mod):
                assert (
                    client.post(
                        f"/api/v1/channels/{campfire.id}/join",
                        headers=u["headers"],
                    ).status_code
                    == 200
                )

            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "screen", "surface_id": "Screen_main"},
                ).status_code
                == 200
            )

            # Un-enrolled moderator can still start their own unbound stream
            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/streams/start",
                    headers=mod["headers"],
                    json={"stream_type": "webcam"},
                ).status_code
                == 200
            )

            # Overriding via /streams/start, PUT /surfaces, or DELETE /surfaces requires MFA
            r_start = client.post(
                f"/api/v1/channels/{campfire.id}/streams/start",
                headers=mod["headers"],
                json={"stream_type": "screen", "surface_id": "Screen_main"},
            )
            assert r_start.status_code == 403
            assert r_start.json()["detail"] == "mfa_enrollment_required"

            r_put_other = client.put(
                f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                headers=mod["headers"],
                json={"broadcaster_user_id": str(alice["user_id"])},
            )
            assert r_put_other.status_code == 403
            assert r_put_other.json()["detail"] == "mfa_enrollment_required"

            r_put_steal = client.put(
                f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                headers=mod["headers"],
            )
            assert r_put_steal.status_code == 403
            assert r_put_steal.json()["detail"] == "mfa_enrollment_required"

            r_del = client.delete(
                f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                headers=mod["headers"],
            )
            assert r_del.status_code == 403
            assert r_del.json()["detail"] == "mfa_enrollment_required"

            # Enrolling MFA restores staff override capability
            with SyncSession(db.engine) as s:
                mod_row = s.get(User, mod["user_id"])
                assert mod_row is not None
                mod_row.mfa_enabled = True
                s.commit()
            app.state.auth_cache.clear()

            r_del_ok = client.delete(
                f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                headers=mod["headers"],
            )
            assert r_del_ok.status_code == 200
            assert r_del_ok.json()["unbound"] is True
    finally:
        db.dispose()


def test_surface_edge_cases_and_bitrate_boundary() -> None:
    db, _settings, _fake_lk, _clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice")
            campfire = _get_channel_by_name(db, DEFAULT_CAMPFIRE_CHANNEL_NAME)
            lounge = _get_channel_by_name(db, DEFAULT_VIDEO_CHANNEL_NAME)

            # DELETE on already-unbound surface returns unbound=False cleanly
            empty_del = client.delete(
                f"/api/v1/channels/{campfire.id}/surfaces/Screen_main",
                headers=alice["headers"],
            )
            assert empty_del.status_code == 200
            assert empty_del.json()["unbound"] is False
            assert empty_del.json()["previous_user_id"] is None

            # PUT surface on video channel returns 422
            assert (
                client.put(
                    f"/api/v1/channels/{lounge.id}/surfaces/Screen_main",
                    headers=alice["headers"],
                ).status_code
                == 422
            )

            # 3999 vs 4000 kbps preset clamp boundary
            assert (
                client.post(
                    f"/api/v1/channels/{lounge.id}/join",
                    headers=alice["headers"],
                ).status_code
                == 200
            )
            _update_stream_settings(
                db, max_stream_bitrate_kbps=3999, max_concurrent_streams=4
            )
            clamped = client.post(
                f"/api/v1/channels/{lounge.id}/streams/start",
                headers=alice["headers"],
                json={"stream_type": "screen", "preset": "1080p60"},
            )
            assert clamped.status_code == 200
            assert clamped.json()["effective_preset"] == "720p30"
            assert clamped.json()["max_bitrate_kbps"] == 2500

            _update_stream_settings(
                db, max_stream_bitrate_kbps=4000, max_concurrent_streams=4
            )
            allowed = client.post(
                f"/api/v1/channels/{lounge.id}/streams/start",
                headers=alice["headers"],
                json={"stream_type": "screen", "preset": "1080p60"},
            )
            assert allowed.status_code == 200
            assert allowed.json()["effective_preset"] == "1080p60"
            assert allowed.json()["max_bitrate_kbps"] == 4000
    finally:
        db.dispose()


def test_delete_channel_tears_down_room_state_and_livekit() -> None:
    db, _settings, fake_lk, _clock, room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register_user(client, "owner")
            alice = _register_user(client, "alice")
            _set_role_sync(db, owner["user_id"], "owner")
            campfire = _get_channel_by_name(db, DEFAULT_CAMPFIRE_CHANNEL_NAME)

            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/join",
                    headers=alice["headers"],
                ).status_code
                == 200
            )
            # Mark Alice as active LiveKit occupant via webhook
            joined_body = json.dumps(
                {
                    "event": "participant_joined",
                    "room": {"name": f"channel:{campfire.id}"},
                    "participant": {"identity": str(alice["user_id"])},
                }
            )
            assert (
                client.post(
                    "/api/v1/webhooks/livekit",
                    content=joined_body,
                    headers={"Authorization": f"Bearer {_sign_webhook(joined_body)}"},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "screen", "surface_id": "Screen_main"},
                ).status_code
                == 200
            )

            with client.websocket_connect("/api/v1/ws") as owner_ws:
                owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert owner_ws.receive_json()["type"] == "auth_ok"

                del_resp = client.delete(
                    f"/api/v1/channels/{campfire.id}",
                    headers=owner["headers"],
                )
                assert del_resp.status_code == 204

                evt_u = _collect_until_type(owner_ws, "stream_surface_unbound")
                assert evt_u["payload"]["surface_id"] == "Screen_main"
                assert evt_u["payload"]["user_id"] == str(alice["user_id"])
                evt_s = _collect_until_type(owner_ws, "stream_stopped")
                assert evt_s["payload"]["user_id"] == str(alice["user_id"])
                assert evt_s["payload"]["released_surface_id"] == "Screen_main"
                evt_d = _collect_until_type(owner_ws, "channel_deleted")
                assert evt_d["payload"]["channel_id"] == str(campfire.id)

            assert (f"channel:{campfire.id}", str(alice["user_id"])) in (
                fake_lk.removed_participants
            )
            snap = asyncio.run(room_state.snapshot(campfire.id, 16, scene_id="forest_camp_v1"))
            assert snap["occupancy"] == 0
            assert snap["streams"] == []
            assert snap["surface_bindings"] == {}
    finally:
        db.dispose()


def test_pruned_ghost_stream_emits_ws_cleanup_events() -> None:
    db, _settings, _fake_lk, fake_clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice")
            bob = _register_user(client, "bob")
            campfire = _get_channel_by_name(db, DEFAULT_CAMPFIRE_CHANNEL_NAME)

            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/join",
                    headers=alice["headers"],
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/api/v1/channels/{campfire.id}/streams/start",
                    headers=alice["headers"],
                    json={"stream_type": "screen", "surface_id": "Screen_main"},
                ).status_code
                == 200
            )

            with client.websocket_connect("/api/v1/ws") as bob_ws:
                bob_ws.send_json({"type": "auth", "token": bob["access_token"]})
                assert bob_ws.receive_json()["type"] == "auth_ok"

                # Expire Alice's 30s reservation without calling snapshot() first
                fake_clock.advance(31.0)

                # Bob joining prunes Alice's ghost stream and broadcasts WS cleanup events
                assert (
                    client.post(
                        f"/api/v1/channels/{campfire.id}/join",
                        headers=bob["headers"],
                    ).status_code
                    == 200
                )
                evt_u = _collect_until_type(bob_ws, "stream_surface_unbound")
                assert evt_u["payload"]["surface_id"] == "Screen_main"
                assert evt_u["payload"]["user_id"] == str(alice["user_id"])
                evt_s = _collect_until_type(bob_ws, "stream_stopped")
                assert evt_s["payload"]["user_id"] == str(alice["user_id"])
                assert evt_s["payload"]["released_surface_id"] == "Screen_main"
    finally:
        db.dispose()

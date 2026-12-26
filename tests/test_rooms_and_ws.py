"""Unit 3A tests: room manifests, authoritative state, LiveKit webhooks, moderation & App WS."""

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

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from livekit import api as livekit_api
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool
from starlette.websockets import WebSocketDisconnect

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    ModerationLog,
    Session,
    User,
    UserIdentityKey,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    MSG_SIG_DOMAIN,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import (
    LiveKitService,
    RoomManifestRegistry,
    RoomStateManager,
    build_room_name,
)
from campfire_server.routers import ws as ws_router
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.ws_hub import AppWsHub

TEST_LK_KEY = "campfire-unit3a-lk-key"
TEST_LK_SECRET = "campfire-unit3a-livekit-secret-not-placeholder-32ch"


class _AsyncSessionAdapter:
    """Minimal async adapter over sync SQLAlchemy Session for fast in-memory SQLite tests."""

    def __init__(self, sync_session: SyncSession) -> None:
        self._s = sync_session

    def add(self, instance: object) -> None:
        self._s.add(instance)

    def add_all(self, instances: Any) -> None:
        self._s.add_all(instances)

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
    """Real JWT minting & webhook verification with recorded, no-network RPC calls."""

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self.ensured_rooms: list[tuple[str, int]] = []
        self.attribute_updates: list[tuple[str, str, dict[str, str]]] = []
        self.removed_participants: list[tuple[str, str]] = []
        self.muted_tracks: list[tuple[str, str, str | None, bool]] = []

    @property
    def is_rpc_configured(self) -> bool:
        return True

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        self.ensured_rooms.append((room_name, max_participants))

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        self.attribute_updates.append((room_name, identity, dict(attributes)))

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed_participants.append((room_name, identity))

    async def mute_published_track(
        self,
        room_name: str,
        identity: str,
        track_sid: str | None,
        muted: bool,
    ) -> list[str]:
        self.muted_tracks.append((room_name, identity, track_sid, muted))
        return [track_sid or "TR_AUDIO_SIM_1"]


class FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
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


def _sign_webhook(
    body_text: str,
    *,
    api_key: str = TEST_LK_KEY,
    api_secret: str = TEST_LK_SECRET,
) -> str:
    body_hash_b64 = base64.b64encode(hashlib.sha256(body_text.encode("utf-8")).digest()).decode(
        "ascii"
    )
    return (
        livekit_api.AccessToken(api_key, api_secret)
        .with_ttl(timedelta(minutes=5))
        .with_sha256(body_hash_b64)
        .to_jwt()
    )


def _register_user(
    client: TestClient,
    *,
    username: str,
    display_name: str | None = None,
) -> dict[str, Any]:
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
            "display_name": display_name or username.title(),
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
        "sig_kp": sig_kp,
        "kem_kp": kem_kp,
    }


def _set_role_sync(db: _SqliteTestDb, user_id: UUID, role: str) -> None:
    with SyncSession(db.engine) as s:
        user = s.get(User, user_id)
        assert user is not None
        user.role = role
        s.commit()


def _create_channel_sync(
    db: _SqliteTestDb,
    *,
    name: str = "hearth",
    is_private: bool = False,
    max_occupants: int = 16,
    scene_id: str = "forest_camp_v1",
    member_ids: list[UUID] | None = None,
) -> UUID:
    cid = uuid4()
    with SyncSession(db.engine) as s:
        s.add(
            Channel(
                id=cid,
                name=name,
                type="campfire",
                position=0,
                is_private=is_private,
                current_key_epoch=1,
                scene_id=scene_id,
                max_occupants=max_occupants,
            )
        )
        s.flush()
        s.add(
            ChannelKeyEpoch(
                channel_id=cid,
                epoch=1,
                created_by_device_id=uuid4(),
                rotation_reason="initial",
            )
        )
        for uid in member_ids or []:
            s.add(ChannelMember(channel_id=cid, user_id=uid))
        s.commit()
    return cid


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


def _make_encrypted_message_payload(
    *,
    channel_id: UUID,
    user: dict[str, Any],
    plaintext: bytes,
    epoch: int = 1,
) -> dict[str, Any]:
    msg_id = uuid4()
    cek = os.urandom(32)
    env = encrypt_message(
        cek=cek,
        channel_id=str(channel_id),
        obj_uuid=str(msg_id),
        author_id=str(user["user_id"]),
        epoch=epoch,
        plaintext=plaintext,
    )
    sig_payload = env.aad + b"|" + env.nonce + env.ciphertext
    sender_sig = sig_sign(
        user["sig_kp"].private_key,
        sig_payload,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": str(msg_id),
        "sender_device_id": str(user["device_id"]),
        "epoch": epoch,
        "reply_to_id": None,
        "message_type": "default",
        "nonce": _b64(env.nonce),
        "ciphertext": _b64(env.ciphertext),
        "sender_sig": _b64(sender_sig),
    }


def _collect_until_type(ws, expected_type: str, max_frames: int = 10) -> dict[str, Any]:
    for _ in range(max_frames):
        msg = ws.receive_json()
        if msg.get("type") == expected_type:
            return msg
    raise AssertionError(f"Did not receive WS event {expected_type!r} within {max_frames} frames")


def test_room_manifest_registry_loads_forest_camp_v1() -> None:
    registry = RoomManifestRegistry()
    assert "forest_camp_v1" in registry.list_scene_ids()
    manifest = registry.get("forest_camp_v1")
    assert manifest is not None
    assert manifest.max_occupants == 16
    assert len(manifest.spawn_ids) == 16
    assert len(manifest.seat_ids) == 12
    assert "Seat_bench_01" in manifest.seat_ids
    assert not hasattr(manifest, "keeper_ids")
    assert registry.valid_seat_ids("nonexistent_scene") == frozenset()


@pytest.mark.asyncio
async def test_concurrent_seat_claim_race_and_invalid_seat() -> None:
    db, _settings, fake_lk, _clock, room_state, _manifests, _ws_hub, app = _build_env()
    try:
        channel_id = _create_channel_sync(db)
        with TestClient(app) as client:
            alice = _register_user(client, username="alice")
            bob = _register_user(client, username="bob")

            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/join",
                    headers=alice["headers"],
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/join",
                    headers=bob["headers"],
                ).status_code
                == 200
            )

            # Invalid seat ID rejected.
            bad = client.post(
                f"/api/v1/channels/{channel_id}/seats/claim",
                headers=alice["headers"],
                json={"seat_id": "Seat_does_not_exist"},
            )
            assert bad.status_code == 422

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            r_alice, r_bob = await asyncio.gather(
                ac.post(
                    f"/api/v1/channels/{channel_id}/seats/claim",
                    headers=alice["headers"],
                    json={"seat_id": "Seat_bench_01"},
                ),
                ac.post(
                    f"/api/v1/channels/{channel_id}/seats/claim",
                    headers=bob["headers"],
                    json={"seat_id": "Seat_bench_01"},
                ),
            )

        statuses = sorted([r_alice.status_code, r_bob.status_code])
        assert statuses == [200, 409]
        winner = alice if r_alice.status_code == 200 else bob
        loser = bob if r_alice.status_code == 200 else alice

        # Winner moves to another seat -> previous seat is released so loser can take it.
        with TestClient(app) as client:
            move = client.post(
                f"/api/v1/channels/{channel_id}/seats/claim",
                headers=winner["headers"],
                json={"seat_id": "Seat_log_01"},
            )
            assert move.status_code == 200
            assert move.json()["previous_seat_id"] == "Seat_bench_01"

            take_old = client.post(
                f"/api/v1/channels/{channel_id}/seats/claim",
                headers=loser["headers"],
                json={"seat_id": "Seat_bench_01"},
            )
            assert take_old.status_code == 200

            rel = client.post(
                f"/api/v1/channels/{channel_id}/seats/release",
                headers=loser["headers"],
                json={"seat_id": "Seat_bench_01"},
            )
            assert rel.status_code == 200
            assert rel.json()["released"] is True

        snap = await room_state.snapshot(channel_id, 16, scene_id="forest_camp_v1")
        assert snap["seats"] == {"Seat_log_01": str(winner["user_id"])}
        assert len(fake_lk.attribute_updates) >= 3
    finally:
        db.dispose()


@pytest.mark.asyncio
async def test_join_jwt_invariants_and_30s_reservation_cap() -> None:
    db, _settings, fake_lk, fake_clock, room_state, _manifests, _ws_hub, app = _build_env()
    try:
        channel_id = _create_channel_sync(db, max_occupants=16)
        users: list[dict[str, Any]] = []
        with TestClient(app) as client:
            for idx in range(17):
                # Fresh limiter per seeded user so 17 registrations stay under 10/min IP limit.
                app.state.rate_limiter = SlidingWindowRateLimiter()
                users.append(_register_user(client, username=f"camper{idx:02d}"))

            # Oversized avatar recipe rejected
            oversized = client.post(
                f"/api/v1/channels/{channel_id}/join",
                headers=users[0]["headers"],
                json={
                    "avatar_recipe": {
                        "schema_version": 1,
                        "rig": "humanoid",
                        "archetype": "scout",
                        "slots": {f"slot_{i}": f"asset_name_{i}_" + ("x" * 60) for i in range(30)},
                        "tints": {"cloak": "#336699"},
                    }
                },
            )
            assert oversized.status_code == 422

        transport = httpx.ASGITransport(app=app)
        async with httpx.AsyncClient(transport=transport, base_url="http://test") as ac:
            responses = await asyncio.gather(
                *[
                    ac.post(
                        f"/api/v1/channels/{channel_id}/join",
                        headers=u["headers"],
                        json={
                            "avatar_recipe": {
                                "schema_version": 1,
                                "rig": "humanoid",
                                "archetype": "scout",
                                "slots": {"hat": "hood_01"},
                                "tints": {"hat": "#112233"},
                            }
                        },
                    )
                    for u in users
                ]
            )

        ok_resps = [r for r in responses if r.status_code == 200]
        full_resps = [r for r in responses if r.status_code == 409]
        assert len(ok_resps) == 16
        assert len(full_resps) == 1
        assert "Campfire Full" in full_resps[0].json()["detail"]

        # Verify issued LiveKit JWT invariants
        sample = ok_resps[0].json()
        assert sample["room_name"] == build_room_name(channel_id)
        assert sample["expires_in_seconds"] == 600
        assert sample["reservation_expires_in_seconds"] == 30
        assert sample["room_snapshot"]["occupancy"] == 0
        assert sample["room_snapshot"]["max_occupants"] == 16
        assert len(sample["token"]) < 1500  # Compact — no multi-KB PQ keys embedded

        decoded = jwt.decode(
            sample["token"],
            TEST_LK_SECRET,
            algorithms=["HS256"],
            options={"verify_aud": False},
        )
        assert decoded["exp"] - decoded["nbf"] == 600
        video = decoded["video"]
        assert video["room"] == f"channel:{channel_id}"
        assert video["roomJoin"] is True
        assert video["canUpdateOwnMetadata"] is False
        attrs = decoded["attributes"]
        assert set(attrs.keys()) == {
            "user_id",
            "device_id",
            "ik_fingerprint",
            "display_name",
            "role",
            "avatar_recipe",
            "seat_id",
            "toast_active",
            "home_domain",
        }
        assert len(attrs["ik_fingerprint"]) == 96
        assert attrs["seat_id"] == ""
        assert attrs["toast_active"] == "false"
        assert "ik_sig_pub" not in decoded
        assert "dk_kem_pub" not in decoded
        assert fake_lk.ensured_rooms[0] == (f"channel:{channel_id}", 16)

        # Advance fake clock past 30s TTL -> 17th user can now join!
        fake_clock.advance(31.0)
        assert room_state.active_reservation_count(channel_id) == 0
        with TestClient(app) as client:
            retry = client.post(
                f"/api/v1/channels/{channel_id}/join",
                headers=users[16]["headers"],
            )
            assert retry.status_code == 200

            # Explicit leave releases slot immediately.
            leave = client.post(
                f"/api/v1/channels/{channel_id}/leave",
                headers=users[16]["headers"],
            )
            assert leave.status_code == 200
            assert leave.json()["left"] is True
    finally:
        db.dispose()


def test_livekit_webhook_signature_and_state_lifecycle() -> None:
    db, _settings, _fake_lk, _clock, room_state, _manifests, _ws_hub, app = _build_env()
    try:
        channel_id = _create_channel_sync(db, max_occupants=16)
        with TestClient(app) as client:
            mod = _register_user(client, username="mod")
            _set_role_sync(db, mod["user_id"], "moderator")
            mod_id = str(mod["user_id"])

            # Missing header -> 401
            raw = json.dumps(
                {
                    "event": "participant_joined",
                    "room": {"name": f"channel:{channel_id}"},
                    "participant": {"identity": mod_id},
                }
            )
            r_missing = client.post(
                "/api/v1/webhooks/livekit",
                content=raw,
                headers={"Content-Type": "application/webhook+json"},
            )
            assert r_missing.status_code == 401

            # Forged signature -> 401
            forged_sig = _sign_webhook(raw, api_secret="wrong-secret-definitely-not-matching-32ch")
            r_forged = client.post(
                "/api/v1/webhooks/livekit",
                content=raw,
                headers={"Authorization": f"Bearer {forged_sig}"},
            )
            assert r_forged.status_code == 401

            # Tampered body hash -> 401
            valid_for_other = _sign_webhook(raw + " ")
            r_tampered = client.post(
                "/api/v1/webhooks/livekit",
                content=raw,
                headers={"Authorization": f"Bearer {valid_for_other}"},
            )
            assert r_tampered.status_code == 401

            # Valid participant_joined -> occupancy increments & channels API reflects it
            joined_body = json.dumps(
                {
                    "event": "participant_joined",
                    "room": {"name": f"channel:{channel_id}"},
                    "participant": {
                        "identity": mod_id,
                        "name": "Mod",
                        "attributes": {
                            "device_id": str(mod["device_id"]),
                            "display_name": "Mod",
                            "role": "moderator",
                        },
                    },
                }
            )
            r_join = client.post(
                "/api/v1/webhooks/livekit",
                content=joined_body,
                headers={"Authorization": f"Bearer {_sign_webhook(joined_body)}"},
            )
            assert r_join.status_code == 200
            assert room_state.occupancy_count(channel_id) == 1

            ch_list = client.get("/api/v1/channels", headers=mod["headers"])
            assert ch_list.status_code == 200
            assert ch_list.json()[0]["occupant_count"] == 1

            # Claim seat and activate Toast
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/seats/claim",
                    headers=mod["headers"],
                    json={"seat_id": "Seat_chair_01"},
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/toast",
                    headers=mod["headers"],
                    json={"active": True, "duration_seconds": 30},
                ).status_code
                == 200
            )

            # participant_left -> releases seat and toast automatically
            left_body = json.dumps(
                {
                    "event": "participant_left",
                    "room": {"name": f"channel:{channel_id}"},
                    "participant": {"identity": mod_id},
                }
            )
            r_left = client.post(
                "/api/v1/webhooks/livekit",
                content=left_body,
                headers={"Authorization": f"Bearer {_sign_webhook(left_body)}"},
            )
            assert r_left.status_code == 200
            assert room_state.occupancy_count(channel_id) == 0
            snap = asyncio.run(room_state.snapshot(channel_id, 16, scene_id="forest_camp_v1"))
            assert snap["seats"] == {}
            assert snap["toast_user_id"] is None
            assert snap["toast"] is None

            # Re-add participant & seat, then fire room_finished -> clears everything
            r_join2 = client.post(
                "/api/v1/webhooks/livekit",
                content=joined_body,
                headers={"Authorization": f"Bearer {_sign_webhook(joined_body)}"},
            )
            assert r_join2.status_code == 200
            client.post(
                f"/api/v1/channels/{channel_id}/seats/claim",
                headers=mod["headers"],
                json={"seat_id": "Seat_stool_01"},
            )
            fin_body = json.dumps(
                {
                    "event": "room_finished",
                    "room": {"name": f"channel:{channel_id}"},
                }
            )
            r_fin = client.post(
                "/api/v1/webhooks/livekit",
                content=fin_body,
                headers={"Authorization": f"Bearer {_sign_webhook(fin_body)}"},
            )
            assert r_fin.status_code == 200
            snap2 = asyncio.run(room_state.snapshot(channel_id, 16, scene_id="forest_camp_v1"))
            assert snap2["occupancy"] == 0
            assert snap2["seats"] == {}
    finally:
        db.dispose()


def test_toast_kick_ban_mute_and_ws_revocation_sequence() -> None:
    db, _settings, fake_lk, _clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        channel_id = _create_channel_sync(db)
        with TestClient(app) as client:
            owner = _register_user(client, username="owner")
            mod = _register_user(client, username="mod")
            admin = _register_user(client, username="admin")
            member = _register_user(client, username="member")
            _set_role_sync(db, owner["user_id"], "owner")
            _set_role_sync(db, mod["user_id"], "moderator")
            _set_role_sync(db, admin["user_id"], "admin")

            # Member cannot trigger toast or kick
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/toast",
                    headers=member["headers"],
                    json={"active": True},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/moderation/kick",
                    headers=member["headers"],
                    json={"target_user_id": str(mod["user_id"]), "ban": False},
                ).status_code
                == 403
            )

            # Moderator cannot kick Owner or Admin
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/moderation/kick",
                    headers=mod["headers"],
                    json={"target_user_id": str(owner["user_id"]), "ban": False},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/moderation/kick",
                    headers=mod["headers"],
                    json={"target_user_id": str(admin["user_id"]), "ban": False},
                ).status_code
                == 403
            )

            with (
                client.websocket_connect("/api/v1/ws") as owner_ws,
                client.websocket_connect("/api/v1/ws") as member_ws,
            ):
                owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert owner_ws.receive_json()["type"] == "auth_ok"
                member_ws.send_json({"type": "auth", "token": member["access_token"]})
                assert member_ws.receive_json()["type"] == "auth_ok"

                # Moderator activates Toast -> broadcast received
                toast_resp = client.post(
                    f"/api/v1/channels/{channel_id}/toast",
                    headers=mod["headers"],
                    json={"active": True, "duration_seconds": 30},
                )
                assert toast_resp.status_code == 200
                toast_evt = _collect_until_type(owner_ws, "toast_updated")
                assert toast_evt["payload"]["active"] is True
                assert toast_evt["payload"]["actor_id"] == str(mod["user_id"])
                assert toast_evt["payload"]["expires_at"] is not None

                # Mute member
                mute_resp = client.post(
                    f"/api/v1/channels/{channel_id}/moderation/mute",
                    headers=owner["headers"],
                    json={"target_user_id": str(member["user_id"]), "muted": True},
                )
                assert mute_resp.status_code == 200
                assert mute_resp.json()["muted"] is True
                assert fake_lk.muted_tracks[-1] == (
                    f"channel:{channel_id}",
                    str(member["user_id"]),
                    None,
                    True,
                )
                mute_evt = _collect_until_type(owner_ws, "member_muted")
                assert mute_evt["payload"]["target_user_id"] == str(member["user_id"])
                assert mute_evt["payload"]["muted"] is True

                # Owner kicks (and bans) member -> full 5-step revocation
                kick_resp = client.post(
                    f"/api/v1/channels/{channel_id}/moderation/kick",
                    headers=owner["headers"],
                    json={
                        "target_user_id": str(member["user_id"]),
                        "ban": True,
                        "reason_ciphertext": _b64(b"opaque-mod-note"),
                    },
                )
                assert kick_resp.status_code == 200
                kdata = kick_resp.json()
                assert kdata["banned"] is True
                assert kdata["sessions_revoked"] >= 1
                assert kdata["keys_revoked"] >= 1
                assert kdata["next_key_epoch"] == 2

                # 1. LiveKit remove_participant called
                assert (f"channel:{channel_id}", str(member["user_id"])) in (
                    fake_lk.removed_participants
                )

                # 3. owner receives member_kicked + cek_rotation_required
                kicked_evt = _collect_until_type(owner_ws, "member_kicked")
                assert kicked_evt["payload"]["target_user_id"] == str(member["user_id"])
                assert kicked_evt["payload"]["banned"] is True
                rot_evt = _collect_until_type(owner_ws, "cek_rotation_required")
                assert rot_evt["payload"]["channel_id"] == str(channel_id)
                assert rot_evt["payload"]["next_epoch"] == 2
                assert rot_evt["payload"]["reason"] == "ban"
                assert rot_evt["payload"]["excluded_user_id"] == str(member["user_id"])

                # 4. member WS closed with 4403
                with pytest.raises(WebSocketDisconnect) as exc_info:
                    _collect_until_type(member_ws, "never_arrives", max_frames=20)
                assert exc_info.value.code == 4403

            # 2 & 5. DB verification: banned, sessions/keys revoked, moderation_logs written
            with SyncSession(db.engine) as s:
                banned_user = s.get(User, member["user_id"])
                assert banned_user is not None
                assert banned_user.is_banned is True
                assert banned_user.status == "banned"

                active_sessions = s.execute(
                    select(Session).where(
                        Session.user_id == member["user_id"],
                        Session.revoked_at.is_(None),
                    )
                ).scalars().all()
                assert active_sessions == []

                active_keys = s.execute(
                    select(UserIdentityKey).where(
                        UserIdentityKey.user_id == member["user_id"],
                        UserIdentityKey.revoked_at.is_(None),
                    )
                ).scalars().all()
                assert active_keys == []

                mod_logs = s.execute(
                    select(ModerationLog).where(
                        ModerationLog.target_user_id == member["user_id"]
                    )
                ).scalars().all()
                actions = {log.action for log in mod_logs}
                assert {"mute", "ban"}.issubset(actions)
    finally:
        db.dispose()


def test_ws_auth_rules_ciphertext_messages_and_private_channel_isolation(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, _settings, _fake_lk, _clock, _room_state, _manifests, _ws_hub, app = _build_env()
    try:
        public_ch = _create_channel_sync(db, name="public-fire", is_private=False)
        with TestClient(app) as client:
            alice = _register_user(client, username="alice")
            bob = _register_user(client, username="bob")
            eve = _register_user(client, username="eve")
            private_ch = _create_channel_sync(
                db,
                name="secret-fire",
                is_private=True,
                member_ids=[alice["user_id"], bob["user_id"]],
            )

            # Query-string token MUST be rejected with 4401
            with client.websocket_connect(
                f"/api/v1/ws?token={alice['access_token']}"
            ) as bad_qs_ws:
                with pytest.raises(WebSocketDisconnect) as qs_exc:
                    bad_qs_ws.receive_text()
                assert qs_exc.value.code == 4401

            # Invalid first-frame auth rejected with 4401
            with client.websocket_connect("/api/v1/ws") as bad_ws:
                bad_ws.send_json({"type": "auth", "token": "not-a-valid-jwt"})
                with pytest.raises(WebSocketDisconnect) as bad_exc:
                    bad_ws.receive_text()
                assert bad_exc.value.code == 4401

            # Auth timeout rejected with 4401
            monkeypatch.setattr(ws_router, "WS_AUTH_TIMEOUT_SECONDS", 0.05)
            with client.websocket_connect("/api/v1/ws") as silent_ws:
                with pytest.raises(WebSocketDisconnect) as timeout_exc:
                    silent_ws.receive_text()
                assert timeout_exc.value.code == 4401
            monkeypatch.setattr(ws_router, "WS_AUTH_TIMEOUT_SECONDS", 5.0)

            # Valid connections for Alice, Bob, and Eve
            with (
                client.websocket_connect("/api/v1/ws") as alice_ws,
                client.websocket_connect("/api/v1/ws") as bob_ws,
                client.websocket_connect("/api/v1/ws") as eve_ws,
            ):
                alice_ws.send_json({"type": "auth", "token": alice["access_token"]})
                a_ok = alice_ws.receive_json()
                assert a_ok["type"] == "auth_ok"
                assert a_ok["user_id"] == str(alice["user_id"])
                assert a_ok["presence"] == "online"

                bob_ws.send_json({"type": "auth", "token": bob["access_token"]})
                assert bob_ws.receive_json()["type"] == "auth_ok"

                eve_ws.send_json({"type": "auth", "token": eve["access_token"]})
                assert eve_ws.receive_json()["type"] == "auth_ok"

                # Ping/pong & presence update
                alice_ws.send_json({"type": "ping"})
                assert _collect_until_type(alice_ws, "pong")["type"] == "pong"
                alice_ws.send_json({"type": "presence", "status": "dnd"})
                pres = _collect_until_type(bob_ws, "presence_update")
                assert pres["payload"]["status"] in ("online", "dnd")

                # Post ciphertext message to private channel -> Bob gets it, Eve does NOT
                secret_plain = b"TOP-SECRET-MEETING-AT-MIDNIGHT"
                priv_payload = _make_encrypted_message_payload(
                    channel_id=private_ch,
                    user=alice,
                    plaintext=secret_plain,
                )
                post_priv = client.post(
                    f"/api/v1/channels/{private_ch}/messages",
                    headers=alice["headers"],
                    json=priv_payload,
                )
                assert post_priv.status_code == 201
                bob_msg = _collect_until_type(bob_ws, "message_created")
                assert bob_msg["payload"]["channel_id"] == str(private_ch)
                assert bob_msg["payload"]["ciphertext"] == priv_payload["ciphertext"]
                assert secret_plain.decode() not in json.dumps(bob_msg)

                # Post ciphertext message to public channel (Eve receives public, not private)
                pub_payload = _make_encrypted_message_payload(
                    channel_id=public_ch,
                    user=alice,
                    plaintext=b"public-hello",
                )
                post_pub = client.post(
                    f"/api/v1/channels/{public_ch}/messages",
                    headers=alice["headers"],
                    json=pub_payload,
                )
                assert post_pub.status_code == 201
                eve_msg = _collect_until_type(eve_ws, "message_created")
                assert eve_msg["payload"]["channel_id"] == str(public_ch)
                assert eve_msg["payload"]["id"] == pub_payload["id"]

                # Signed LiveKit webhook triggers realtime occupancy_update
                joined_body = json.dumps(
                    {
                        "event": "participant_joined",
                        "room": {"name": f"channel:{public_ch}"},
                        "participant": {"identity": str(alice["user_id"])},
                    }
                )
                wh = client.post(
                    "/api/v1/webhooks/livekit",
                    content=joined_body,
                    headers={"Authorization": f"Bearer {_sign_webhook(joined_body)}"},
                )
                assert wh.status_code == 200
                occ = _collect_until_type(bob_ws, "occupancy_update")
                assert occ["payload"]["channel_id"] == str(public_ch)
                assert occ["payload"]["occupant_count"] == 1
                assert occ["payload"]["max_occupants"] == 16
    finally:
        db.dispose()

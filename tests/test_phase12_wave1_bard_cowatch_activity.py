"""Phase 12 Wave 1 tests: Bard mode, Co-Watch sync, ephemeral Steam activity & carry-over fix."""

from __future__ import annotations

import base64
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import Base, CustomJukeboxTrack, ServerSettings, User
from campfire_server.db.models import Channel, FederatedGuestGrant, FederatedPeer
from campfire_server.main import create_app
from campfire_server.pqc import (
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomManifestRegistry, RoomStateManager
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.ws_hub import AppWsHub


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class _AsyncSessionAdapter:
    def __init__(self, sync_session: SyncSession) -> None:
        self._s = sync_session

    def get_bind(self) -> Any:
        return self._s.get_bind()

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

    @asynccontextmanager
    async def begin_nested(self):
        nested = self._s.begin_nested()
        try:
            yield nested
            nested.commit()
        except Exception:
            nested.rollback()
            raise


def _make_session_factory(engine: Engine):
    @asynccontextmanager
    async def _factory():
        session = SyncSession(engine, expire_on_commit=False)
        adapter = _AsyncSessionAdapter(session)
        try:
            yield adapter
        finally:
            session.close()

    return _factory


class _FakeLiveKitService:
    def __init__(self) -> None:
        self.removed_participants: list[tuple[str, str]] = []
        self.updated_attributes: list[tuple[str, str, dict[str, str]]] = []
        self.verified_event: Any = None

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    def mint_join_token(self, **kwargs: Any) -> str:
        return f"lk-token-{kwargs.get('user_id')}"

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed_participants.append((room_name, identity))

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        self.updated_attributes.append((room_name, identity, dict(attributes)))

    async def list_participants(self, room_name: str) -> list[Any]:
        return []

    async def mute_published_track(
        self, room_name: str, identity: str, track_sid: str, muted: bool
    ) -> None:
        return None

    def verify_webhook(self, body: bytes, auth_header: str) -> Any:
        if self.verified_event is not None:
            return self.verified_event
        raise ValueError("no event configured")

    async def aclose(self) -> None:
        return None


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.channel_events: list[dict[str, Any]] = []
        self.user_events: list[dict[str, Any]] = []

    async def broadcast_channel(
        self,
        channel_id: str | UUID,
        member_user_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        self.channel_events.append(
            {
                "channel_id": str(channel_id).lower(),
                "member_user_ids": (
                    {str(u).lower() for u in member_user_ids}
                    if member_user_ids is not None
                    else None
                ),
                "type": event_type,
                "payload": payload,
                "exclude_user_id": str(exclude_user_id).lower() if exclude_user_id else None,
            }
        )
        return await super().broadcast_channel(
            channel_id,
            member_user_ids,
            event_type,
            payload,
            exclude_user_id=exclude_user_id,
        )

    async def send_to_users(
        self,
        user_ids: list[str | UUID] | set[str] | set[UUID],
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        self.user_events.append(
            {
                "user_ids": {str(u).lower() for u in user_ids},
                "type": event_type,
                "payload": payload,
            }
        )
        return await super().send_to_users(user_ids, event_type, payload)


def _make_device_bundle(device_id: UUID | None = None) -> dict[str, Any]:
    did = device_id or uuid4()
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    msg = build_device_self_sig_message(str(did), sig_kp.public_key, kem_kp.public_key)
    self_sig = sig_sign(sig_kp.private_key, msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    return {
        "device_id": did,
        "ik_sig_pub": sig_kp.public_key,
        "ik_sig_priv": sig_kp.private_key,
        "dk_kem_pub": kem_kp.public_key,
        "dk_kem_priv": kem_kp.private_key,
        "device_self_sig": self_sig,
    }


def _register_user(
    client: TestClient,
    username: str,
    bundle: dict[str, Any],
    *,
    invite_code: str | None = None,
    promote_engine: Engine | None = None,
    role: str | None = None,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "username": username,
        "display_name": username.title(),
        "auth_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
        "auth_secret_b64": _b64(os.urandom(ARGON2_HASH_LEN)),
        "recovery_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
        "recovery_auth_secret_b64": _b64(os.urandom(ARGON2_HASH_LEN)),
        "device_id": str(bundle["device_id"]),
        "device_label_ciphertext": _b64(b"device-label-ct-0001"),
        "ik_sig_pub": _b64(bundle["ik_sig_pub"]),
        "dk_kem_pub": _b64(bundle["dk_kem_pub"]),
        "device_self_sig": _b64(bundle["device_self_sig"]),
        "key_backup": {
            "kdf_params_json": DEFAULT_KDF_PARAMS,
            "password_wrapped_vault": _b64(os.urandom(64)),
            "recovery_wrapped_vault": _b64(os.urandom(64)),
        },
    }
    if invite_code is not None:
        payload["invite_code"] = invite_code
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201, resp.text
    data = resp.json()
    if promote_engine is not None and role is not None:
        with SyncSession(promote_engine) as s:
            u = s.get(User, UUID(data["user"]["id"]))
            assert u is not None
            u.role = role
            s.commit()
    return data


def _create_invite(client: TestClient, owner_token: str) -> str:
    resp = client.post("/api/v1/invites", json={"max_uses": 5}, headers=_bearer(owner_token))
    assert resp.status_code == 201, resp.text
    return resp.json()["code"]


def _ws_auth(ws: Any, token: str) -> dict[str, Any]:
    ws.send_text(json.dumps({"type": "auth", "token": token}))
    msg = ws.receive_json()
    assert msg["type"] == "auth_ok", msg
    return msg


def _drain_until(ws: Any, event_type: str, *, max_frames: int = 20) -> dict[str, Any]:
    seen: list[dict[str, Any]] = []
    for _ in range(max_frames):
        msg = ws.receive_json()
        seen.append(msg)
        if msg.get("type") == event_type:
            return msg
    raise AssertionError(f"Did not receive '{event_type}' in {max_frames} frames; saw: {seen}")


def _build_env(tmp_path: Path, *, max_stream_bitrate_kbps: int = 4500) -> dict[str, Any]:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _set_sqlite_pragma(dbapi_connection: Any, _connection_record: Any) -> None:
        cur = dbapi_connection.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    with SyncSession(engine) as s:
        s.add(
            ServerSettings(
                id=1,
                community_name="Wave1 Campfire",
                server_sig_public_key=b"\x01" * 32,
                encrypted_server_secrets=b"\x00",
                require_invite=False,
                max_upload_bytes=10 * 1024 * 1024,
                user_quota_bytes=50 * 1024 * 1024,
                max_stream_bitrate_kbps=max_stream_bitrate_kbps,
                max_concurrent_streams=4,
            )
        )
        s.commit()

    session_factory = _make_session_factory(engine)
    lk = _FakeLiveKitService()
    ws_hub = _RecordingWsHub()
    room_state = RoomStateManager()
    manifests = RoomManifestRegistry()
    cfg = Settings(
        secret_key=secrets.token_hex(32),
        uploads_dir=tmp_path / "uploads",
        livekit_api_key="testkey",
        livekit_api_secret="testsecret" * 4,
        livekit_public_url="wss://lk.test",
        require_invite=False,
        dev_mode=False,
    )
    app = create_app(
        cfg,
        session_factory=session_factory,
        livekit_service=lk,
        room_manifests=manifests,
        room_state=room_state,
        ws_hub=ws_hub,
    )
    return {
        "app": app,
        "engine": engine,
        "session_factory": session_factory,
        "lk": lk,
        "ws_hub": ws_hub,
        "room_state": room_state,
        "manifests": manifests,
    }


def _create_bot_token(client: TestClient, owner_token: str, channel_id: str) -> str:
    b_resp = client.post(
        "/api/v1/admin/bots",
        json={"username": f"bot_{uuid4().hex[:6]}", "display_name": "Helper Bot"},
        headers=_bearer(owner_token),
    )
    assert b_resp.status_code == 201, b_resp.text
    bot_data = b_resp.json()
    bot_id = bot_data["bot"]["id"]
    device_id = bot_data["device_id"]
    raw_token = bot_data["token"]
    g_resp = client.post(
        f"/api/v1/admin/bots/{bot_id}/channels/{channel_id}",
        headers=_bearer(owner_token),
    )
    assert g_resp.status_code in (200, 201, 204), g_resp.text
    bot_dev = _make_device_bundle(UUID(device_id))
    k_resp = client.post(
        "/api/v1/keys/devices",
        json={
            "device_id": str(bot_dev["device_id"]),
            "device_label_ciphertext": _b64(b"bot-device-label"),
            "ik_sig_pub": _b64(bot_dev["ik_sig_pub"]),
            "dk_kem_pub": _b64(bot_dev["dk_kem_pub"]),
            "device_self_sig": _b64(bot_dev["device_self_sig"]),
        },
        headers=_bearer(raw_token),
    )
    assert k_resp.status_code in (200, 201), k_resp.text
    return raw_token


def _seed_jukebox_track(engine: Engine, channel_id: UUID | None, creator_id: UUID) -> UUID:
    track_id = uuid4()
    dev_id = uuid4()
    with SyncSession(engine) as s:
        s.add(
            CustomJukeboxTrack(
                id=track_id,
                channel_id=channel_id,
                title_ciphertext=b"enc-title",
                title_nonce=b"\x01" * 12,
                duration_ms=180_000,
                storage_uuid_path=None,
                ciphertext_byte_size=0,
                epoch=1,
                wrapped_fek=b"\x02" * 48,
                nonce=b"\x03" * 12,
                blob_sha384="a" * 96,
                sender_device_id=dev_id,
                sender_sig=b"\x04" * 64,
                created_by=creator_id,
                created_at=datetime.now(UTC),
            )
        )
        s.commit()
    return track_id


def test_capabilities_and_zero_db_persistence(tmp_path: Path) -> None:
    env = _build_env(tmp_path)
    with TestClient(env["app"]) as client:
        info = client.get("/api/v1/info")
        assert info.status_code == 200
        caps = set(info.json()["capabilities"])
        assert {"bard_mode", "cowatch_sync", "ephemeral_activity"}.issubset(caps)

    # Zero PostgreSQL/SQLAlchemy tables or columns for activity/bard/cowatch.
    for table_name, table in Base.metadata.tables.items():
        lower_tbl = table_name.lower()
        assert "activity" not in lower_tbl
        assert "bard" not in lower_tbl
        assert "cowatch" not in lower_tbl
        for col in table.columns:
            lower_col = col.name.lower()
            assert "activity" not in lower_col
            assert "bard_" not in lower_col
            assert "cowatch" not in lower_col


def test_bard_queue_crud_validation_cap_and_leave_cleanup(tmp_path: Path) -> None:
    env = _build_env(tmp_path)
    ws_hub: _RecordingWsHub = env["ws_hub"]
    with TestClient(env["app"]) as client:
        owner_b = _make_device_bundle()
        owner = _register_user(
            client, "owner_bard", owner_b, promote_engine=env["engine"], role="owner"
        )
        owner_tok = owner["access_token"]
        owner_id = owner["user"]["id"]

        inv = _create_invite(client, owner_tok)
        alice_b = _make_device_bundle()
        alice = _register_user(client, "alice_bard", alice_b, invite_code=inv)
        alice_tok = alice["access_token"]
        alice_id = alice["user"]["id"]

        bob_b = _make_device_bundle()
        bob = _register_user(client, "bob_bard", bob_b, invite_code=inv)
        bob_tok = bob["access_token"]

        ch_resp = client.post(
            "/api/v1/channels",
            json={"name": "bard-room", "type": "campfire"},
            headers=_bearer(owner_tok),
        )
        assert ch_resp.status_code == 201, ch_resp.text
        ch_id = ch_resp.json()["id"]

        bot_tok = _create_bot_token(client, owner_tok, ch_id)
        assert (
            client.get(f"/api/v1/channels/{ch_id}/media-sync", headers=_bearer(bot_tok)).status_code
            == 403
        )

        # Not in room -> 409 on enqueue.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={"source_kind": "local_stream", "duration_ms": 5000},
                headers=_bearer(alice_tok),
            ).status_code
            == 409
        )

        # Join alice, bob, owner.
        for tok in (owner_tok, alice_tok, bob_tok):
            jr = client.post(f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(tok))
            assert jr.status_code == 200, jr.text
            assert "bard" in jr.json()["room_snapshot"]
            assert "cowatch" in jr.json()["room_snapshot"]

        # Jukebox requires track_id, nonexistent track -> 404.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={"source_kind": "jukebox", "duration_ms": 1000},
                headers=_bearer(alice_tok),
            ).status_code
            == 422
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={
                    "source_kind": "jukebox",
                    "jukebox_track_id": str(uuid4()),
                    "duration_ms": 1000,
                },
                headers=_bearer(alice_tok),
            ).status_code
            == 404
        )
        # local_stream rejects jukebox_track_id.
        track_id = _seed_jukebox_track(env["engine"], UUID(ch_id), UUID(owner_id))
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={
                    "source_kind": "local_stream",
                    "jukebox_track_id": str(track_id),
                    "duration_ms": 1000,
                },
                headers=_bearer(alice_tok),
            ).status_code
            == 422
        )

        # Reject external URLs in title_ciphertext.
        for bad in (
            "http://example.com/song.mp3",
            "HTTPS://cdn.test/track",
            "rtsp://stream.local/live",
            "file:///tmp/secret.ogg",
            "Check out YouTube mix",
            "open Spotify playlist",
        ):
            r = client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={"source_kind": "local_stream", "title_ciphertext": bad, "duration_ms": 5000},
                headers=_bearer(alice_tok),
            )
            assert r.status_code == 422, f"Expected 422 for {bad}, got {r.status_code}"

        # Enqueue valid jukebox track + local_stream.
        q1 = client.post(
            f"/api/v1/channels/{ch_id}/bard/queue",
            json={
                "source_kind": "jukebox",
                "jukebox_track_id": str(track_id),
                "title_ciphertext": "b64:YWJjZGVm",
                "duration_ms": 180000,
            },
            headers=_bearer(alice_tok),
        )
        assert q1.status_code == 200, q1.text
        item1_id = q1.json()["bard"]["queue"][0]["item_id"]

        q2 = client.post(
            f"/api/v1/channels/{ch_id}/bard/queue",
            json={
                "source_kind": "local_stream",
                "title_ciphertext": "b64:MTIzNDU2",
                "duration_ms": 120000,
            },
            headers=_bearer(alice_tok),
        )
        assert q2.status_code == 200
        item2_id = q2.json()["bard"]["queue"][1]["item_id"]

        # Bob (neither queued-by, controller, nor staff) cannot delete Alice's item.
        assert (
            client.delete(
                f"/api/v1/channels/{ch_id}/bard/queue/{item1_id}",
                headers=_bearer(bob_tok),
            ).status_code
            == 403
        )
        # Alice enables + plays -> becomes controller.
        t_en = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "enable"},
            headers=_bearer(alice_tok),
        )
        assert t_en.status_code == 200
        assert t_en.json()["bard"]["enabled"] is True
        assert t_en.json()["bard"]["controller_user_id"] == alice_id

        t_pl = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "play"},
            headers=_bearer(alice_tok),
        )
        assert t_pl.status_code == 200
        assert t_pl.json()["bard"]["playing"] is True

        # Bob cannot pause while Alice holds aux.
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/bard/transport",
                json={"action": "pause"},
                headers=_bearer(bob_tok),
            ).status_code
            == 403
        )

        # Seek, next, prev.
        t_sk = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "seek", "position_ms": 42000},
            headers=_bearer(alice_tok),
        )
        assert t_sk.status_code == 200
        assert t_sk.json()["bard"]["position_ms"] == 42000

        t_nx = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "next"},
            headers=_bearer(alice_tok),
        )
        assert t_nx.status_code == 200
        assert t_nx.json()["bard"]["current_index"] == 1
        assert t_nx.json()["bard"]["position_ms"] == 0

        t_pv = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "prev"},
            headers=_bearer(alice_tok),
        )
        assert t_pv.status_code == 200
        assert t_pv.json()["bard"]["current_index"] == 0

        # Controller leave clears controller_user_id, pauses, broadcasts bard_state_updated.
        ws_hub.channel_events.clear()
        lv = client.post(f"/api/v1/channels/{ch_id}/leave", headers=_bearer(alice_tok))
        assert lv.status_code == 200
        bard_events = [e for e in ws_hub.channel_events if e["type"] == "bard_state_updated"]
        assert bard_events
        assert bard_events[-1]["payload"]["bard"]["controller_user_id"] is None
        assert bard_events[-1]["payload"]["bard"]["playing"] is False

        # Bob claims aux and deletes item2 (as controller).
        ca = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "claim_aux"},
            headers=_bearer(bob_tok),
        )
        assert ca.status_code == 200
        assert ca.json()["bard"]["controller_user_id"] == bob["user"]["id"]

        d2 = client.delete(
            f"/api/v1/channels/{ch_id}/bard/queue/{item2_id}",
            headers=_bearer(bob_tok),
        )
        assert d2.status_code == 200
        assert len(d2.json()["bard"]["queue"]) == 1

        # Missing item -> 404.
        assert (
            client.delete(
                f"/api/v1/channels/{ch_id}/bard/queue/{uuid4()}",
                headers=_bearer(bob_tok),
            ).status_code
            == 404
        )

        # Fill queue to 50 items across bob & owner -> 51st returns 409.
        for i in range(25):
            r = client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={"source_kind": "local_stream", "duration_ms": 1000 + i},
                headers=_bearer(bob_tok),
            )
            assert r.status_code == 200, f"Bob failed at {i}: {r.text}"
        for i in range(24):
            r = client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={"source_kind": "local_stream", "duration_ms": 2000 + i},
                headers=_bearer(owner_tok),
            )
            assert r.status_code == 200, f"Owner failed at {i}: {r.text}"
        over = client.post(
            f"/api/v1/channels/{ch_id}/bard/queue",
            json={"source_kind": "local_stream", "duration_ms": 9999},
            headers=_bearer(bob_tok),
        )
        assert over.status_code == 409

        # Clear + disable.
        cl = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "clear"},
            headers=_bearer(bob_tok),
        )
        assert cl.status_code == 200
        assert cl.json()["bard"]["queue"] == []

        ds = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "disable"},
            headers=_bearer(bob_tok),
        )
        assert ds.status_code == 200
        assert ds.json()["bard"]["enabled"] is False
        assert ds.json()["bard"]["controller_user_id"] is None


def test_cowatch_transport_bitrate_clamp_handoff_and_leave(tmp_path: Path) -> None:
    env = _build_env(tmp_path, max_stream_bitrate_kbps=4500)
    ws_hub: _RecordingWsHub = env["ws_hub"]
    with TestClient(env["app"]) as client:
        owner_b = _make_device_bundle()
        owner = _register_user(
            client, "owner_cw", owner_b, promote_engine=env["engine"], role="owner"
        )
        owner_tok = owner["access_token"]

        inv = _create_invite(client, owner_tok)
        alice_b = _make_device_bundle()
        alice = _register_user(client, "alice_cw", alice_b, invite_code=inv)
        alice_tok = alice["access_token"]
        alice_id = alice["user"]["id"]

        bob_b = _make_device_bundle()
        bob = _register_user(client, "bob_cw", bob_b, invite_code=inv)
        bob_tok = bob["access_token"]
        bob_id = bob["user"]["id"]

        outsider_b = _make_device_bundle()
        outsider = _register_user(client, "out_cw", outsider_b, invite_code=inv)
        outsider_id = outsider["user"]["id"]

        ch_id = client.post(
            "/api/v1/channels",
            json={"name": "cowatch-room", "type": "campfire"},
            headers=_bearer(owner_tok),
        ).json()["id"]

        for tok in (owner_tok, alice_tok, bob_tok):
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(tok)
                ).status_code
                == 200
            )

        # Start claims presenter & clamps bitrate to ServerSettings.max_stream_bitrate_kbps (4500).
        s_resp = client.put(
            f"/api/v1/channels/{ch_id}/cowatch/transport",
            json={
                "action": "start",
                "surface_id": "Screen_main",
                "requested_bitrate_kbps": 15000,
            },
            headers=_bearer(alice_tok),
        )
        assert s_resp.status_code == 200, s_resp.text
        cw = s_resp.json()["cowatch"]
        assert cw["active"] is True
        assert cw["presenter_user_id"] == alice_id
        assert cw["max_bitrate_kbps"] == 4500

        # Another user cannot start while Alice holds presenter -> 409.
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/cowatch/transport",
                json={"action": "start"},
                headers=_bearer(bob_tok),
            ).status_code
            == 409
        )
        # Non-presenter cannot play/pause/seek -> 403.
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/cowatch/transport",
                json={"action": "play"},
                headers=_bearer(bob_tok),
            ).status_code
            == 403
        )

        # Alice plays and seeks.
        p = client.put(
            f"/api/v1/channels/{ch_id}/cowatch/transport",
            json={"action": "play", "position_ms": 12345, "playback_rate": 1.25},
            headers=_bearer(alice_tok),
        )
        assert p.status_code == 200
        assert p.json()["cowatch"]["playing"] is True
        assert p.json()["cowatch"]["position_ms"] == 12345
        assert p.json()["cowatch"]["playback_rate"] == 1.25

        # Cannot offer handoff to outsider not in room -> 409.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/cowatch/handoff",
                json={"action": "offer", "target_user_id": outsider_id},
                headers=_bearer(alice_tok),
            ).status_code
            == 409
        )

        # Offer -> cancel -> offer -> decline -> offer -> accept.
        o1 = client.post(
            f"/api/v1/channels/{ch_id}/cowatch/handoff",
            json={"action": "offer", "target_user_id": bob_id},
            headers=_bearer(alice_tok),
        )
        assert o1.status_code == 200
        assert o1.json()["cowatch"]["pending_handoff_to_user_id"] == bob_id

        c1 = client.post(
            f"/api/v1/channels/{ch_id}/cowatch/handoff",
            json={"action": "cancel"},
            headers=_bearer(alice_tok),
        )
        assert c1.status_code == 200
        assert c1.json()["cowatch"]["pending_handoff_to_user_id"] is None

        client.post(
            f"/api/v1/channels/{ch_id}/cowatch/handoff",
            json={"action": "offer", "target_user_id": bob_id},
            headers=_bearer(alice_tok),
        )
        d1 = client.post(
            f"/api/v1/channels/{ch_id}/cowatch/handoff",
            json={"action": "decline"},
            headers=_bearer(bob_tok),
        )
        assert d1.status_code == 200
        assert d1.json()["cowatch"]["pending_handoff_to_user_id"] is None
        assert d1.json()["cowatch"]["presenter_user_id"] == alice_id

        client.post(
            f"/api/v1/channels/{ch_id}/cowatch/handoff",
            json={"action": "offer", "target_user_id": bob_id},
            headers=_bearer(alice_tok),
        )
        a1 = client.post(
            f"/api/v1/channels/{ch_id}/cowatch/handoff",
            json={"action": "accept"},
            headers=_bearer(bob_tok),
        )
        assert a1.status_code == 200
        accepted_cw = a1.json()["cowatch"]
        assert accepted_cw["presenter_user_id"] == bob_id
        assert accepted_cw["pending_handoff_to_user_id"] is None
        assert accepted_cw["position_ms"] == 12345
        assert accepted_cw["playing"] is False
        assert accepted_cw["max_bitrate_kbps"] <= 4500

        # GET /media-sync reflects current state.
        ms = client.get(f"/api/v1/channels/{ch_id}/media-sync", headers=_bearer(owner_tok))
        assert ms.status_code == 200
        assert ms.json()["cowatch"]["presenter_user_id"] == bob_id

        # Presenter leave deactivates Co-Watch & broadcasts cowatch_state_updated.
        ws_hub.channel_events.clear()
        lv = client.post(f"/api/v1/channels/{ch_id}/leave", headers=_bearer(bob_tok))
        assert lv.status_code == 200
        cw_events = [e for e in ws_hub.channel_events if e["type"] == "cowatch_state_updated"]
        assert cw_events
        assert cw_events[-1]["payload"]["cowatch"]["active"] is False
        assert cw_events[-1]["payload"]["cowatch"]["presenter_user_id"] is None


def test_ephemeral_steam_activity_visibility_blocks_killswitch_and_hydration(
    tmp_path: Path,
) -> None:
    env = _build_env(tmp_path)
    with TestClient(env["app"]) as client:
        owner_b = _make_device_bundle()
        owner = _register_user(
            client, "alice_act", owner_b, promote_engine=env["engine"], role="owner"
        )
        alice_tok = owner["access_token"]
        alice_id = owner["user"]["id"]

        inv = _create_invite(client, alice_tok)
        friend_b = _make_device_bundle()
        friend = _register_user(client, "friend_act", friend_b, invite_code=inv)
        friend_tok = friend["access_token"]

        peer_b = _make_device_bundle()
        peer = _register_user(client, "peer_act", peer_b, invite_code=inv)
        peer_tok = peer["access_token"]

        blocked_b = _make_device_bundle()
        blocked = _register_user(client, "blocked_act", blocked_b, invite_code=inv)
        blocked_tok = blocked["access_token"]
        blocked_id = blocked["user"]["id"]

        # Create public campfire channel.
        ch_id = client.post(
            "/api/v1/channels",
            json={"name": "act-room", "type": "campfire"},
            headers=_bearer(alice_tok),
        ).json()["id"]

        # Establish friendship Alice <-> Friend.
        client.post(
            "/api/v1/friends/request",
            json={"handle": "friend_act"},
            headers=_bearer(alice_tok),
        )
        assert (
            client.post(
                f"/api/v1/friends/{alice_id}/accept",
                headers=_bearer(friend_tok),
            ).status_code
            == 200
        )

        # Establish block Alice -> Blocked.
        assert (
            client.post(
                f"/api/v1/friends/{blocked_id}/block",
                headers=_bearer(alice_tok),
            ).status_code
            == 200
        )

        # Bot rejected over WS.
        bot_tok = _create_bot_token(client, alice_tok, ch_id)
        with client.websocket_connect("/api/v1/ws") as bot_ws:
            _ws_auth(bot_ws, bot_tok)
            bot_ws.send_text(
                json.dumps(
                    {
                        "type": "set_activity",
                        "activity": {"title": "Half-Life 2", "app_id": 220},
                        "visibility": "all_communities",
                    }
                )
            )
            err = _drain_until(bot_ws, "error")
            assert err["code"] == "forbidden"

        with (
            client.websocket_connect("/api/v1/ws") as alice_ws,
            client.websocket_connect("/api/v1/ws") as friend_ws,
            client.websocket_connect("/api/v1/ws") as peer_ws,
            client.websocket_connect("/api/v1/ws") as blocked_ws,
        ):
            _ws_auth(alice_ws, alice_tok)
            _ws_auth(friend_ws, friend_tok)
            _ws_auth(peer_ws, peer_tok)
            _ws_auth(blocked_ws, blocked_tok)

            # All subscribe to the same channel so non-friend peer is a channel peer.
            for ws in (alice_ws, friend_ws, peer_ws, blocked_ws):
                ws.send_text(json.dumps({"type": "subscribe_channel", "channel_id": ch_id}))
                _drain_until(ws, "subscribed")

            # friends_only: Friend gets it, Peer & Blocked do NOT.
            alice_ws.send_text(
                json.dumps(
                    {
                        "type": "set_activity",
                        "activity": {"title": "Elden\x00 Ring\n", "app_id": 1245620},
                        "visibility": "friends_only",
                    }
                )
            )
            self_evt = _drain_until(alice_ws, "activity_updated")
            assert self_evt["payload"]["activity"]["title"] == "Elden Ring"
            assert self_evt["payload"]["activity"]["app_id"] == 1245620

            friend_evt = _drain_until(friend_ws, "activity_updated")
            assert friend_evt["payload"]["user_id"] == alice_id
            assert friend_evt["payload"]["activity"]["title"] == "Elden Ring"

            # Verify GET /api/v1/friends hydrates activity for accepted friend only.
            fr_list = client.get("/api/v1/friends", headers=_bearer(friend_tok)).json()
            alice_row = next(r for r in fr_list if r["peer_user_id"] == alice_id)
            assert alice_row["activity"]["title"] == "Elden Ring"

            # Verify room_snapshot hydration honors friends_only.
            for tok in (alice_tok, friend_tok, peer_tok, blocked_tok):
                client.post(f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(tok))
            # Mark joined via hub/room_state directly so occupants appear in snapshot.
            import asyncio

            asyncio.run(env["room_state"].mark_joined(ch_id, alice_id, {"display_name": "Alice"}))
            peer_join = client.post(
                f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(peer_tok)
            ).json()
            alice_occ_for_peer = next(
                o for o in peer_join["room_snapshot"]["occupants"] if o["user_id"] == alice_id
            )
            assert alice_occ_for_peer["activity"] is None

            friend_join = client.post(
                f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(friend_tok)
            ).json()
            alice_occ_for_friend = next(
                o for o in friend_join["room_snapshot"]["occupants"] if o["user_id"] == alice_id
            )
            assert alice_occ_for_friend["activity"]["title"] == "Elden Ring"

            # Blocked viewer never sees even all_communities.
            alice_ws.send_text(
                json.dumps(
                    {
                        "type": "set_activity",
                        "activity": {"title": "Portal 2", "app_id": 620},
                        "visibility": "all_communities",
                    }
                )
            )
            _drain_until(alice_ws, "activity_updated")
            _drain_until(friend_ws, "activity_updated")
            peer_evt = _drain_until(peer_ws, "activity_updated")
            assert peer_evt["payload"]["activity"]["title"] == "Portal 2"

            blocked_join = client.post(
                f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(blocked_tok)
            ).json()
            alice_occ_for_blocked = next(
                o for o in blocked_join["room_snapshot"]["occupants"] if o["user_id"] == alice_id
            )
            assert alice_occ_for_blocked["activity"] is None

            # Verify downgrade from all_communities -> friends_only clears non-friend peer.
            alice_ws.send_text(
                json.dumps(
                    {
                        "type": "set_activity",
                        "activity": {"title": "Portal 2", "app_id": 620},
                        "visibility": "friends_only",
                    }
                )
            )
            _drain_until(alice_ws, "activity_updated")
            _drain_until(friend_ws, "activity_updated")
            peer_clear = _drain_until(peer_ws, "activity_updated")
            assert peer_clear["payload"]["user_id"] == alice_id
            assert peer_clear["payload"]["activity"] is None

            # Hit activity rate limit (limit=10/30s) then verify instant kill switch bypasses it!
            got_rate_limited = False
            for i in range(12):
                alice_ws.send_text(
                    json.dumps(
                        {
                            "type": "set_activity",
                            "activity": {"title": f"Game {i}", "app_id": 100 + i},
                            "visibility": "friends_only",
                        }
                    )
                )
                resp = alice_ws.receive_json()
                if resp.get("type") == "error" and resp.get("code") == "rate_limited":
                    got_rate_limited = True
                    break
            assert got_rate_limited

            # Instant kill switch MUST succeed immediately even while rate-limited!
            alice_ws.send_text(json.dumps({"type": "set_activity", "activity": None}))
            assert env["ws_hub"].get_activity(alice_id) is None

            # Verify blocked friend never gets presence/activity on GET /api/v1/friends.
            alice_friends = client.get("/api/v1/friends", headers=_bearer(alice_tok)).json()
            b_row = next(r for r in alice_friends if r["peer_user_id"] == blocked_id)
            assert b_row["activity"] is None

        # After WS disconnect, activity is auto-cleared.
        assert env["ws_hub"].get_activity(alice_id) is None

        # Verify peer and blocked user never received friends_only "Elden Ring".
        peer_id = peer["user"]["id"].lower()
        blocked_id_l = blocked_id.lower()
        for evt in env["ws_hub"].user_events:
            if evt["type"] == "activity_updated" and evt["payload"].get("activity"):
                title = evt["payload"]["activity"].get("title")
                if title == "Elden Ring":
                    assert peer_id not in evt["user_ids"]
                    assert blocked_id_l not in evt["user_ids"]
                if title == "Portal 2":
                    assert blocked_id_l not in evt["user_ids"]

        # Also test disconnect auto-clear broadcasts activity: None to active friend.
        friend_id_l = friend["user"]["id"]
        with client.websocket_connect("/api/v1/ws") as alice_ws2:
            _ws_auth(alice_ws2, alice_tok)
            with client.websocket_connect("/api/v1/ws") as friend_ws2:
                _ws_auth(friend_ws2, friend_tok)
                friend_ws2.send_text(
                    json.dumps(
                        {
                            "type": "set_activity",
                            "activity": {"title": "Factorio", "app_id": 427520},
                            "visibility": "friends_only",
                        }
                    )
                )
                _drain_until(friend_ws2, "activity_updated")
                evt = _drain_until(alice_ws2, "activity_updated")
                assert evt["payload"]["activity"]["title"] == "Factorio"
            disc_evt = _drain_until(alice_ws2, "activity_updated")
            assert disc_evt["payload"]["user_id"] == friend_id_l
            assert disc_evt["payload"]["activity"] is None


def test_flip_to_private_broadcasts_booth_bard_and_cowatch_cleanup(tmp_path: Path) -> None:
    env = _build_env(tmp_path)
    ws_hub: _RecordingWsHub = env["ws_hub"]
    with TestClient(env["app"]) as client:
        owner_b = _make_device_bundle()
        owner = _register_user(
            client, "owner_flip", owner_b, promote_engine=env["engine"], role="owner"
        )
        owner_tok = owner["access_token"]

        inv = _create_invite(client, owner_tok)
        guest_b = _make_device_bundle()
        guest = _register_user(client, "evicted_flip", guest_b, invite_code=inv)
        guest_tok = guest["access_token"]
        guest_id = guest["user"]["id"]

        ch_id = client.post(
            "/api/v1/channels",
            json={"name": "flip-room", "type": "campfire", "is_private": False},
            headers=_bearer(owner_tok),
        ).json()["id"]

        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(guest_tok)
            ).status_code
            == 200
        )
        # Put evicted user into booth + Bard controller + Co-Watch presenter.
        import asyncio

        room_state: RoomStateManager = env["room_state"]
        asyncio.run(room_state.enter_booth(ch_id, guest_id, "booth_1"))
        asyncio.run(room_state.bard_transport(ch_id, guest_id, "enable"))
        asyncio.run(room_state.cowatch_transport(ch_id, guest_id, "start"))

        ws_hub.channel_events.clear()
        patch_resp = client.patch(
            f"/api/v1/channels/{ch_id}",
            json={"is_private": True},
            headers=_bearer(owner_tok),
        )
        assert patch_resp.status_code == 200, patch_resp.text

        ev_types = [e["type"] for e in ws_hub.channel_events]
        assert "booth_state_changed" in ev_types
        assert "bard_state_updated" in ev_types
        assert "cowatch_state_updated" in ev_types

        booth_evt = next(e for e in ws_hub.channel_events if e["type"] == "booth_state_changed")
        assert booth_evt["payload"]["booth_id"] == "booth_1"
        assert booth_evt["payload"]["action"] == "leave"

        bard_evt = next(e for e in ws_hub.channel_events if e["type"] == "bard_state_updated")
        assert bard_evt["payload"]["bard"]["controller_user_id"] is None

        cw_evt = next(e for e in ws_hub.channel_events if e["type"] == "cowatch_state_updated")
        assert cw_evt["payload"]["cowatch"]["active"] is False


def test_multitab_ws_disconnect_and_forced_disconnect_user_activity_cleanup(
    tmp_path: Path,
) -> None:
    import asyncio

    env = _build_env(tmp_path)
    ws_hub: _RecordingWsHub = env["ws_hub"]
    with TestClient(env["app"]) as client:
        owner_b = _make_device_bundle()
        owner = _register_user(
            client, "owner_mt", owner_b, promote_engine=env["engine"], role="owner"
        )
        owner_tok = owner["access_token"]
        owner_id = owner["user"]["id"]

        inv = _create_invite(client, owner_tok)
        friend_b = _make_device_bundle()
        friend = _register_user(client, "friend_mt", friend_b, invite_code=inv)
        friend_tok = friend["access_token"]

        blocked_b = _make_device_bundle()
        blocked = _register_user(client, "blocked_mt", blocked_b, invite_code=inv)
        blocked_tok = blocked["access_token"]
        blocked_id = blocked["user"]["id"]

        ch_id = client.post(
            "/api/v1/channels",
            json={"name": "mt-room", "type": "campfire"},
            headers=_bearer(owner_tok),
        ).json()["id"]

        # Friendship owner <-> friend.
        client.post(
            "/api/v1/friends/request",
            json={"handle": "friend_mt"},
            headers=_bearer(owner_tok),
        )
        assert (
            client.post(
                f"/api/v1/friends/{owner_id}/accept",
                headers=_bearer(friend_tok),
            ).status_code
            == 200
        )

        # Multi-tab: open tab1 + tab2 for owner; closing tab1 preserves activity.
        with client.websocket_connect("/api/v1/ws") as friend_ws:
            _ws_auth(friend_ws, friend_tok)
            tab1_cm = client.websocket_connect("/api/v1/ws")
            tab2_cm = client.websocket_connect("/api/v1/ws")
            tab1 = tab1_cm.__enter__()
            tab2 = tab2_cm.__enter__()
            try:
                _ws_auth(tab1, owner_tok)
                _ws_auth(tab2, owner_tok)
                tab1.send_text(
                    json.dumps(
                        {
                            "type": "set_activity",
                            "activity": {"title": "Balatro", "app_id": 2379780},
                            "visibility": "friends_only",
                        }
                    )
                )
                _drain_until(tab1, "activity_updated")
                f_evt = _drain_until(friend_ws, "activity_updated")
                assert f_evt["payload"]["activity"]["title"] == "Balatro"

                # Close tab1 first; tab2 is STILL connected -> activity must persist.
                tab1_cm.__exit__(None, None, None)
                tab1_cm = None
                assert ws_hub.get_activity(owner_id) is not None
                assert ws_hub.connection_count(owner_id) == 1
            finally:
                if tab1_cm is not None:
                    tab1_cm.__exit__(None, None, None)
                tab2_cm.__exit__(None, None, None)

            # Closing tab2 (last socket) clears activity & broadcasts activity: None.
            assert ws_hub.get_activity(owner_id) is None
            assert ws_hub.get_activity_audience(owner_id) == set()
            clr_evt = _drain_until(friend_ws, "activity_updated")
            assert clr_evt["payload"]["user_id"] == owner_id
            assert clr_evt["payload"]["activity"] is None

        # Forced disconnect_user() clears _activity_audience and broadcasts activity: None,
        # while excluding blocked users and bots.
        bot_tok = _create_bot_token(client, owner_tok, ch_id)
        with (
            client.websocket_connect("/api/v1/ws") as owner_ws,
            client.websocket_connect("/api/v1/ws") as friend_ws,
            client.websocket_connect("/api/v1/ws") as blocked_ws,
            client.websocket_connect("/api/v1/ws") as bot_ws,
        ):
            _ws_auth(owner_ws, owner_tok)
            _ws_auth(friend_ws, friend_tok)
            _ws_auth(blocked_ws, blocked_tok)
            _ws_auth(bot_ws, bot_tok)

            for ws in (owner_ws, friend_ws, blocked_ws):
                ws.send_text(json.dumps({"type": "subscribe_channel", "channel_id": ch_id}))
                _drain_until(ws, "subscribed")

            owner_ws.send_text(
                json.dumps(
                    {
                        "type": "set_activity",
                        "activity": {"title": "Hades II", "app_id": 1145350},
                        "visibility": "all_communities",
                    }
                )
            )
            _drain_until(owner_ws, "activity_updated")
            _drain_until(friend_ws, "activity_updated")
            _drain_until(blocked_ws, "activity_updated")

            # Block AFTER blocked_ws was in the audience, and verify block clears audience & sends
            # activity_updated: null immediately.
            ws_hub.user_events.clear()
            b_resp = client.post(
                f"/api/v1/friends/{blocked_id}/block",
                headers=_bearer(owner_tok),
            )
            assert b_resp.status_code == 200
            blk_clear = _drain_until(blocked_ws, "activity_updated")
            assert blk_clear["payload"]["user_id"] == owner_id
            assert blk_clear["payload"]["activity"] is None

            # Force disconnect_user (e.g., kick/ban/revocation path).
            ws_hub.user_events.clear()
            assert ws_hub.get_activity_audience(owner_id)
            closed = asyncio.run(ws_hub.disconnect_user(owner_id, code=4403, reason="kicked"))
            assert closed == 1
            assert ws_hub.get_activity(owner_id) is None
            assert ws_hub.get_activity_audience(owner_id) == set()

            f_clear = _drain_until(friend_ws, "activity_updated")
            assert f_clear["payload"]["user_id"] == owner_id
            assert f_clear["payload"]["activity"] is None

            for evt in ws_hub.user_events:
                if evt["type"] == "activity_updated" and evt["payload"]["user_id"] == owner_id:
                    assert blocked_id.lower() not in evt["user_ids"]
                    assert not (evt["user_ids"] & ws_hub.bot_user_ids())


def test_bard_claim_aux_guards_guest_restriction_remove_edges_and_pause_clamp(
    tmp_path: Path,
) -> None:
    import asyncio

    env = _build_env(tmp_path)
    with TestClient(env["app"]) as client:
        owner_b = _make_device_bundle()
        owner = _register_user(
            client, "owner_bg", owner_b, promote_engine=env["engine"], role="owner"
        )
        owner_tok = owner["access_token"]
        owner_id = owner["user"]["id"]

        inv = _create_invite(client, owner_tok)
        alice_b = _make_device_bundle()
        alice = _register_user(client, "alice_bg", alice_b, invite_code=inv)
        alice_tok = alice["access_token"]
        alice_id = alice["user"]["id"]

        bob_b = _make_device_bundle()
        bob = _register_user(client, "bob_bg", bob_b, invite_code=inv)
        bob_tok = bob["access_token"]
        bob_id = bob["user"]["id"]

        ch_id = client.post(
            "/api/v1/channels",
            json={"name": "bard-guard", "type": "campfire"},
            headers=_bearer(owner_tok),
        ).json()["id"]

        # Create a visiting federated guest with an active grant to ch_id.
        guest_b = _make_device_bundle()
        guest = _register_user(client, "guest_bg", guest_b, invite_code=inv)
        guest_tok = guest["access_token"]
        guest_id = UUID(guest["user"]["id"])
        with SyncSession(env["engine"]) as s:
            cfg_row = s.get(ServerSettings, 1)
            assert cfg_row is not None
            cfg_row.federation_enabled = True
            s.add(
                FederatedPeer(
                    domain="remote.example",
                    base_url="https://remote.example",
                    community_name="Remote Camp",
                    server_sig_public_key=b"\x02" * 32,
                    fingerprint_sha384="b" * 96,
                    status="peered",
                    allow_campfires=True,
                )
            )
            ch_row = s.get(Channel, UUID(ch_id))
            assert ch_row is not None
            ch_row.federation_access = "federated_public"
            gu = s.get(User, guest_id)
            assert gu is not None
            gu.role = "guest"
            gu.is_remote = True
            gu.home_domain = "remote.example"
            s.add(
                FederatedGuestGrant(
                    user_id=guest_id,
                    channel_id=UUID(ch_id),
                    peer_domain="remote.example",
                    min_epoch=1,
                    granted_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            s.commit()

        for tok in (owner_tok, alice_tok, bob_tok, guest_tok):
            r = client.post(f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(tok))
            assert r.status_code == 200, r.text

        # Guest rejected from claim_aux, disable, clear.
        for action in ("claim_aux", "disable", "clear"):
            gr = client.put(
                f"/api/v1/channels/{ch_id}/bard/transport",
                json={"action": action},
                headers=_bearer(guest_tok),
            )
            assert gr.status_code == 403, f"Expected 403 for guest action={action}"

        # Empty-queue next/prev reset safely.
        en = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "enable"},
            headers=_bearer(alice_tok),
        )
        assert en.status_code == 200
        assert en.json()["bard"]["controller_user_id"] == alice_id
        for action in ("next", "prev"):
            rr = client.put(
                f"/api/v1/channels/{ch_id}/bard/transport",
                json={"action": action},
                headers=_bearer(alice_tok),
            )
            assert rr.status_code == 200
            assert rr.json()["bard"]["current_index"] == 0
            assert rr.json()["bard"]["position_ms"] == 0
            assert rr.json()["bard"]["playing"] is False

        # Non-staff Bob cannot hijack claim_aux while Alice is active in room -> 403.
        hijack = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "claim_aux"},
            headers=_bearer(bob_tok),
        )
        assert hijack.status_code == 403

        # Staff owner CAN override claim_aux.
        override = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "claim_aux"},
            headers=_bearer(owner_tok),
        )
        assert override.status_code == 200
        assert override.json()["bard"]["controller_user_id"] == owner_id

        # Enqueue 3 items; test pause position clamp + remove before/at/after current_index.
        ids = []
        for dur in (10_000, 20_000, 30_000):
            qr = client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={"source_kind": "local_stream", "duration_ms": dur},
                headers=_bearer(owner_tok),
            )
            assert qr.status_code == 200
            ids.append(qr.json()["bard"]["queue"][-1]["item_id"])

        client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "play", "queue_index": 1},
            headers=_bearer(owner_tok),
        )
        # Pause clamps position_ms to current track duration (20_000).
        ps = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "pause", "position_ms": 999_999},
            headers=_bearer(owner_tok),
        )
        assert ps.status_code == 200
        assert ps.json()["bard"]["position_ms"] == 20_000

        # Remove AFTER current_index (idx 2 while cur=1) -> cur stays 1.
        r_after = client.delete(
            f"/api/v1/channels/{ch_id}/bard/queue/{ids[2]}",
            headers=_bearer(owner_tok),
        )
        assert r_after.status_code == 200
        assert r_after.json()["bard"]["current_index"] == 1

        # Remove BEFORE current_index (idx 0 while cur=1) -> cur decrements to 0.
        r_before = client.delete(
            f"/api/v1/channels/{ch_id}/bard/queue/{ids[0]}",
            headers=_bearer(owner_tok),
        )
        assert r_before.status_code == 200
        assert r_before.json()["bard"]["current_index"] == 0

        # Re-add item and remove AT current_index (idx 1 -> end of queue) -> cur moves back & stops.
        q_extra = client.post(
            f"/api/v1/channels/{ch_id}/bard/queue",
            json={"source_kind": "local_stream", "duration_ms": 15_000},
            headers=_bearer(owner_tok),
        )
        extra_id = q_extra.json()["bard"]["queue"][-1]["item_id"]
        client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "play", "queue_index": 1},
            headers=_bearer(owner_tok),
        )
        r_at = client.delete(
            f"/api/v1/channels/{ch_id}/bard/queue/{extra_id}",
            headers=_bearer(owner_tok),
        )
        assert r_at.status_code == 200
        assert r_at.json()["bard"]["current_index"] == 0
        assert r_at.json()["bard"]["position_ms"] == 0
        assert r_at.json()["bard"]["playing"] is False

        # After controller leaves, Bob CAN claim_aux.
        leave_owner = client.post(
            f"/api/v1/channels/{ch_id}/leave", headers=_bearer(owner_tok)
        )
        assert leave_owner.status_code == 200
        bob_claim = client.put(
            f"/api/v1/channels/{ch_id}/bard/transport",
            json={"action": "claim_aux"},
            headers=_bearer(bob_tok),
        )
        assert bob_claim.status_code == 200
        assert bob_claim.json()["bard"]["controller_user_id"] == bob_id

        # Validation hardening: rtmp://, youtu.be, control chars, surface_id regex.
        for bad_title in (
            "rtmp://live.example/stream",
            "https://youtu.be/dQw4w9WgXcQ",
            "youtu.be/shortlink",
            "bad\x00title",
            "bad\ntitle",
            "bad\x7ftitle",
            "bad\x85title",
        ):
            vr = client.post(
                f"/api/v1/channels/{ch_id}/bard/queue",
                json={"source_kind": "local_stream", "title_ciphertext": bad_title},
                headers=_bearer(bob_tok),
            )
            assert vr.status_code == 422, f"Expected 422 for {bad_title!r}"

        for bad_surf in ("Screen main", "Screen/1", "Screen\nmain", "Screen\x001", "a;b"):
            sr = client.put(
                f"/api/v1/channels/{ch_id}/cowatch/transport",
                json={"action": "start", "surface_id": bad_surf},
                headers=_bearer(bob_tok),
            )
            assert sr.status_code == 422, f"Expected 422 for surface_id={bad_surf!r}"

        # _hydrate_snapshot_activities sets activity=None when zero occupants have activity.
        asyncio.run(env["room_state"].mark_joined(ch_id, alice_id, {"display_name": "Alice"}))
        snap_resp = client.post(
            f"/api/v1/channels/{ch_id}/join", json={}, headers=_bearer(bob_tok)
        )
        assert snap_resp.status_code == 200
        for occ in snap_resp.json()["room_snapshot"]["occupants"]:
            assert "activity" in occ
            assert occ["activity"] is None


def test_cowatch_pending_handoff_leave_and_expired_reservation_cleanup() -> None:
    import asyncio

    now = [100.0]
    rs = RoomStateManager(clock=lambda: now[0])
    ch = uuid4()
    alice = str(uuid4())
    bob = str(uuid4())

    async def _run() -> None:
        # 1. pending_handoff_to_user_id cleared when target leaves.
        assert await rs.reserve_slot(ch, alice, 4, ttl_s=30.0)
        assert await rs.reserve_slot(ch, bob, 4, ttl_s=30.0)
        await rs.bard_transport(ch, alice, "enable")
        await rs.bard_enqueue(ch, alice, source_kind="local_stream", duration_ms=10_000)
        await rs.bard_transport(ch, alice, "play")
        await rs.cowatch_transport(ch, alice, "start")
        await rs.cowatch_handoff(ch, alice, "offer", target_user_id=bob)

        leave_bob = await rs.mark_left(ch, bob)
        assert leave_bob.cowatch_updated is not None
        assert leave_bob.cowatch_updated["active"] is True
        assert leave_bob.cowatch_updated["presenter_user_id"] == alice
        assert leave_bob.cowatch_updated["pending_handoff_to_user_id"] is None

        # 2. Expired reservation clears orphaned Bard controller (+ pauses) & Co-Watch presenter.
        now[0] = 200.0
        snap = await rs.get_media_sync_snapshot(ch)
        assert snap["bard"]["controller_user_id"] is None
        assert snap["bard"]["playing"] is False
        assert snap["cowatch"]["active"] is False
        assert snap["cowatch"]["presenter_user_id"] is None

        # 3. Expired reservation also clears pending_handoff_to_user_id while presenter stays.
        assert await rs.reserve_slot(ch, alice, 4, ttl_s=30.0)
        await rs.mark_joined(ch, alice)
        assert await rs.reserve_slot(ch, bob, 4, ttl_s=10.0)
        await rs.cowatch_transport(ch, alice, "start")
        await rs.cowatch_handoff(ch, alice, "offer", target_user_id=bob)
        now[0] = 215.0
        snap2 = await rs.get_media_sync_snapshot(ch)
        assert snap2["cowatch"]["active"] is True
        assert snap2["cowatch"]["presenter_user_id"] == alice
        assert snap2["cowatch"]["pending_handoff_to_user_id"] is None

    asyncio.run(_run())


def test_ws_control_rate_limit_kill_switch_hardening(tmp_path: Path) -> None:
    env = _build_env(tmp_path)
    with TestClient(env["app"]) as client:
        owner_b = _make_device_bundle()
        owner = _register_user(
            client, "owner_rl", owner_b, promote_engine=env["engine"], role="owner"
        )
        owner_tok = owner["access_token"]
        owner_id = owner["user"]["id"]

        inv = _create_invite(client, owner_tok)
        guest_b = _make_device_bundle()
        guest = _register_user(client, "guest_rl", guest_b, invite_code=inv)
        guest_tok = guest["access_token"]
        guest_id = UUID(guest["user"]["id"])

        ch_id = client.post(
            "/api/v1/channels",
            json={"name": "rl-room", "type": "campfire"},
            headers=_bearer(owner_tok),
        ).json()["id"]

        with SyncSession(env["engine"]) as s:
            cfg_row = s.get(ServerSettings, 1)
            assert cfg_row is not None
            cfg_row.federation_enabled = True
            s.add(
                FederatedPeer(
                    domain="remote.example",
                    base_url="https://remote.example",
                    community_name="Remote Camp",
                    server_sig_public_key=b"\x02" * 32,
                    fingerprint_sha384="b" * 96,
                    status="peered",
                    allow_campfires=True,
                )
            )
            ch_row = s.get(Channel, UUID(ch_id))
            assert ch_row is not None
            ch_row.federation_access = "federated_public"
            gu = s.get(User, guest_id)
            assert gu is not None
            gu.role = "guest"
            gu.is_remote = True
            gu.home_domain = "remote.example"
            s.add(
                FederatedGuestGrant(
                    user_id=guest_id,
                    channel_id=UUID(ch_id),
                    peer_domain="remote.example",
                    min_epoch=1,
                    granted_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(hours=1),
                )
            )
            s.commit()

        bot_tok = _create_bot_token(client, owner_tok, ch_id)

        # Bot spamming {"type":"set_activity","activity":null} MUST hit ws_control rate_limited.
        with client.websocket_connect("/api/v1/ws") as bot_ws:
            _ws_auth(bot_ws, bot_tok)
            got_rl = False
            for _ in range(35):
                bot_ws.send_text(json.dumps({"type": "set_activity", "activity": None}))
                msg = bot_ws.receive_json()
                if msg.get("type") == "error" and msg.get("code") == "rate_limited":
                    got_rl = True
                    break
            assert got_rl, "Bot must be rate-limited by ws_control on set_activity: null"

        # Guest spamming {"type":"set_activity","activity":null} MUST hit ws_control rate_limited.
        with client.websocket_connect("/api/v1/ws") as guest_ws:
            _ws_auth(guest_ws, guest_tok)
            got_rl = False
            for _ in range(35):
                guest_ws.send_text(json.dumps({"type": "set_activity", "activity": None}))
                msg = guest_ws.receive_json()
                if msg.get("type") == "error" and msg.get("code") == "rate_limited":
                    got_rl = True
                    break
            assert got_rl, "Guest must be rate-limited by ws_control on set_activity: null"

        # Real user WITH active activity can bypass ws_control ONCE to kill-switch,
        # and once cleared, subsequent set_activity: null frames hit rate_limited.
        with client.websocket_connect("/api/v1/ws") as owner_ws:
            _ws_auth(owner_ws, owner_tok)
            owner_ws.send_text(
                json.dumps(
                    {
                        "type": "set_activity",
                        "activity": {"title": "Stardew Valley", "app_id": 413150},
                        "visibility": "friends_only",
                    }
                )
            )
            _drain_until(owner_ws, "activity_updated")
            assert env["ws_hub"].get_activity(owner_id) is not None

            # Exhaust ws_control with pings.
            hit_rl = False
            for _ in range(35):
                owner_ws.send_text(json.dumps({"type": "ping"}))
                msg = owner_ws.receive_json()
                if msg.get("type") == "error" and msg.get("code") == "rate_limited":
                    hit_rl = True
                    break
            assert hit_rl

            # Kill switch succeeds while ws_control is exhausted & activity is active.
            owner_ws.send_text(json.dumps({"type": "set_activity", "activity": None}))
            cleared_msg = _drain_until(owner_ws, "activity_updated")
            assert cleared_msg["payload"]["user_id"] == owner_id
            assert cleared_msg["payload"]["activity"] is None
            assert env["ws_hub"].get_activity(owner_id) is None

            # Once cleared, subsequent set_activity: null frames hit rate_limited.
            owner_ws.send_text(json.dumps({"type": "set_activity", "activity": None}))
            rl_after = owner_ws.receive_json()
            assert rl_after["type"] == "error"
            assert rl_after["code"] == "rate_limited"

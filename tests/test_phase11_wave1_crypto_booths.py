"""Phase 11 Wave 1 tests: Cryptographic Spatial Booths & Graduated Presence Postures."""

from __future__ import annotations

import base64
import json
import os
import secrets
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import Base, ServerSettings, User
from campfire_server.main import create_app
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    BOOTH_KEY_AAD_PREFIX,
    BOOTH_KEY_SIG_DOMAIN,
    BOOTH_MEK_INFO_PREFIX,
    PqcDecryptionError,
    aead_decrypt,
    aead_encrypt,
    build_booth_key_aad,
    derive_booth_mek,
    derive_mek,
    kem_decapsulate,
    kem_encapsulate,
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


def _b64d(value: str) -> bytes:
    return base64.b64decode(value)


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


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[tuple[str, str, dict[str, Any]]] = []

    async def broadcast_channel(
        self,
        channel_id: UUID | str,
        member_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        **kwargs: Any,
    ) -> int:
        self.events.append((f"channel:{str(channel_id).lower()}", event_type, payload))
        return await super().broadcast_channel(
            channel_id, member_ids, event_type, payload, **kwargs
        )

    async def send_to_user(
        self,
        user_id: UUID | str,
        event_type: str,
        payload: dict[str, Any],
        **kwargs: Any,
    ) -> int:
        self.events.append((f"user:{str(user_id).lower()}", event_type, payload))
        return await super().send_to_user(user_id, event_type, payload, **kwargs)


class _FakeLiveKit:
    def __init__(self) -> None:
        self.attr_updates: list[tuple[str, str, dict[str, str]]] = []
        self.removed: list[tuple[str, str]] = []
        self.webhook_event: Any = None

    @property
    def is_rpc_configured(self) -> bool:
        return True

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        self.attr_updates.append((room_name, identity, dict(attributes)))

    def mint_join_token(self, **kwargs: Any) -> str:
        return f"lk-token-{kwargs['user_id']}"

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed.append((room_name, identity))

    async def mute_published_track(
        self, room_name: str, identity: str, track_sid: str | None, muted: bool
    ) -> list[str]:
        return []

    def verify_webhook(self, body_bytes: bytes, auth_header: str) -> Any:
        return self.webhook_event


def _make_test_env(tmp_path: Path, manifests_dir: Path | None = None):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_fk(dbapi_conn: Any, _record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    session_factory = _make_session_factory(engine)
    server_ik = sig_keygen()
    with SyncSession(engine) as s:
        s.add(
            ServerSettings(
                id=1,
                community_name="Booth Test Camp",
                require_invite=False,
                default_campfire_scene_id="retro_forest_camp_2d_v1",
                server_sig_public_key=server_ik.public_key,
                encrypted_server_secrets=b"\x00" * 32,
            )
        )
        s.commit()

    settings = Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        uploads_dir=tmp_path / "uploads",
        livekit_public_url="wss://lk.example.test",
        livekit_api_key="test_key",
        livekit_api_secret=secrets.token_hex(16),
    )
    ws_hub = _RecordingWsHub()
    lk = _FakeLiveKit()
    room_state = RoomStateManager()
    manifests = RoomManifestRegistry(manifests_dir) if manifests_dir else RoomManifestRegistry()
    app = create_app(
        settings=settings,
        session_factory=session_factory,
        ws_hub=ws_hub,
        livekit_service=lk,
        room_state=room_state,
        room_manifests=manifests,
    )
    return app, engine, ws_hub, lk, room_state, manifests


def _register_user(
    client: TestClient,
    username: str,
    display_name: str | None = None,
    *,
    role_override: tuple[Engine, str] | None = None,
) -> dict:
    device_id = str(uuid4())
    ik = sig_keygen()
    dk = kem_keygen()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": display_name or username.title(),
            "auth_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "auth_secret_b64": _b64(os.urandom(ARGON2_HASH_LEN)),
            "recovery_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "recovery_auth_secret_b64": _b64(os.urandom(ARGON2_HASH_LEN)),
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label-ct-0001"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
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
    role = data["user"]["role"]
    if role_override is not None:
        eng, new_role = role_override
        with SyncSession(eng) as s:
            u = s.get(User, UUID(data["user"]["id"]))
            assert u is not None
            u.role = new_role
            s.commit()
        role = new_role
    return {
        "user_id": data["user"]["id"],
        "role": role,
        "device_id": device_id,
        "access_token": data["access_token"],
        "ik": ik,
        "dk": dk,
    }


def _wrap_booth_envelope(
    *,
    sender: dict,
    recipient: dict,
    channel_id: str,
    booth_id: str,
    booth_epoch: int,
    booth_secret: bytes,
) -> dict[str, str]:
    kem_ct, shared_secret = kem_encapsulate(recipient["dk"].public_key)
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = build_booth_key_aad(
        channel_id,
        booth_id,
        booth_epoch,
        sender["device_id"],
        recipient["device_id"],
    )
    wrapped = nonce + aead_encrypt(shared_secret, nonce, booth_secret, aad)
    assert len(wrapped) == 60
    sig_input = aad + b"|" + kem_ct + wrapped
    signature = sig_sign(
        sender["ik"].private_key,
        sig_input,
        domain_prefix=BOOTH_KEY_SIG_DOMAIN,
    )
    return {
        "recipient_device_id": recipient["device_id"],
        "kem_ciphertext": _b64(kem_ct),
        "wrapped_booth_key": _b64(wrapped),
        "sender_sig": _b64(signature),
    }


def _unwrap_booth_envelope(recipient: dict, env: dict[str, Any]) -> bytes:
    kem_ct = _b64d(env["kem_ciphertext"])
    wrapped = _b64d(env["wrapped_booth_key"])
    shared_secret = kem_decapsulate(
        recipient["dk"].private_key,
        kem_ct,
        recipient["dk"].public_key,
    )
    nonce = wrapped[:AES256GCM_NONCE_LEN]
    ct = wrapped[AES256GCM_NONCE_LEN:]
    aad = build_booth_key_aad(
        env["channel_id"],
        env["booth_id"],
        env["booth_epoch"],
        env["sender_device_id"],
        env["recipient_device_id"],
    )
    return aead_decrypt(shared_secret, nonce, ct, aad)


def _ws_auth(ws: Any, token: str) -> None:
    ws.send_text(json.dumps({"type": "auth", "token": token}))
    ack = ws.receive_json()
    assert ack["type"] == "auth_ok"


def _drain_ws_until(ws: Any, target_type: str, max_frames: int = 15) -> dict[str, Any]:
    for _ in range(max_frames):
        msg = ws.receive_json()
        if msg.get("type") == target_type:
            return msg
    raise AssertionError(f"Did not receive WS event {target_type!r}")


# ---------------------------------------------------------------------------
# 1. Manifest schema & validation tests
# ---------------------------------------------------------------------------


def test_builtin_manifests_audio_zones_and_environment_cycle() -> None:
    registry = RoomManifestRegistry()

    forest = registry.get("forest_camp_v1")
    assert forest is not None
    assert registry.valid_booth_ids("forest_camp_v1") == frozenset({"AudioZone_table_01"})
    hearth = registry.get_audio_zone("forest_camp_v1", "AudioZone_hearth_01")
    table = registry.get_audio_zone("forest_camp_v1", "AudioZone_table_01")
    assert hearth is not None and hearth.acoustic_only is True and hearth.crypto_isolated is False
    assert table is not None and table.acoustic_only is False and table.crypto_isolated is True
    assert forest.raw["environment_cycle"] == {
        "default_mode": "auto_clock",
        "dusk_hour": 18,
        "midnight_hour": 23,
        "dawn_hour": 6,
        "weather_presets": ["clear", "fireflies", "rain", "wind"],
    }

    retro = registry.get("retro_forest_camp_2d_v1")
    assert retro is not None
    assert registry.valid_booth_ids("retro_forest_camp_2d_v1") == frozenset({"AudioZone_table_01"})
    assert retro.raw["environment_cycle"] == forest.raw["environment_cycle"]

    tavern = registry.get("medieval_tavern_2d_v1")
    assert tavern is not None
    assert registry.valid_booth_ids("medieval_tavern_2d_v1") == frozenset({"AudioZone_booth_01"})
    t_hearth = registry.get_audio_zone("medieval_tavern_2d_v1", "AudioZone_hearth_01")
    t_bar = registry.get_audio_zone("medieval_tavern_2d_v1", "AudioZone_bar_01")
    t_booth = registry.get_audio_zone("medieval_tavern_2d_v1", "AudioZone_booth_01")
    assert t_hearth is not None and t_hearth.acoustic_only is True and not t_hearth.crypto_isolated
    assert t_bar is not None and t_bar.acoustic_only is True and not t_bar.crypto_isolated
    assert t_booth is not None and t_booth.crypto_isolated is True and not t_booth.acoustic_only
    assert t_booth.position == (-5.0, 0.0, 3.9)
    assert t_booth.size == (6.0, 2.0, 4.0)
    assert t_booth.radius == 3.0
    assert tavern.raw["environment_cycle"] == {
        "default_mode": "auto_clock",
        "dusk_hour": 18,
        "midnight_hour": 23,
        "dawn_hour": 6,
        "weather_presets": ["clear", "rain", "wind"],
    }
    assert registry.valid_booth_ids(None) == frozenset()
    assert registry.get_audio_zone("unknown_scene", "AudioZone_table_01") is None


def test_manifest_rejects_both_crypto_isolated_and_acoustic_only(tmp_path: Path) -> None:
    bad_manifest = {
        "scene_id": "bad_booth_scene",
        "schema_version": 1,
        "theme_tag": "test",
        "max_occupants": 8,
        "spawns": [],
        "seats": [],
        "screens": [],
        "audio_zones": [
            {
                "id": "AudioZone_invalid_01",
                "position": [0.0, 0.0, 0.0],
                "size": [4.0, 2.0, 4.0],
                "radius": 2.0,
                "acoustic_only": True,
                "crypto_isolated": True,
            }
        ],
    }
    (tmp_path / "bad_booth_scene.manifest.json").write_text(
        json.dumps(bad_manifest), encoding="utf-8"
    )
    with pytest.raises(ValueError, match="cannot set both crypto_isolated"):
        RoomManifestRegistry(tmp_path)


def test_manifest_audio_zone_defaults(tmp_path: Path) -> None:
    manifest = {
        "scene_id": "default_zone_scene",
        "schema_version": 1,
        "theme_tag": "test",
        "max_occupants": 8,
        "spawns": [],
        "seats": [],
        "screens": [],
        "audio_zones": [
            {
                "id": "AudioZone_legacy_01",
                "position": [1.0, 0.0, 2.0],
                "size": [3.0, 2.0, 3.0],
                "radius": 1.5,
            },
            {
                "id": "AudioZone_iso_01",
                "position": [5.0, 0.0, 6.0],
                "size": [3.0, 2.0, 3.0],
                "radius": 1.5,
                "crypto_isolated": True,
            },
        ],
    }
    (tmp_path / "default_zone_scene.manifest.json").write_text(
        json.dumps(manifest), encoding="utf-8"
    )
    reg = RoomManifestRegistry(tmp_path)
    legacy = reg.get_audio_zone("default_zone_scene", "AudioZone_legacy_01")
    iso = reg.get_audio_zone("default_zone_scene", "AudioZone_iso_01")
    assert legacy is not None and legacy.acoustic_only is True and legacy.crypto_isolated is False
    assert iso is not None and iso.acoustic_only is False and iso.crypto_isolated is True
    assert reg.valid_booth_ids("default_zone_scene") == frozenset({"AudioZone_iso_01"})


# ---------------------------------------------------------------------------
# 2. Canonical PQ booth crypto helper tests
# ---------------------------------------------------------------------------


def test_booth_aad_and_mek_preserve_booth_case_and_isolate_keys() -> None:
    ch = str(uuid4()).upper()
    sdev = str(uuid4()).upper()
    rdev = str(uuid4()).upper()
    bid = "AudioZone_Table_01"

    aad = build_booth_key_aad(f" {ch} ", f" {bid} ", 3, f" {sdev} ", f" {rdev} ")
    expected = (
        BOOTH_KEY_AAD_PREFIX
        + f"{ch.lower()}|{bid}|3|{sdev.lower()}|{rdev.lower()}".encode()
    )
    assert aad == expected
    assert b"AudioZone_Table_01" in aad  # Exact case preserved!

    secret = os.urandom(32)
    mek_booth = derive_booth_mek(secret, f" {ch} ", f" {bid} ", 3)
    mek_booth_lower = derive_booth_mek(secret, ch, bid.lower(), 3)
    mek_room = derive_mek(secret, ch.lower(), 3)
    assert len(mek_booth) == 32
    assert mek_booth != mek_booth_lower
    assert mek_booth != mek_room
    assert BOOTH_MEK_INFO_PREFIX == b"campfire-booth-mek-v1|"

    with pytest.raises(ValueError):
        build_booth_key_aad(ch, bid, 0, sdev, rdev)
    with pytest.raises(ValueError):
        build_booth_key_aad(ch, "Bad|Booth", 1, sdev, rdev)
    with pytest.raises(ValueError):
        derive_booth_mek(b"short", ch, bid, 1)
    with pytest.raises(ValueError):
        derive_booth_mek(secret, ch, bid, 0)


# ---------------------------------------------------------------------------
# 3. End-to-end booth arbitration, PQ envelope relay, isolation & postures
# ---------------------------------------------------------------------------


def test_capabilities_include_crypto_booths_and_presence_postures(tmp_path: Path) -> None:
    app, engine, *_ = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info").json()
            assert "crypto_booths" in info["capabilities"]
            assert "presence_postures" in info["capabilities"]
    finally:
        engine.dispose()


def test_booth_enter_switch_leave_spoof_and_validations(tmp_path: Path) -> None:
    manifests_dir = tmp_path / "manifests"
    manifests_dir.mkdir()
    dual_manifest = {
        "scene_id": "dual_booth_camp",
        "schema_version": 1,
        "display_name": "Dual Booth Camp",
        "renderer": "2d",
        "theme_tag": "test",
        "max_occupants": 8,
        "spawns": [{"id": "Spawn_01", "position": [0.0, 0.0, 0.0], "rotation_y": 0.0}],
        "seats": [],
        "screens": [],
        "audio_zones": [
            {
                "id": "AudioZone_hearth_01",
                "position": [0.0, 0.0, 0.0],
                "size": [8.0, 2.0, 8.0],
                "radius": 4.0,
                "acoustic_only": True,
                "crypto_isolated": False,
            },
            {
                "id": "AudioZone_booth_A",
                "position": [10.0, 0.0, 0.0],
                "size": [6.0, 2.0, 6.0],
                "radius": 3.0,
                "acoustic_only": False,
                "crypto_isolated": True,
            },
            {
                "id": "AudioZone_booth_B",
                "position": [-10.0, 0.0, 0.0],
                "size": [6.0, 2.0, 6.0],
                "radius": 3.0,
                "acoustic_only": False,
                "crypto_isolated": True,
            },
        ],
    }
    (manifests_dir / "dual_booth_camp.manifest.json").write_text(
        json.dumps(dual_manifest), encoding="utf-8"
    )
    app, engine, ws_hub, lk, _rs, _reg = _make_test_env(tmp_path, manifests_dir=manifests_dir)
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice", role_override=(engine, "owner"))
            headers = _bearer(alice["access_token"])

            # Create campfire + text channel
            cf = client.post(
                "/api/v1/channels",
                headers=headers,
                json={"name": "camp", "type": "campfire", "scene_id": "dual_booth_camp"},
            )
            assert cf.status_code == 201, cf.text
            ch_id = cf.json()["id"]

            txt = client.post(
                "/api/v1/channels",
                headers=headers,
                json={"name": "notes", "type": "text"},
            )
            assert txt.status_code == 201
            txt_id = txt.json()["id"]

            # Non-campfire channel -> 422
            assert (
                client.post(
                    f"/api/v1/channels/{txt_id}/booths/AudioZone_booth_A/enter",
                    headers=headers,
                ).status_code
                == 422
            )

            # Not joined yet -> 403
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/booths/AudioZone_booth_A/enter",
                    headers=headers,
                ).status_code
                == 403
            )

            # Join room
            join_resp = client.post(f"/api/v1/channels/{ch_id}/join", headers=headers)
            assert join_resp.status_code == 200

            # Acoustic-only zone -> 422
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/booths/AudioZone_hearth_01/enter",
                    headers=headers,
                ).status_code
                == 422
            )

            # Unknown zone -> 422
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/booths/AudioZone_nope/enter",
                    headers=headers,
                ).status_code
                == 422
            )

            # Coordinate spoofing beyond radius + 1.5 -> 403
            spoof = client.post(
                f"/api/v1/channels/{ch_id}/booths/AudioZone_booth_A/enter",
                headers=headers,
                json={"position": [14.6, 0.0, 0.0]},  # dist=4.6 > 3.0+1.5
            )
            assert spoof.status_code == 403
            assert spoof.json()["detail"] == "booth_position_out_of_range"

            # Valid coordinate within tolerance (dist=4.4 <= 4.5)
            ws_hub.events.clear()
            enter_a = client.post(
                f"/api/v1/channels/{ch_id}/booths/AudioZone_booth_A/enter",
                headers=headers,
                json={"position": [14.4, 0.0, 0.0]},
            )
            assert enter_a.status_code == 200, enter_a.text
            body_a = enter_a.json()
            assert body_a["booth_id"] == "AudioZone_booth_A"
            assert body_a["booth_epoch"] == 1
            assert body_a["occupant_ids"] == [alice["user_id"].lower()]
            assert body_a["key_leader_user_id"] == alice["user_id"].lower()
            assert lk.attr_updates[-1] == (
                f"channel:{ch_id.lower()}",
                alice["user_id"].lower(),
                {"booth_id": "AudioZone_booth_A"},
            )
            booth_events = [e for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(booth_events) == 1
            assert booth_events[0][2]["action"] == "enter"
            assert booth_events[0][2]["booth_epoch"] == 1

            # Idempotent re-enter does not bump epoch or broadcast
            ws_hub.events.clear()
            reenter = client.post(
                f"/api/v1/channels/{ch_id}/booths/AudioZone_booth_A/enter",
                headers=headers,
            )
            assert reenter.status_code == 200
            assert reenter.json()["booth_epoch"] == 1
            assert not [e for e in ws_hub.events if e[1] == "booth_state_changed"]

            # Switching booths exits A (epoch bumps 1->2) and enters B (epoch 1)
            ws_hub.events.clear()
            switch = client.post(
                f"/api/v1/channels/{ch_id}/booths/AudioZone_booth_B/enter",
                headers=headers,
            )
            assert switch.status_code == 200
            sb = switch.json()
            assert sb["booth_id"] == "AudioZone_booth_B"
            assert sb["booth_epoch"] == 1
            assert sb["exited_booth"]["booth_id"] == "AudioZone_booth_A"
            assert sb["exited_booth"]["booth_epoch"] == 2
            assert sb["exited_booth"]["occupant_ids"] == []
            assert sb["exited_booth"]["action"] == "leave"
            switch_events = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert [e["action"] for e in switch_events] == ["leave", "enter"]

            # Explicit leave exits B (epoch bumps 1->2) and clears LiveKit attribute
            ws_hub.events.clear()
            leave_resp = client.post(
                f"/api/v1/channels/{ch_id}/booths/leave",
                headers=headers,
            )
            assert leave_resp.status_code == 200
            assert leave_resp.json() == {
                "channel_id": ch_id,
                "left": True,
                "booth_id": "AudioZone_booth_B",
                "booth_epoch": 2,
            }
            assert lk.attr_updates[-1] == (
                f"channel:{ch_id.lower()}",
                alice["user_id"].lower(),
                {"booth_id": ""},
            )
            leave_events = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(leave_events) == 1 and leave_events[0]["action"] == "leave"

            # Leave when not in booth is a clean no-op
            noop = client.post(f"/api/v1/channels/{ch_id}/booths/leave", headers=headers)
            assert noop.status_code == 200
            assert noop.json()["left"] is False
    finally:
        engine.dispose()


def test_pq_booth_envelope_relay_isolation_and_epoch_rotation(tmp_path: Path) -> None:
    app, engine, ws_hub, lk, room_state, _reg = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice", role_override=(engine, "owner"))
            bob = _register_user(client, "bob")
            charlie = _register_user(client, "charlie")
            eve = _register_user(client, "eve")

            cf = client.post(
                "/api/v1/channels",
                headers=_bearer(alice["access_token"]),
                json={
                    "name": "hearth",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                },
            )
            assert cf.status_code == 201
            ch_id = cf.json()["id"]
            booth_id = "AudioZone_table_01"

            # All 4 join the room
            for u in (alice, bob, charlie, eve):
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/join",
                        headers=_bearer(u["access_token"]),
                    ).status_code
                    == 200
                )

            # LiveKit webhook marks Alice, Bob, Eve joined in room snapshot
            for u in (alice, bob, eve):
                lk.webhook_event = SimpleNamespace(
                    event="participant_joined",
                    room=SimpleNamespace(name=f"channel:{ch_id}"),
                    participant=SimpleNamespace(
                        identity=u["user_id"],
                        name=u["user_id"],
                        attributes={"device_id": u["device_id"], "role": u["role"]},
                    ),
                )
                assert client.post("/api/v1/webhooks/livekit", content=b"{}").status_code == 200

            # Alice and Bob enter booth; Eve stays outside
            ea = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                headers=_bearer(alice["access_token"]),
            )
            assert ea.status_code == 200 and ea.json()["booth_epoch"] == 1
            eb = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                headers=_bearer(bob["access_token"]),
            )
            assert eb.status_code == 200
            epoch_n = eb.json()["booth_epoch"]
            assert epoch_n == 2
            leader, member = (
                (alice, bob) if alice["user_id"].lower() < bob["user_id"].lower() else (bob, alice)
            )
            expected_leader = leader["user_id"].lower()
            assert eb.json()["key_leader_user_id"] == expected_leader

            # Snapshot includes booths and occupant booth_id/posture
            rejoin = client.post(
                f"/api/v1/channels/{ch_id}/join",
                headers=_bearer(alice["access_token"]),
            )
            snap = rejoin.json()["room_snapshot"]
            assert len(snap["booths"]) == 1
            assert snap["booths"][0]["booth_id"] == booth_id
            assert snap["booths"][0]["epoch"] == epoch_n
            assert snap["booths"][0]["key_leader_user_id"] == expected_leader
            occ_by_id = {o["user_id"]: o for o in snap["occupants"]}
            assert occ_by_id[alice["user_id"].lower()]["booth_id"] == booth_id
            assert occ_by_id[alice["user_id"].lower()]["posture"] == "open"
            assert occ_by_id[eve["user_id"].lower()]["booth_id"] == ""

            # Connect real WebSockets for member and Eve to prove Eve NEVER gets envelope
            room_cek = os.urandom(32)
            booth_secret_1 = os.urandom(32)
            mek_room = derive_mek(room_cek, ch_id, 1)
            mek_booth_1 = derive_booth_mek(booth_secret_1, ch_id, booth_id, epoch_n)
            assert mek_booth_1 != mek_room

            # Eve cannot upload or fetch booth envelopes
            eve_env_attempt = _wrap_booth_envelope(
                sender=eve,
                recipient=member,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch_n,
                booth_secret=booth_secret_1,
            )
            r_eve_post = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(eve["access_token"]),
                json={
                    "booth_epoch": epoch_n,
                    "sender_device_id": eve["device_id"],
                    "envelopes": [eve_env_attempt],
                },
            )
            assert r_eve_post.status_code == 403
            assert r_eve_post.json()["detail"] == "not_in_booth"

            r_eve_get = client.get(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(eve["access_token"]),
                params={"epoch": epoch_n, "device_id": eve["device_id"]},
            )
            assert r_eve_get.status_code == 403
            assert r_eve_get.json()["detail"] == "not_in_booth"

            # Leader cannot send an envelope addressed to Eve (recipient_not_in_booth)
            to_eve = _wrap_booth_envelope(
                sender=leader,
                recipient=eve,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch_n,
                booth_secret=booth_secret_1,
            )
            r_bad_rec = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(leader["access_token"]),
                json={
                    "booth_epoch": epoch_n,
                    "sender_device_id": leader["device_id"],
                    "envelopes": [to_eve],
                },
            )
            assert r_bad_rec.status_code == 403
            assert r_bad_rec.json()["detail"] == "recipient_not_in_booth"

            # Stale epoch rejected with 409
            stale_env = _wrap_booth_envelope(
                sender=leader,
                recipient=member,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch_n - 1,
                booth_secret=booth_secret_1,
            )
            r_stale = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(leader["access_token"]),
                json={
                    "booth_epoch": epoch_n - 1,
                    "sender_device_id": leader["device_id"],
                    "envelopes": [stale_env],
                },
            )
            assert r_stale.status_code == 409

            # Tampered signature rejected with 400
            valid_env = _wrap_booth_envelope(
                sender=leader,
                recipient=member,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch_n,
                booth_secret=booth_secret_1,
            )
            bad_sig = bytearray(_b64d(valid_env["sender_sig"]))
            bad_sig[0] ^= 0xFF
            r_bad_sig = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(leader["access_token"]),
                json={
                    "booth_epoch": epoch_n,
                    "sender_device_id": leader["device_id"],
                    "envelopes": [{**valid_env, "sender_sig": _b64(bytes(bad_sig))}],
                },
            )
            assert r_bad_sig.status_code == 400

            with (
                client.websocket_connect("/api/v1/ws") as ws_member,
                client.websocket_connect("/api/v1/ws") as ws_eve,
            ):
                _ws_auth(ws_member, member["access_token"])
                _ws_auth(ws_eve, eve["access_token"])

                ws_hub.events.clear()
                upload = client.post(
                    f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                    headers=_bearer(leader["access_token"]),
                    json={
                        "booth_epoch": epoch_n,
                        "sender_device_id": leader["device_id"],
                        "envelopes": [valid_env],
                    },
                )
                assert upload.status_code == 201, upload.text
                assert upload.json() == {
                    "channel_id": ch_id,
                    "booth_id": booth_id,
                    "booth_epoch": epoch_n,
                    "stored_count": 1,
                }

                # Strictly targeted delivery: only member's user ID got booth_key_envelope
                env_deliveries = [
                    e for e in ws_hub.events if e[1] == "booth_key_envelope"
                ]
                assert len(env_deliveries) == 1
                assert env_deliveries[0][0] == f"user:{member['user_id'].lower()}"

                member_ws_evt = _drain_ws_until(ws_member, "booth_key_envelope")
                assert member_ws_evt["payload"]["booth_epoch"] == epoch_n
                assert member_ws_evt["payload"]["booth_id"] == booth_id
                assert _unwrap_booth_envelope(member, member_ws_evt["payload"]) == booth_secret_1

                # Ping Eve and assert Eve gets pong without ANY booth_key_envelope
                ws_eve.send_text(json.dumps({"type": "ping"}))
                seen_eve_types: list[str] = []
                for _ in range(10):
                    msg = ws_eve.receive_json()
                    seen_eve_types.append(msg["type"])
                    if msg["type"] == "pong":
                        break
                assert "pong" in seen_eve_types
                assert "booth_key_envelope" not in seen_eve_types

            # Member cannot fetch leader's device envelopes (403)
            assert (
                client.get(
                    f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                    headers=_bearer(member["access_token"]),
                    params={"epoch": epoch_n, "device_id": leader["device_id"]},
                ).status_code
                == 403
            )

            # Member fetches their own envelope via GET and derives identical MEK_booth
            member_envs = client.get(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(member["access_token"]),
                params={"epoch": epoch_n, "device_id": member["device_id"]},
            )
            assert member_envs.status_code == 200
            rows = member_envs.json()
            assert len(rows) == 1
            recovered_1 = _unwrap_booth_envelope(member, rows[0])
            assert recovered_1 == booth_secret_1
            assert derive_booth_mek(recovered_1, ch_id, booth_id, epoch_n) == mek_booth_1

            # Bob leaves -> epoch bumps to epoch_n+1, stale envelopes purged
            left = client.post(
                f"/api/v1/channels/{ch_id}/booths/leave",
                headers=_bearer(bob["access_token"]),
            )
            assert left.status_code == 200
            assert left.json()["booth_epoch"] == epoch_n + 1
            assert (
                client.get(
                    f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                    headers=_bearer(bob["access_token"]),
                    params={"epoch": epoch_n, "device_id": bob["device_id"]},
                ).status_code
                == 403
            )

            # Charlie enters -> epoch_n+2; current leader wraps booth_secret_2 to other occupant
            ec = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                headers=_bearer(charlie["access_token"]),
            )
            assert ec.status_code == 200
            epoch_n2 = ec.json()["booth_epoch"]
            assert epoch_n2 == epoch_n + 2
            leader2, recipient2 = (
                (alice, charlie)
                if alice["user_id"].lower() < charlie["user_id"].lower()
                else (charlie, alice)
            )
            booth_secret_2 = os.urandom(32)
            env_r2 = _wrap_booth_envelope(
                sender=leader2,
                recipient=recipient2,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch_n2,
                booth_secret=booth_secret_2,
            )
            up2 = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(leader2["access_token"]),
                json={
                    "booth_epoch": epoch_n2,
                    "sender_device_id": leader2["device_id"],
                    "envelopes": [env_r2],
                },
            )
            assert up2.status_code == 201

            # Departed Bob cannot decrypt recipient2's envelope
            r2_env_row = client.get(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(recipient2["access_token"]),
                params={"epoch": epoch_n2, "device_id": recipient2["device_id"]},
            ).json()[0]
            with pytest.raises((PqcDecryptionError, ValueError)):
                _unwrap_booth_envelope(bob, r2_env_row)
            assert _unwrap_booth_envelope(recipient2, r2_env_row) == booth_secret_2
            assert derive_booth_mek(booth_secret_2, ch_id, booth_id, epoch_n2) != mek_booth_1

            # Verify no secrets stored anywhere in booth_state_changed events
            for _dest, etype, payload in ws_hub.events:
                if etype == "booth_state_changed":
                    assert "kem_ciphertext" not in payload
                    assert "wrapped_booth_key" not in payload
                    assert "booth_secret" not in payload

            # Silence unused var warning
            assert room_state is not None
    finally:
        engine.dispose()


def test_auto_exit_on_leave_kick_and_webhooks(tmp_path: Path) -> None:
    app, engine, ws_hub, lk, _rs, _reg = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, "owner", role_override=(engine, "owner"))
            alice = _register_user(client, "alice")
            bob = _register_user(client, "bob")
            carol = _register_user(client, "carol")

            cf = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "hearth",
                    "type": "campfire",
                    "scene_id": "medieval_tavern_2d_v1",
                },
            )
            assert cf.status_code == 201
            ch_id = cf.json()["id"]
            booth_id = "AudioZone_booth_01"

            for u in (owner, alice, bob, carol):
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/join",
                        headers=_bearer(u["access_token"]),
                    ).status_code
                    == 200
                )
            for u in (alice, bob, carol):
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                        headers=_bearer(u["access_token"]),
                    ).status_code
                    == 200
                )

            # 1. Explicit room leave auto-exits Alice (epoch 3 -> 4)
            ws_hub.events.clear()
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/leave",
                    headers=_bearer(alice["access_token"]),
                ).status_code
                == 200
            )
            evts = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(evts) == 1
            assert evts[0]["action"] == "leave"
            assert evts[0]["actor_user_id"] == alice["user_id"].lower()
            assert evts[0]["booth_epoch"] == 4
            assert alice["user_id"].lower() not in evts[0]["occupant_ids"]

            # 2. Kick auto-exits Bob (epoch 4 -> 5)
            ws_hub.events.clear()
            kick = client.post(
                f"/api/v1/channels/{ch_id}/moderation/kick",
                headers=_bearer(owner["access_token"]),
                json={"target_user_id": bob["user_id"], "ban": False},
            )
            assert kick.status_code == 200, kick.text
            evts = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(evts) == 1
            assert evts[0]["action"] == "leave"
            assert evts[0]["actor_user_id"] == bob["user_id"].lower()
            assert evts[0]["booth_epoch"] == 5

            # 3. LiveKit participant_left webhook auto-exits Carol (epoch 5 -> 6)
            ws_hub.events.clear()
            lk.webhook_event = SimpleNamespace(
                event="participant_left",
                room=SimpleNamespace(name=f"channel:{ch_id}"),
                participant=SimpleNamespace(identity=carol["user_id"]),
            )
            assert client.post("/api/v1/webhooks/livekit", content=b"{}").status_code == 200
            evts = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(evts) == 1
            assert evts[0]["action"] == "leave"
            assert evts[0]["actor_user_id"] == carol["user_id"].lower()
            assert evts[0]["booth_epoch"] == 6
            assert evts[0]["occupant_ids"] == []
            assert evts[0]["key_leader_user_id"] is None

            # 4. Re-enter owner and verify room_finished webhook clears booth
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                    headers=_bearer(owner["access_token"]),
                ).status_code
                == 200
            )
            ws_hub.events.clear()
            lk.webhook_event = SimpleNamespace(
                event="room_finished",
                room=SimpleNamespace(name=f"channel:{ch_id}"),
            )
            assert client.post("/api/v1/webhooks/livekit", content=b"{}").status_code == 200
            evts = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(evts) == 1
            assert evts[0]["action"] == "leave"
            assert evts[0]["booth_epoch"] == 8
            assert evts[0]["occupant_ids"] == []
    finally:
        engine.dispose()


def test_graduated_presence_postures_rest_and_ws(tmp_path: Path) -> None:
    app, engine, ws_hub, lk, _rs, _reg = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice", role_override=(engine, "owner"))
            headers = _bearer(alice["access_token"])

            cf = client.post(
                "/api/v1/channels",
                headers=headers,
                json={
                    "name": "hearth",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                },
            )
            assert cf.status_code == 201
            ch_id = cf.json()["id"]

            # Not joined yet -> 403
            assert (
                client.put(
                    f"/api/v1/channels/{ch_id}/posture",
                    headers=headers,
                    json={"posture": "listening"},
                ).status_code
                == 403
            )

            # Invalid posture -> 422
            assert (
                client.put(
                    f"/api/v1/channels/{ch_id}/posture",
                    headers=headers,
                    json={"posture": "invisible"},
                ).status_code
                == 422
            )

            # Join + webhook so occupant record exists
            assert client.post(f"/api/v1/channels/{ch_id}/join", headers=headers).status_code == 200
            lk.webhook_event = SimpleNamespace(
                event="participant_joined",
                room=SimpleNamespace(name=f"channel:{ch_id}"),
                participant=SimpleNamespace(
                    identity=alice["user_id"],
                    name="Alice",
                    attributes={"device_id": alice["device_id"], "role": alice["role"]},
                ),
            )
            assert client.post("/api/v1/webhooks/livekit", content=b"{}").status_code == 200

            # REST update
            ws_hub.events.clear()
            r_put = client.put(
                f"/api/v1/channels/{ch_id}/posture",
                headers=headers,
                json={"posture": "heads_down"},
            )
            assert r_put.status_code == 200
            assert r_put.json() == {
                "channel_id": ch_id,
                "user_id": alice["user_id"],
                "posture": "heads_down",
            }
            assert lk.attr_updates[-1] == (
                f"channel:{ch_id.lower()}",
                alice["user_id"].lower(),
                {"posture": "heads_down"},
            )
            posture_events = [e[2] for e in ws_hub.events if e[1] == "posture_updated"]
            assert posture_events == [
                {
                    "channel_id": ch_id,
                    "user_id": alice["user_id"],
                    "posture": "heads_down",
                }
            ]

            # WS set_posture control frame (valid + invalid)
            with client.websocket_connect("/api/v1/ws") as ws:
                _ws_auth(ws, alice["access_token"])

                ws.send_text(
                    json.dumps(
                        {
                            "type": "set_posture",
                            "channel_id": ch_id,
                            "posture": "bogus",
                        }
                    )
                )
                err = _drain_ws_until(ws, "error")
                assert err["type"] == "error"
                assert err["code"] == "invalid_posture"

                ws.send_text(
                    json.dumps(
                        {
                            "type": "set_posture",
                            "channel_id": ch_id,
                            "posture": "listening",
                        }
                    )
                )
                evt = _drain_ws_until(ws, "posture_updated")
                assert evt["payload"] == {
                    "channel_id": ch_id,
                    "user_id": alice["user_id"],
                    "posture": "listening",
                }

            # Verify room snapshot reflects updated posture
            rejoin = client.post(f"/api/v1/channels/{ch_id}/join", headers=headers)
            occ = rejoin.json()["room_snapshot"]["occupants"][0]
            assert occ["posture"] == "listening"
    finally:
        engine.dispose()

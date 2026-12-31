"""Phase 10 Wave 3 tests: Async E2EE Hearth Traces and Living Ember Warmth."""

from __future__ import annotations

import asyncio
import base64
import os
import secrets
import stat
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    Channel,
    ChannelMember,
    Friendship,
    HearthTrace,
    ServerSettings,
    User,
)
from campfire_server.main import create_app, run_maintenance_sweep
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    TRACE_BLOB_AAD_PREFIX,
    TRACE_META_AAD_PREFIX,
    TRACE_SIG_DOMAIN,
    aead_encrypt,
    build_message_aad,
    build_spark_note_aad,
    build_trace_blob_aad,
    build_trace_meta_aad,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomManifestRegistry, RoomStateManager
from campfire_server.routers.traces import (
    MAX_ACTIVE_TRACES_PER_CHANNEL,
    MAX_AUDIO_POSTCARD_BYTES,
    MAX_TRACE_IMAGE_BYTES,
    bump_channel_ember,
    compute_decayed_ember_warmth,
)
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.ws_hub import AppWsHub

_SERVER_ROOT = Path(__file__).resolve().parent.parent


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


class _FakeWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[tuple[str, str, dict[str, Any]]] = []

    async def broadcast_channel(
        self,
        channel_id: UUID,
        member_ids: set[str] | None,
        event_type: str,
        payload: dict[str, Any],
        **_kwargs: Any,
    ) -> int:
        self.events.append((f"channel:{channel_id}", event_type, payload))
        return 1

    async def send_to_users(
        self,
        user_ids: Any,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        for uid in user_ids:
            self.events.append((f"user:{uid}", event_type, payload))
        return 1


class _FakeLiveKit:
    def __init__(self) -> None:
        self.removed: list[tuple[str, str]] = []
        self.webhook_event: Any = None

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    def mint_join_token(self, **kwargs: Any) -> str:
        return f"lk-token-{kwargs['user_id']}"

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed.append((room_name, identity))

    async def mute_published_track(
        self, room_name: str, identity: str, track_sid: str, muted: bool
    ) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        return None

    def verify_webhook(self, body: str, auth_header: str) -> Any:
        return self.webhook_event

    async def aclose(self) -> None:
        return None


def _build_env(tmp_path: Path, *, user_quota_bytes: int | None = None):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn: Any, _rec: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    sf = _make_session_factory(engine)
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        dev_mode=False,
        require_invite=False,
        secret_key=secrets.token_hex(32),
        livekit_api_key="prod-key",
        livekit_api_secret=secrets.token_hex(24),
        uploads_dir=uploads_dir,
    )
    ws_hub = _FakeWsHub()
    lk = _FakeLiveKit()
    room_state = RoomStateManager()
    app = create_app(
        cfg,
        session_factory=sf,
        livekit_service=lk,
        room_state=room_state,
        ws_hub=ws_hub,
    )
    if user_quota_bytes is not None:
        with SyncSession(engine) as s:
            sc = s.get(ServerSettings, 1)
            if sc is not None:
                sc.user_quota_bytes = user_quota_bytes
                s.commit()
    return app, engine, sf, ws_hub, lk, room_state, uploads_dir, cfg


def _register_user(
    client: TestClient,
    username: str,
    *,
    role_override: tuple[Engine, str] | None = None,
) -> dict[str, Any]:
    ik_kp = sig_keygen()
    dk_kp = kem_keygen()
    device_id = str(uuid4())
    self_sig = sig_sign(
        ik_kp.private_key,
        build_device_self_sig_message(device_id, ik_kp.public_key, dk_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    auth_secret = os.urandom(ARGON2_HASH_LEN)
    rec_secret = os.urandom(ARGON2_HASH_LEN)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "auth_secret_b64": _b64(auth_secret),
            "recovery_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "recovery_auth_secret_b64": _b64(rec_secret),
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label-ct-0001"),
            "ik_sig_pub": _b64(ik_kp.public_key),
            "dk_kem_pub": _b64(dk_kp.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(os.urandom(48)),
                "recovery_wrapped_vault": _b64(os.urandom(48)),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    if role_override is not None:
        engine, new_role = role_override
        with SyncSession(engine) as s:
            u = s.get(User, UUID(data["user"]["id"]))
            assert u is not None
            u.role = new_role
            s.commit()
    return {
        "user_id": data["user"]["id"],
        "username": username,
        "access_token": data["access_token"],
        "device_id": device_id,
        "ik_kp": ik_kp,
        "dk_kp": dk_kp,
        "auth_secret": auth_secret,
    }


def _sign_trace_payload(
    *,
    user: dict[str, Any],
    channel_id: str,
    surface_id: str = "Trace_noticeboard_01",
    trace_kind: str = "pin_note",
    epoch: int = 1,
    ttl_hours: int = 72,
    expected_blob_bytes: int = 0,
    meta_plaintext: bytes = b'{"title":"Camp Note","body":"Meet at dusk"}',
    trace_id: str | None = None,
    cek: bytes | None = None,
) -> dict[str, Any]:
    tid = trace_id or str(uuid4())
    key = cek or os.urandom(32)
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    meta_aad = build_trace_meta_aad(channel_id, tid, surface_id, user["user_id"], epoch)
    meta_ct = aead_encrypt(key, nonce, meta_plaintext, meta_aad)
    sig_input = meta_aad + b"|" + nonce + meta_ct + b"|" + str(expected_blob_bytes).encode("ascii")
    sig = sig_sign(user["ik_kp"].private_key, sig_input, domain_prefix=TRACE_SIG_DOMAIN)
    return {
        "id": tid,
        "surface_id": surface_id,
        "trace_kind": trace_kind,
        "epoch": epoch,
        "sender_device_id": user["device_id"],
        "ttl_hours": ttl_hours,
        "meta_nonce": _b64(nonce),
        "meta_ciphertext": _b64(meta_ct),
        "sender_sig": _b64(sig),
        "expected_blob_bytes": expected_blob_bytes,
    }


def _sign_msg_payload(
    user: dict[str, Any],
    channel_id: str,
    plaintext: bytes = b"hello hearth",
    epoch: int = 1,
) -> dict[str, Any]:
    msg_id = str(uuid4())
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = build_message_aad(channel_id, msg_id, user["user_id"], epoch)
    ct = aead_encrypt(os.urandom(32), nonce, plaintext, aad)
    sig = sig_sign(user["ik_kp"].private_key, aad + b"|" + nonce + ct)
    return {
        "id": msg_id,
        "epoch": epoch,
        "sender_device_id": user["device_id"],
        "message_type": "default",
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
    }


def _seed_channel(
    engine: Engine,
    *,
    name: str = "hearth",
    ch_type: str = "campfire",
    scene_id: str | None = "retro_forest_camp_2d_v1",
    is_private: bool = False,
    member_ids: list[str] | None = None,
) -> str:
    from campfire_server.db.models import ChannelKeyEpoch, DmParticipant, DmThread

    cid = uuid4()
    with SyncSession(engine) as s:
        s.add(
            Channel(
                id=cid,
                name=name,
                type=ch_type,
                scene_id=scene_id,
                is_private=is_private,
                current_key_epoch=1,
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
        if ch_type == "dm":
            pair_key = f"{cid}:dm"
            s.add(DmThread(id=cid, is_group=False, pair_key=pair_key))
            s.flush()
            for uid in member_ids or []:
                s.add(
                    DmParticipant(
                        dm_thread_id=cid,
                        user_id=UUID(uid),
                        peer_handle="peer@campfire.local",
                    )
                )
                s.add(ChannelMember(channel_id=cid, user_id=UUID(uid)))
        else:
            for uid in member_ids or []:
                s.add(ChannelMember(channel_id=cid, user_id=UUID(uid)))
        s.commit()
    return str(cid)


# ---------------------------------------------------------------------------
# 1. Migrations, Capabilities, Manifests & Crypto Constants
# ---------------------------------------------------------------------------


def test_alembic_0022_single_head_and_roundtrip(tmp_path: Path) -> None:
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(alembic_cfg)
    assert script.get_heads() == ["0032_phase22_privacy_and_constellation"]

    db_path = tmp_path / "mig_0022.db"
    db_url = f"sqlite:///{db_path}"
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")

    eng = create_engine(db_url)
    insp = inspect(eng)
    ch_cols = {c["name"] for c in insp.get_columns("channels")}
    assert "ember_score" in ch_cols
    assert "ember_updated_at" in ch_cols
    assert "hearth_traces" in insp.get_table_names()
    ht_cols = {c["name"] for c in insp.get_columns("hearth_traces")}
    assert {
        "id",
        "channel_id",
        "author_id",
        "sender_device_id",
        "surface_id",
        "trace_kind",
        "epoch",
        "meta_nonce",
        "meta_ciphertext",
        "sender_sig",
        "storage_uuid_path",
        "ciphertext_byte_size",
        "expected_blob_bytes",
        "blob_uploaded",
        "created_at",
        "expires_at",
    }.issubset(ht_cols)
    # Zero plaintext columns
    for forbidden in ("title", "body", "note", "plaintext", "filename", "mime_type"):
        assert forbidden not in ht_cols

    idx_names = {i["name"] for i in insp.get_indexes("hearth_traces")}
    assert "ix_hearth_traces_channel_id_expires_at" in idx_names
    assert "ix_hearth_traces_author_id" in idx_names
    eng.dispose()

    command.downgrade(alembic_cfg, "0021_phase10_wave2_hearth_and_push")
    eng2 = create_engine(db_url)
    insp2 = inspect(eng2)
    assert "hearth_traces" not in insp2.get_table_names()
    ch_cols2 = {c["name"] for c in insp2.get_columns("channels")}
    assert "ember_score" not in ch_cols2
    assert "ember_updated_at" not in ch_cols2
    eng2.dispose()

    command.upgrade(alembic_cfg, "head")


def test_info_capability_and_manifest_trace_ids(tmp_path: Path) -> None:
    app, engine, *_ = _build_env(tmp_path)
    with TestClient(app) as client:
        info = client.get("/api/v1/info")
        assert info.status_code == 200
        assert "hearth_traces" in info.json()["capabilities"]
    engine.dispose()

    reg = RoomManifestRegistry()
    assert reg.valid_trace_ids("retro_forest_camp_2d_v1") == frozenset(
        {"Trace_noticeboard_01", "Trace_table_01"}
    )
    assert reg.valid_trace_ids("medieval_tavern_2d_v1") == frozenset(
        {"Trace_noticeboard_01", "Trace_table_01", "Trace_bar_01"}
    )
    assert reg.valid_trace_ids("forest_camp_v1") == frozenset(
        {"Trace_noticeboard_01", "Trace_table_01"}
    )
    assert reg.valid_trace_ids("unknown_scene") == frozenset({"Trace_noticeboard_01"})
    assert reg.valid_trace_ids(None) == frozenset({"Trace_noticeboard_01"})


def test_trace_crypto_aad_helpers() -> None:
    assert TRACE_META_AAD_PREFIX == b"campfire-trace-meta-v1|"
    assert TRACE_BLOB_AAD_PREFIX == b"campfire-trace-blob-v1|"
    assert TRACE_SIG_DOMAIN == b"campfire-trace-sig-v1|"

    cid = str(uuid4()).upper()
    tid = str(uuid4()).upper()
    aid = str(uuid4()).upper()
    assert build_trace_meta_aad(cid, tid, "Trace_noticeboard_01", aid, 3) == (
        f"campfire-trace-meta-v1|{cid.lower()}|{tid.lower()}|Trace_noticeboard_01|{aid.lower()}|3"
    ).encode("ascii")
    assert build_trace_blob_aad(cid, tid, "Trace_bar_01") == (
        f"campfire-trace-blob-v1|{cid.lower()}|{tid.lower()}|Trace_bar_01"
    ).encode("ascii")

    with pytest.raises(ValueError):
        build_trace_meta_aad("", tid, "Trace_noticeboard_01", aid, 1)
    with pytest.raises(ValueError):
        build_trace_meta_aad(cid, tid, "bad|id", aid, 1)
    with pytest.raises(ValueError):
        build_trace_meta_aad(cid, tid, "Trace_noticeboard_01", aid, 0)
    with pytest.raises(ValueError):
        build_trace_meta_aad(cid, tid, "Trace_noticeboard_01", aid, True)
    with pytest.raises(ValueError):
        build_trace_blob_aad(cid, "bad|tid", "Trace_noticeboard_01")


# ---------------------------------------------------------------------------
# 2. Trace CRUD, Blob Streaming, Validation & Zero-Plaintext Invariants
# ---------------------------------------------------------------------------


def test_pin_note_image_audio_flows_and_zero_plaintext(tmp_path: Path) -> None:
    app, engine, _, ws_hub, _, _, uploads_dir, _ = _build_env(tmp_path)
    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        bob = _register_user(client, "bob")
        mod = _register_user(client, "mod", role_override=(engine, "moderator"))
        ch_id = _seed_channel(engine, scene_id="retro_forest_camp_2d_v1")

        # extra="forbid" rejects plaintext metadata fields
        bad_extra = _sign_trace_payload(user=alice, channel_id=ch_id)
        bad_extra["title"] = "plaintext leak"
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=bad_extra,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 422
        )

        # pin_note create + list + zero plaintext in DB
        secret_note = b"SECRET_PIN_NOTE_TEXT_9981"
        note_body = _sign_trace_payload(
            user=alice,
            channel_id=ch_id,
            surface_id="Trace_noticeboard_01",
            trace_kind="pin_note",
            meta_plaintext=secret_note,
        )
        r_note = client.post(
            f"/api/v1/channels/{ch_id}/traces",
            json=note_body,
            headers=_bearer(alice["access_token"]),
        )
        assert r_note.status_code == 201, r_note.text
        note_json = r_note.json()
        assert note_json["blob_uploaded"] is True
        assert note_json["ciphertext_byte_size"] == 0
        assert "storage_uuid_path" not in note_json

        with SyncSession(engine) as s:
            row = s.get(HearthTrace, UUID(note_json["id"]))
            assert row is not None
            assert secret_note not in row.meta_ciphertext
            assert row.storage_uuid_path is None

        # WS trace_created emitted
        assert any(ev[1] == "trace_created" for ev in ws_hub.events)

        # pin_image create -> blob upload -> download -> headers -> permissions
        img_ct = os.urandom(128 * 1024 + 17)
        img_body = _sign_trace_payload(
            user=alice,
            channel_id=ch_id,
            surface_id="Trace_table_01",
            trace_kind="pin_image",
            expected_blob_bytes=len(img_ct),
        )
        r_img = client.post(
            f"/api/v1/channels/{ch_id}/traces",
            json=img_body,
            headers=_bearer(alice["access_token"]),
        )
        assert r_img.status_code == 201, r_img.text
        img_id = r_img.json()["id"]
        assert r_img.json()["blob_uploaded"] is False

        # Non-author cannot upload blob
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/traces/{img_id}/blob",
                content=img_ct,
                headers={
                    **_bearer(bob["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 403
        )

        # Wrong byte length rejected
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/traces/{img_id}/blob",
                content=img_ct[:-5],
                headers={
                    **_bearer(alice["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 400
        )

        # Correct upload succeeds with 0600 file perms
        r_up = client.put(
            f"/api/v1/channels/{ch_id}/traces/{img_id}/blob",
            content=img_ct,
            headers={
                **_bearer(alice["access_token"]),
                "Content-Type": "application/octet-stream",
            },
        )
        assert r_up.status_code == 200, r_up.text
        assert r_up.json()["blob_uploaded"] is True
        assert r_up.json()["ciphertext_byte_size"] == len(img_ct)
        blob_path = uploads_dir / "traces" / f"{img_id}.enc"
        assert blob_path.is_file()
        assert stat.S_IMODE(blob_path.stat().st_mode) == 0o600

        # Duplicate upload rejected
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/traces/{img_id}/blob",
                content=img_ct,
                headers={
                    **_bearer(alice["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 409
        )

        # Download checks headers & exact ciphertext bytes
        r_dl = client.get(
            f"/api/v1/channels/{ch_id}/traces/{img_id}/blob",
            headers=_bearer(bob["access_token"]),
        )
        assert r_dl.status_code == 200
        assert r_dl.content == img_ct
        assert r_dl.headers["x-content-type-options"] == "nosniff"
        assert r_dl.headers["cache-control"] == "no-store"
        assert r_dl.headers["content-security-policy"] == "default-src 'none'"

        # audio_postcard create -> upload -> download
        aud_ct = os.urandom(32 * 1024)
        aud_body = _sign_trace_payload(
            user=bob,
            channel_id=ch_id,
            surface_id="Trace_noticeboard_01",
            trace_kind="audio_postcard",
            expected_blob_bytes=len(aud_ct),
        )
        r_aud = client.post(
            f"/api/v1/channels/{ch_id}/traces",
            json=aud_body,
            headers=_bearer(bob["access_token"]),
        )
        assert r_aud.status_code == 201
        aud_id = r_aud.json()["id"]
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/traces/{aud_id}/blob",
                content=aud_ct,
                headers={
                    **_bearer(bob["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 200
        )

        # List returns all 3 + coarse ember warmth
        r_list = client.get(
            f"/api/v1/channels/{ch_id}/traces",
            headers=_bearer(bob["access_token"]),
        )
        assert r_list.status_code == 200
        listing = r_list.json()
        assert listing["channel_id"] == ch_id
        assert len(listing["traces"]) == 3
        assert listing["ember_warmth"] >= 0.30

        # Non-author member cannot delete
        assert (
            client.delete(
                f"/api/v1/channels/{ch_id}/traces/{img_id}",
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 403
        )

        # Moderator can delete alice's image trace and unlink blob
        ws_hub.events.clear()
        r_del_mod = client.delete(
            f"/api/v1/channels/{ch_id}/traces/{img_id}",
            headers=_bearer(mod["access_token"]),
        )
        assert r_del_mod.status_code == 204
        assert not blob_path.exists()
        assert any(ev[1] == "trace_deleted" for ev in ws_hub.events)

        # Author can delete own audio trace and unlink blob
        aud_path = uploads_dir / "traces" / f"{aud_id}.enc"
        assert aud_path.is_file()
        assert (
            client.delete(
                f"/api/v1/channels/{ch_id}/traces/{aud_id}",
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 204
        )
        assert not aud_path.exists()
    engine.dispose()


def test_validation_caps_tampered_sig_and_max_24_traces(tmp_path: Path) -> None:
    app, engine, *_ = _build_env(tmp_path)
    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        ch_id = _seed_channel(engine, scene_id="retro_forest_camp_2d_v1")

        # Unknown surface_id for scene -> 400
        bad_surface = _sign_trace_payload(
            user=alice, channel_id=ch_id, surface_id="Trace_bar_01"
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=bad_surface,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 400
        )

        # Tampered signature -> 422
        tampered = _sign_trace_payload(user=alice, channel_id=ch_id)
        sig_raw = bytearray(base64.b64decode(tampered["sender_sig"]))
        sig_raw[0] ^= 0xFF
        tampered["sender_sig"] = _b64(bytes(sig_raw))
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=tampered,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 422
        )

        # pin_image > 5 MiB -> 413
        big_img = _sign_trace_payload(
            user=alice,
            channel_id=ch_id,
            trace_kind="pin_image",
            expected_blob_bytes=MAX_TRACE_IMAGE_BYTES + 1,
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=big_img,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 413
        )

        # audio_postcard > 512 KiB -> 413
        big_aud = _sign_trace_payload(
            user=alice,
            channel_id=ch_id,
            trace_kind="audio_postcard",
            expected_blob_bytes=MAX_AUDIO_POSTCARD_BYTES + 1,
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=big_aud,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 413
        )

        # TTL bounds (24..168)
        for bad_ttl in (23, 169):
            bad = _sign_trace_payload(user=alice, channel_id=ch_id, ttl_hours=bad_ttl)
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/traces",
                    json=bad,
                    headers=_bearer(alice["access_token"]),
                ).status_code
                == 422
            )

        # Max 24 active traces per channel -> 25th returns 409
        app.state.rate_limiter._buckets.clear()
        for i in range(MAX_ACTIVE_TRACES_PER_CHANNEL):
            if i == 20:
                # Clear sliding window limiter for test speed
                app.state.rate_limiter._buckets.clear()
            body = _sign_trace_payload(user=alice, channel_id=ch_id)
            r = client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=body,
                headers=_bearer(alice["access_token"]),
            )
            assert r.status_code == 201, f"failed on trace #{i + 1}: {r.text}"

        app.state.rate_limiter._buckets.clear()
        overflow = _sign_trace_payload(user=alice, channel_id=ch_id)
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=overflow,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 409
        )
    engine.dispose()


def test_quota_enforcement_and_admin_health_sql(tmp_path: Path) -> None:
    app, engine, *_ = _build_env(tmp_path)
    with TestClient(app) as client:
        with SyncSession(engine) as s:
            sc = s.get(ServerSettings, 1)
            assert sc is not None
            sc.user_quota_bytes = 100_000
            s.commit()
        owner = _register_user(client, "owner", role_override=(engine, "owner"))
        ch_id = _seed_channel(engine)

        # Upload 60_000 byte audio trace (fits within 100_000 quota)
        blob_1 = os.urandom(60_000)
        t1 = _sign_trace_payload(
            user=owner,
            channel_id=ch_id,
            trace_kind="audio_postcard",
            expected_blob_bytes=len(blob_1),
        )
        r1 = client.post(
            f"/api/v1/channels/{ch_id}/traces",
            json=t1,
            headers=_bearer(owner["access_token"]),
        )
        assert r1.status_code == 201
        r1_up = client.put(
            f"/api/v1/channels/{ch_id}/traces/{t1['id']}/blob",
            content=blob_1,
            headers={
                **_bearer(owner["access_token"]),
                "Content-Type": "application/octet-stream",
            },
        )
        assert r1_up.status_code == 200

        # Second 60_000 byte trace exceeds 100_000 quota -> 507
        t2 = _sign_trace_payload(
            user=owner,
            channel_id=ch_id,
            trace_kind="audio_postcard",
            expected_blob_bytes=60_000,
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=t2,
                headers=_bearer(owner["access_token"]),
            ).status_code
            == 507
        )

        # /api/v1/admin/health SQL includes HearthTrace bytes and file count
        health = client.get(
            "/api/v1/admin/health",
            headers=_bearer(owner["access_token"]),
        )
        assert health.status_code == 200, health.text
        storage = health.json()["storage"]
        assert storage["uploads_bytes"] == 60_000
        assert storage["uploads_file_count"] == 1
    engine.dispose()


def test_expiry_sweep_channel_delete_and_account_delete_unlink(tmp_path: Path) -> None:
    app, engine, sf, _, _, room_state, uploads_dir, _ = _build_env(tmp_path)
    with TestClient(app) as client:
        owner = _register_user(client, "owner", role_override=(engine, "owner"))
        alice = _register_user(client, "alice")
        ch_id = _seed_channel(engine)
        ch2_id = _seed_channel(engine, name="other")

        # Trace 1: will expire and be swept
        b1 = os.urandom(1024)
        t1 = _sign_trace_payload(
            user=alice, channel_id=ch_id, trace_kind="pin_image", expected_blob_bytes=len(b1)
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=t1,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 201
        )
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/traces/{t1['id']}/blob",
                content=b1,
                headers={
                    **_bearer(alice["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 200
        )

        # Trace 2: active trace in ch_id (later cleaned up by channel delete)
        b2 = os.urandom(1024)
        t2 = _sign_trace_payload(
            user=alice, channel_id=ch_id, trace_kind="pin_image", expected_blob_bytes=len(b2)
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=t2,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 201
        )
        assert (
            client.put(
                f"/api/v1/channels/{ch_id}/traces/{t2['id']}/blob",
                content=b2,
                headers={
                    **_bearer(alice["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 200
        )

        # Trace 3: active trace in ch2_id (later cleaned up by account delete)
        b3 = os.urandom(1024)
        t3 = _sign_trace_payload(
            user=alice, channel_id=ch2_id, trace_kind="audio_postcard", expected_blob_bytes=len(b3)
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch2_id}/traces",
                json=t3,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 201
        )
        assert (
            client.put(
                f"/api/v1/channels/{ch2_id}/traces/{t3['id']}/blob",
                content=b3,
                headers={
                    **_bearer(alice["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 200
        )

        # Expire trace 1
        with SyncSession(engine) as s:
            row = s.get(HearthTrace, UUID(t1["id"]))
            assert row is not None
            row.expires_at = datetime.now(UTC) - timedelta(minutes=5)
            s.commit()

        p1 = uploads_dir / "traces" / f"{t1['id']}.enc"
        p2 = uploads_dir / "traces" / f"{t2['id']}.enc"
        p3 = uploads_dir / "traces" / f"{t3['id']}.enc"
        assert p1.is_file() and p2.is_file() and p3.is_file()

        summary = asyncio.run(run_maintenance_sweep(sf, uploads_dir, room_state))
        assert summary["expired_traces_deleted"] == 1
        assert not p1.exists()
        assert p2.is_file() and p3.is_file()

        # Delete ch_id -> unlinks p2
        assert (
            client.delete(
                f"/api/v1/channels/{ch_id}",
                headers=_bearer(owner["access_token"]),
            ).status_code
            == 204
        )
        assert not p2.exists()
        assert p3.is_file()

        # Delete alice's account -> unlinks p3
        del_acc = client.request(
            "DELETE",
            "/api/v1/auth/me",
            json={
                "auth_secret_b64": _b64(alice["auth_secret"]),
                "confirm_username": alice["username"],
            },
            headers=_bearer(alice["access_token"]),
        )
        assert del_acc.status_code == 200, del_acc.text
        assert not p3.exists()
    engine.dispose()


def test_isolation_blocks_dm_and_bot_guest_403(tmp_path: Path) -> None:
    app, engine, *_ = _build_env(tmp_path)
    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        bob = _register_user(client, "bob")
        priv_ch = _seed_channel(engine, is_private=True, member_ids=[alice["user_id"]])
        pub_ch = _seed_channel(engine, name="pub")
        dm_ch = _seed_channel(engine, name="dm", ch_type="dm", member_ids=[alice["user_id"]])

        # Private channel isolation
        t_priv = _sign_trace_payload(user=alice, channel_id=priv_ch)
        assert (
            client.post(
                f"/api/v1/channels/{priv_ch}/traces",
                json=t_priv,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 201
        )
        assert (
            client.get(
                f"/api/v1/channels/{priv_ch}/traces",
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 403
        )

        # DM channel -> 400
        assert (
            client.get(
                f"/api/v1/channels/{dm_ch}/traces",
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 400
        )

        # Blocked author hiding (list + blob 404)
        blob = os.urandom(512)
        t_pub = _sign_trace_payload(
            user=alice, channel_id=pub_ch, trace_kind="pin_image", expected_blob_bytes=len(blob)
        )
        assert (
            client.post(
                f"/api/v1/channels/{pub_ch}/traces",
                json=t_pub,
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 201
        )
        assert (
            client.put(
                f"/api/v1/channels/{pub_ch}/traces/{t_pub['id']}/blob",
                content=blob,
                headers={
                    **_bearer(alice["access_token"]),
                    "Content-Type": "application/octet-stream",
                },
            ).status_code
            == 200
        )
        with SyncSession(engine) as s:
            s.add(
                Friendship(
                    id=uuid4(),
                    user_id=UUID(bob["user_id"]),
                    peer_user_id=UUID(alice["user_id"]),
                    peer_handle="alice@campfire.local",
                    peer_domain="campfire.local",
                    status="blocked",
                )
            )
            s.commit()

        r_list = client.get(
            f"/api/v1/channels/{pub_ch}/traces",
            headers=_bearer(bob["access_token"]),
        )
        assert r_list.status_code == 200
        assert r_list.json()["traces"] == []
        assert (
            client.get(
                f"/api/v1/channels/{pub_ch}/traces/{t_pub['id']}/blob",
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 404
        )

        # Guest -> 403
        with SyncSession(engine) as s:
            u = s.get(User, UUID(bob["user_id"]))
            assert u is not None
            u.role = "guest"
            s.commit()
        app.state.auth_cache.invalidate_user(UUID(bob["user_id"]))
        assert (
            client.get(
                f"/api/v1/channels/{pub_ch}/traces",
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 403
        )

        # Bot -> 403
        with SyncSession(engine) as s:
            u = s.get(User, UUID(bob["user_id"]))
            assert u is not None
            u.role = "member"
            u.is_bot = True
            s.commit()
        app.state.auth_cache.invalidate_user(UUID(bob["user_id"]))
        assert (
            client.get(
                f"/api/v1/channels/{pub_ch}/traces",
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 403
        )
    engine.dispose()


# ---------------------------------------------------------------------------
# 3. Living Ember Warmth Decay, Quantization & WS Throttling
# ---------------------------------------------------------------------------


def test_ember_decay_math_and_tiers() -> None:
    now = datetime(2026, 12, 27, 20, 0, 0, tzinfo=UTC)
    assert compute_decayed_ember_warmth(0.0, None, now) == (0.0, "cold")
    assert compute_decayed_ember_warmth(0.049, now, now) == (0.0, "cold")
    assert compute_decayed_ember_warmth(0.05, now, now) == (0.05, "smoldering")
    assert compute_decayed_ember_warmth(0.24, now, now) == (0.20, "smoldering")
    assert compute_decayed_ember_warmth(0.25, now, now) == (0.25, "warm")
    assert compute_decayed_ember_warmth(0.54, now, now) == (0.50, "warm")
    assert compute_decayed_ember_warmth(0.55, now, now) == (0.55, "glowing")
    assert compute_decayed_ember_warmth(0.79, now, now) == (0.75, "glowing")
    assert compute_decayed_ember_warmth(0.80, now, now) == (0.80, "blazing")
    assert compute_decayed_ember_warmth(1.80, now, now) == (1.0, "blazing")

    # After 1 half-life (6h), 0.80 decays to 0.40 ("warm")
    six_hours_ago = now - timedelta(hours=6)
    assert compute_decayed_ember_warmth(0.80, six_hours_ago, now) == (0.40, "warm")
    # After 5 half-lives (30h), 0.80 decays to 0.025 -> snapped to 0.0 ("cold")
    assert compute_decayed_ember_warmth(0.80, now - timedelta(hours=30), now) == (0.0, "cold")


def test_ember_bump_ws_throttling_and_activity_integrations(tmp_path: Path) -> None:
    app, engine, sf, ws_hub, _, room_state, _, _ = _build_env(tmp_path)
    ch_id = _seed_channel(engine, name="hearth", ch_type="campfire")

    # Unit test WS throttling: 0.02 -> stays 0.0 (no emit); +0.04 -> 0.06 -> 0.05 (emit!)
    async def _run_throttle() -> None:
        async with sf() as db:
            now = datetime.now(UTC)
            await bump_channel_ember(db, UUID(ch_id), 0.02, ws_hub=ws_hub, now=now)
            await db.commit()
            assert not any(e[1] == "ember_warmth_updated" for e in ws_hub.events)

            await bump_channel_ember(db, UUID(ch_id), 0.04, ws_hub=ws_hub, now=now)
            await db.commit()
            ember_events = [e for e in ws_hub.events if e[1] == "ember_warmth_updated"]
            assert len(ember_events) == 1
            assert ember_events[0][2]["ember_warmth"] == 0.05
            assert ember_events[0][2]["ember_tier"] == "smoldering"

            # +0.02 -> 0.08 -> still quantized at 0.05 (NO second emit!)
            await bump_channel_ember(db, UUID(ch_id), 0.02, ws_hub=ws_hub, now=now)
            await db.commit()
            assert len([e for e in ws_hub.events if e[1] == "ember_warmth_updated"]) == 1

    asyncio.run(_run_throttle())

    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        bob = _register_user(client, "bob")

        # Message bumps ember (+0.05)
        r_msg = client.post(
            f"/api/v1/channels/{ch_id}/messages",
            json=_sign_msg_payload(alice, ch_id),
            headers=_bearer(alice["access_token"]),
        )
        assert r_msg.status_code == 201, r_msg.text

        # Spark with channel_id bumps ember (+0.10)
        spark_id = str(uuid4())
        nonce = os.urandom(AES256GCM_NONCE_LEN)
        aad = build_spark_note_aad(ch_id, spark_id, alice["user_id"], 1)
        ct = aead_encrypt(os.urandom(32), nonce, b"heading over", aad)
        sig = sig_sign(
            alice["ik_kp"].private_key,
            aad + b"|" + nonce + ct,
            domain_prefix=b"campfire-spark-sig-v1|",
        )
        r_spark = client.post(
            "/api/v1/sparks",
            json={
                "id": spark_id,
                "channel_id": ch_id,
                "eta_minutes": 10,
                "ttl_minutes": 30,
                "epoch": 1,
                "sender_device_id": alice["device_id"],
                "note_nonce": _b64(nonce),
                "note_ciphertext": _b64(ct),
                "sender_sig": _b64(sig),
            },
            headers=_bearer(alice["access_token"]),
        )
        assert r_spark.status_code == 201, r_spark.text

        # Trace bumps ember (+0.12)
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/traces",
                json=_sign_trace_payload(user=bob, channel_id=ch_id),
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 201
        )

        # Campfire join bumps ember (+0.18) and lights channel with 2 occupants
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/join",
                json={},
                headers=_bearer(alice["access_token"]),
            ).status_code
            == 200
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/join",
                json={},
                headers=_bearer(bob["access_token"]),
            ).status_code
            == 200
        )

        # Verify ChannelPublic exposes ember_warmth and ember_tier
        ch_list = client.get("/api/v1/channels", headers=_bearer(alice["access_token"]))
        assert ch_list.status_code == 200
        ch_pub = next(c for c in ch_list.json() if c["id"] == ch_id)
        # ~0.08 + 0.05 + 0.10 + 0.12 + 0.18 + 0.18 = ~0.71 -> quantized 0.70 ("glowing")
        assert ch_pub["ember_warmth"] >= 0.65
        assert ch_pub["ember_tier"] in {"glowing", "blazing"}

        # Mark 2 occupants joined in room_state and check LitChannelPublic
        asyncio.run(
            room_state.mark_joined(UUID(ch_id), alice["user_id"], {"display_name": "Alice"})
        )
        asyncio.run(
            room_state.mark_joined(UUID(ch_id), bob["user_id"], {"display_name": "Bob"})
        )
        status_resp = client.get(
            "/api/v1/hearth/status", headers=_bearer(alice["access_token"])
        )
        assert status_resp.status_code == 200
        lit = status_resp.json()["lit_channels"]
        assert len(lit) == 1
        assert lit[0]["channel_id"] == ch_id
        assert lit[0]["ember_warmth"] == ch_pub["ember_warmth"]
        assert lit[0]["ember_tier"] == ch_pub["ember_tier"]

        # Verify ember_warmth_updated WS event carries channel_id, ember_warmth, ember_tier
        ev_payloads = [e[2] for e in ws_hub.events if e[1] == "ember_warmth_updated"]
        assert len(ev_payloads) >= 3
        for p in ev_payloads:
            assert set(p.keys()) == {"channel_id", "ember_warmth", "ember_tier"}
    engine.dispose()

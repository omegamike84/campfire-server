"""Phase 6 Wave 1 tests: custom rooms, jukebox, custom avatars, group DMs, and room toys."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import secrets
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text

from campfire_server.config import Settings
from campfire_server.db import (
    Channel,
    CustomAvatarAsset,
    CustomJukeboxTrack,
    CustomRoom,
    DmParticipant,
    DmThread,
    Invite,
    Message,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    AVATAR_ASSET_SIG_DOMAIN,
    JUKEBOX_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    ROOM_PACK_SIG_DOMAIN,
    aead_encrypt,
    build_avatar_asset_sig_payload,
    build_jukebox_sig_payload,
    build_room_pack_sig_payload,
    decrypt_message,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    invite_code_prefix,
)
from campfire_server.ws_hub import AppWsHub
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _FakeLiveKitService,
    _SqliteTestDb,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _sha384_hex(data: bytes) -> str:
    return hashlib.sha384(data).hexdigest()


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.all_events: list[tuple[str, dict[str, Any]]] = []
        self.channel_events: list[tuple[str, set[str] | None, str, dict[str, Any]]] = []
        self.user_events: list[tuple[str, str, dict[str, Any]]] = []

    async def broadcast_all(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        self.all_events.append((event_type, payload))
        return await super().broadcast_all(event_type, payload, exclude_user_id=exclude_user_id)

    async def broadcast_channel(
        self,
        channel_id: str | UUID,
        member_user_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        normalized = (
            {str(uid).lower() for uid in member_user_ids} if member_user_ids is not None else None
        )
        self.channel_events.append((str(channel_id).lower(), normalized, event_type, payload))
        return await super().broadcast_channel(
            channel_id,
            member_user_ids,
            event_type,
            payload,
            exclude_user_id=exclude_user_id,
        )

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        self.user_events.append((str(user_id).lower(), event_type, payload))
        return await super().send_to_user(user_id, event_type, payload)


def _register_human(
    client: TestClient,
    sqlite_db: _SqliteTestDb,
    *,
    username: str,
    display_name: str,
    role: str = "member",
) -> dict[str, Any]:
    invite_code = f"INV-{secrets.token_urlsafe(12)}"
    with sqlite_db.sync_session() as db:
        db.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(invite_code),
                code_prefix=invite_code_prefix(invite_code),
                grants_role=role,
                max_uses=1,
            )
        )
        db.commit()

    ik = sig_keygen()
    dk = kem_keygen()
    device_id = uuid4()
    auth_salt = os.urandom(16)
    recovery_salt = os.urandom(16)
    password = f"pw-{username}-12345".encode()
    recovery_key = f"rk-{username}-99999".encode()
    pw_keys = derive_password_keys(password, auth_salt)
    rk_keys = derive_recovery_keys(recovery_key, recovery_salt)
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": display_name,
            "invite_code": invite_code,
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(recovery_salt),
            "recovery_auth_secret_b64": _b64(rk_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(b"desktop"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(
                    (pw_n := os.urandom(12)) + aead_encrypt(pw_keys.vault_key, pw_n, b"v")
                ),
                "recovery_wrapped_vault": _b64(
                    (rk_n := os.urandom(12)) + aead_encrypt(rk_keys.recovery_vault_key, rk_n, b"v")
                ),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return {
        "user_id": UUID(body["user"]["id"]),
        "username": username,
        "device_id": device_id,
        "ik": ik,
        "dk": dk,
        "password_auth_secret_b64": _b64(pw_keys.auth_secret),
        "token": body["access_token"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _sign_message(
    *,
    channel_id: UUID,
    author_id: UUID,
    epoch: int,
    sender_device_id: UUID,
    sender_ik_priv: bytes,
    cek: bytes,
    plaintext: bytes,
) -> dict[str, Any]:
    mid = uuid4()
    enc = encrypt_message(
        cek=cek,
        channel_id=str(channel_id),
        obj_uuid=str(mid),
        author_id=str(author_id),
        epoch=epoch,
        plaintext=plaintext,
    )
    sig = sig_sign(
        sender_ik_priv,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": str(mid),
        "sender_device_id": str(sender_device_id),
        "epoch": epoch,
        "message_type": "default",
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }


def _assert_download_headers(headers: Any) -> None:
    assert "attachment" in headers.get("content-disposition", "").lower()
    assert headers.get("x-content-type-options") == "nosniff"
    assert headers.get("content-security-policy") == "default-src 'none'"
    assert headers.get("cache-control") == "private, no-store"


def _make_encrypted_fek() -> tuple[str, str]:
    nonce = os.urandom(12)
    key = os.urandom(32)
    wrapped = aead_encrypt(key, nonce, os.urandom(32))
    return _b64(wrapped), _b64(nonce)


@pytest.fixture()
def env(tmp_path: Path):
    sqlite_db = _SqliteTestDb()
    lk_service = _FakeLiveKitService()
    ws_hub = _RecordingWsHub()
    uploads_dir = tmp_path / "uploads"

    settings = Settings(
        _env_file=None,
        secret_key="66" * 32,
        dev_mode=False,
        community_name="Campfire Phase 6 Test",
        home_domain="camp.local",
        require_invite=True,
        uploads_dir=uploads_dir,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url="wss://camp.local/livekit",
    )
    app = create_app(
        settings=settings,
        session_factory=sqlite_db.session_factory,
        livekit_service=lk_service,
        ws_hub=ws_hub,
    )
    with TestClient(app) as client:
        owner = _register_human(
            client, sqlite_db, username="owner", display_name="Owner", role="owner"
        )
        admin = _register_human(
            client, sqlite_db, username="admin", display_name="Admin", role="admin"
        )
        alice = _register_human(
            client, sqlite_db, username="alice", display_name="Alice", role="member"
        )
        bob = _register_human(
            client, sqlite_db, username="bob", display_name="Bob", role="member"
        )
        carol = _register_human(
            client, sqlite_db, username="carol", display_name="Carol", role="member"
        )
        dave = _register_human(
            client, sqlite_db, username="dave", display_name="Dave", role="member"
        )
        yield {
            "app": app,
            "client": client,
            "db": sqlite_db,
            "uploads_dir": uploads_dir,
            "ws_hub": ws_hub,
            "lk": lk_service,
            "owner": owner,
            "admin": admin,
            "alice": alice,
            "bob": bob,
            "carol": carol,
            "dave": dave,
        }


# ---------------------------------------------------------------------------
# 1. Alembic migration 0014
# ---------------------------------------------------------------------------


def test_alembic_0014_single_head_roundtrip_and_pg_ddl(tmp_path: Path) -> None:
    alembic_ini = _SERVER_ROOT / "alembic.ini"
    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))

    script = ScriptDirectory.from_config(cfg)
    assert len(script.get_heads()) == 1
    rev = script.get_revision("0014_phase6_rooms_jukebox_group_dms")
    assert rev is not None
    assert rev.down_revision == "0013_phase55_bots_and_commands"

    db_path = tmp_path / "mig0014.db"
    db_url = f"sqlite:///{db_path}"
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0014_phase6_rooms_jukebox_group_dms")
    sync_engine = create_engine(db_url)
    with sync_engine.connect() as conn:
        insp = inspect(conn)
        tables = set(insp.get_table_names())
        assert {"custom_rooms", "custom_jukebox_tracks", "custom_avatar_assets"} <= tables
        ch_cols = {c["name"] for c in insp.get_columns("channels")}
        assert {"scene_source", "scene_sha384", "workshop_id"} <= ch_cols
        dm_cols = {c["name"]: c for c in insp.get_columns("dm_threads")}
        assert {"is_group", "owner_id", "name_ciphertext", "name_nonce"} <= set(dm_cols)
        assert dm_cols["pair_key"]["nullable"] is True
        dmp_cols = {c["name"]: c for c in insp.get_columns("dm_participants")}
        assert dmp_cols["peer_handle"]["nullable"] is True
        dmp_idx = {i["name"] for i in insp.get_indexes("dm_participants")}
        assert "ix_dm_participants_user_id" in dmp_idx
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        assert version == "0014_phase6_rooms_jukebox_group_dms"
    sync_engine.dispose()

    command.downgrade(cfg, "0013_phase55_bots_and_commands")
    sync_engine2 = create_engine(db_url)
    with sync_engine2.connect() as conn:
        insp = inspect(conn)
        tables = set(insp.get_table_names())
        assert "custom_rooms" not in tables
        assert "custom_jukebox_tracks" not in tables
        assert "custom_avatar_assets" not in tables
        ch_cols = {c["name"] for c in insp.get_columns("channels")}
        assert "scene_source" not in ch_cols
        dm_cols = {c["name"]: c for c in insp.get_columns("dm_threads")}
        assert "is_group" not in dm_cols
        assert dm_cols["pair_key"]["nullable"] is False
    sync_engine2.dispose()

    command.upgrade(cfg, "0014_phase6_rooms_jukebox_group_dms")

    # Offline PostgreSQL DDL sanity check
    pg_cfg = AlembicConfig(str(alembic_ini))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option("sqlalchemy.url", "postgresql+asyncpg://u:p@localhost/db")
    buf = io.StringIO()
    with redirect_stdout(buf):
        command.upgrade(
            pg_cfg,
            "0013_phase55_bots_and_commands:0014_phase6_rooms_jukebox_group_dms",
            sql=True,
        )
    sql = buf.getvalue()
    assert "CREATE TABLE custom_rooms" in sql
    assert "CREATE TABLE custom_jukebox_tracks" in sql
    assert "CREATE TABLE custom_avatar_assets" in sql
    assert "ck_channels_scene_source_valid" in sql
    assert "ck_dm_threads_group_pair_key_valid" in sql
    assert "ix_dm_participants_user_id" in sql


# ---------------------------------------------------------------------------
# 2. Custom Rooms (.cfroom.enc + Workshop) & Dynamic Manifests
# ---------------------------------------------------------------------------


def test_custom_rooms_e2ee_and_workshop_flow(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    owner = env["owner"]
    alice = env["alice"]
    ws_hub: _RecordingWsHub = env["ws_hub"]
    uploads_dir: Path = env["uploads_dir"]

    # Discovery capabilities include all Phase 6 flags
    info = client.get("/api/v1/info").json()
    for cap in (
        "custom_rooms_cfroom",
        "workshop_rooms",
        "jukebox_e2ee",
        "custom_avatars",
        "group_dms_e2ee",
        "room_toys",
    ):
        assert cap in info["capabilities"]

    # Built-in collision returns 409
    blob = os.urandom(2048)
    blob_sha = _sha384_hex(blob)
    wrapped_fek_b64, nonce_b64 = _make_encrypted_fek()
    wrapped_fek_bytes = base64.b64decode(wrapped_fek_b64)
    nonce_bytes = base64.b64decode(nonce_b64)
    collision_manifest = {"seats": [{"id": "log_1"}]}
    collision_sig = sig_sign(
        owner["ik"].private_key,
        build_room_pack_sig_payload(
            "retro_forest_camp_2d_v1",
            "server_e2ee",
            "2d",
            blob_sha,
            None,
            manifest=collision_manifest,
            wrapped_fek=wrapped_fek_bytes,
            nonce=nonce_bytes,
        ),
        domain_prefix=ROOM_PACK_SIG_DOMAIN,
    )
    r_col = client.post(
        "/api/v1/admin/custom-rooms",
        headers=owner["headers"],
        json={
            "scene_id": "retro_forest_camp_2d_v1",
            "source": "server_e2ee",
            "renderer": "2d",
            "display_name": "Collision",
            "theme_tag": "forest",
            "max_occupants": 8,
            "manifest": collision_manifest,
            "scene_sha384": blob_sha,
            "wrapped_fek_b64": wrapped_fek_b64,
            "nonce_b64": nonce_b64,
            "sender_device_id": str(owner["device_id"]),
            "sender_sig_b64": _b64(collision_sig),
        },
    )
    assert r_col.status_code == 409, r_col.text

    # Register server_e2ee custom room
    scene_id = "mystic_cabin_2d_v1"
    room_manifest = {
        "spawns": [{"id": "spawn_door"}],
        "seats": [{"id": "armchair_1"}, {"id": "sofa_2"}],
        "screens": [{"id": "wall_tv"}],
        "audio_zones": [{"id": "hearth"}],
    }
    sig = sig_sign(
        owner["ik"].private_key,
        build_room_pack_sig_payload(
            scene_id,
            "server_e2ee",
            "2d",
            blob_sha,
            None,
            manifest=room_manifest,
            wrapped_fek=wrapped_fek_bytes,
            nonce=nonce_bytes,
        ),
        domain_prefix=ROOM_PACK_SIG_DOMAIN,
    )
    r_create = client.post(
        "/api/v1/admin/custom-rooms",
        headers=owner["headers"],
        json={
            "scene_id": scene_id,
            "source": "server_e2ee",
            "renderer": "2d",
            "display_name": "Mystic Cabin",
            "theme_tag": "cozy_cabin",
            "tile_size": 32,
            "mood_preset": "warm_dusk",
            "max_occupants": 12,
            "manifest": room_manifest,
            "scene_sha384": blob_sha,
            "wrapped_fek_b64": wrapped_fek_b64,
            "nonce_b64": nonce_b64,
            "sender_device_id": str(owner["device_id"]),
            "sender_sig_b64": _b64(sig),
        },
    )
    assert r_create.status_code == 201, r_create.text
    created = r_create.json()
    assert created["scene_id"] == scene_id
    assert created["has_blob"] is False

    # Non-admin cannot register custom room
    r_forbidden = client.post(
        "/api/v1/admin/custom-rooms",
        headers=alice["headers"],
        json={
            "scene_id": "nope_room",
            "source": "server_e2ee",
            "renderer": "2d",
            "display_name": "Nope",
            "theme_tag": "forest",
            "max_occupants": 8,
            "manifest": {},
            "scene_sha384": blob_sha,
            "wrapped_fek_b64": wrapped_fek_b64,
            "nonce_b64": nonce_b64,
            "sender_device_id": str(alice["device_id"]),
            "sender_sig_b64": _b64(sig),
        },
    )
    assert r_forbidden.status_code == 403

    # SHA-384 mismatch returns 422 and leaves no blob
    r_bad = client.post(
        f"/api/v1/admin/custom-rooms/{scene_id}/blob",
        headers={**owner["headers"], "Content-Type": "application/octet-stream"},
        content=b"tampered-room-bytes",
    )
    assert r_bad.status_code == 422, r_bad.text
    assert not (uploads_dir / "rooms" / f"{created['id']}.cfroom.enc").exists()

    # Valid streaming upload succeeds
    r_up = client.post(
        f"/api/v1/admin/custom-rooms/{scene_id}/blob",
        headers={**owner["headers"], "Content-Type": "application/octet-stream"},
        content=blob,
    )
    assert r_up.status_code == 200, r_up.text
    assert r_up.json()["has_blob"] is True
    assert r_up.json()["ciphertext_byte_size"] == len(blob)

    # Authenticated download returns exact bytes + security headers
    r_dl = client.get(f"/api/v1/custom-rooms/{scene_id}/blob", headers=alice["headers"])
    assert r_dl.status_code == 200
    assert r_dl.content == blob
    _assert_download_headers(r_dl.headers)

    # Info endpoint exposes custom scene provenance
    info2 = client.get("/api/v1/info").json()
    scene_entry = next(s for s in info2["scenes"] if s["scene_id"] == scene_id)
    assert scene_entry["scene_source"] == "server_e2ee"
    assert scene_entry["scene_sha384"] == blob_sha
    assert scene_entry["workshop_id"] is None

    # Dynamic channel creation & seat claim using custom manifest
    r_ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={
            "name": "cabin-hangout",
            "type": "campfire",
            "scene_id": scene_id,
            "max_occupants": 12,
        },
    )
    assert r_ch.status_code == 201, r_ch.text
    ch = r_ch.json()
    assert ch["scene_id"] == scene_id
    assert ch["scene_source"] == "server_e2ee"
    assert ch["scene_sha384"] == blob_sha

    r_join = client.post(f"/api/v1/channels/{ch['id']}/join", headers=alice["headers"])
    assert r_join.status_code == 200, r_join.text
    snap = r_join.json()["room_snapshot"]
    assert snap["scene_source"] == "server_e2ee"
    assert snap["scene_sha384"] == blob_sha
    assert snap["workshop_id"] is None

    r_seat = client.post(
        f"/api/v1/channels/{ch['id']}/seats/claim",
        headers=alice["headers"],
        json={"seat_id": "armchair_1"},
    )
    assert r_seat.status_code == 200, r_seat.text
    r_bad_seat = client.post(
        f"/api/v1/channels/{ch['id']}/seats/claim",
        headers=alice["headers"],
        json={"seat_id": "nonexistent_chair"},
    )
    assert r_bad_seat.status_code in (400, 422)

    # Delete while in use returns 409
    r_del_busy = client.delete(
        f"/api/v1/admin/custom-rooms/{scene_id}", headers=owner["headers"]
    )
    assert r_del_busy.status_code == 409

    # Delete channel, then delete custom room cleanly
    assert (
        client.delete(f"/api/v1/channels/{ch['id']}", headers=owner["headers"]).status_code == 204
    )
    assert (
        client.delete(
            f"/api/v1/admin/custom-rooms/{scene_id}", headers=owner["headers"]
        ).status_code
        == 204
    )
    assert not (uploads_dir / "rooms" / f"{created['id']}.cfroom.enc").exists()
    assert any(ev[0] == "custom_room_updated" for ev in ws_hub.all_events)

    # Workshop room reference
    ws_id = "steam_workshop.item-42"
    ws_sha = _sha384_hex(b"workshop-pack-digest")
    ws_scene_id = "ws_tavern_3d_v1"
    ws_manifest = {"seats": [{"id": "barstool_1"}]}
    ws_sig = sig_sign(
        owner["ik"].private_key,
        build_room_pack_sig_payload(
            ws_scene_id, "workshop", "3d", ws_sha, ws_id, manifest=ws_manifest
        ),
        domain_prefix=ROOM_PACK_SIG_DOMAIN,
    )
    r_ws = client.post(
        "/api/v1/admin/custom-rooms",
        headers=owner["headers"],
        json={
            "scene_id": ws_scene_id,
            "source": "workshop",
            "renderer": "3d",
            "display_name": "Workshop Tavern",
            "theme_tag": "tavern",
            "max_occupants": 16,
            "manifest": ws_manifest,
            "workshop_id": ws_id,
            "scene_sha384": ws_sha,
            "sender_device_id": str(owner["device_id"]),
            "sender_sig_b64": _b64(ws_sig),
        },
    )
    assert r_ws.status_code == 201, r_ws.text
    assert r_ws.json()["workshop_id"] == ws_id
    # Workshop rooms reject .cfroom.enc blob uploads
    r_ws_blob = client.post(
        f"/api/v1/admin/custom-rooms/{ws_scene_id}/blob",
        headers={**owner["headers"], "Content-Type": "application/octet-stream"},
        content=b"should-reject",
    )
    assert r_ws_blob.status_code == 400
    assert (
        client.delete(
            f"/api/v1/admin/custom-rooms/{ws_scene_id}", headers=owner["headers"]
        ).status_code
        == 204
    )


def test_custom_room_loaded_on_restart(env: dict[str, Any]) -> None:
    sqlite_db: _SqliteTestDb = env["db"]
    client: TestClient = env["client"]
    owner = env["owner"]
    sha = _sha384_hex(b"persisted-room")
    restarted_manifest = {"seats": [{"id": "bench_a"}]}
    sig = sig_sign(
        owner["ik"].private_key,
        build_room_pack_sig_payload(
            "restarted_room_2d", "workshop", "2d", sha, "ws_99", manifest=restarted_manifest
        ),
        domain_prefix=ROOM_PACK_SIG_DOMAIN,
    )
    r = client.post(
        "/api/v1/admin/custom-rooms",
        headers=owner["headers"],
        json={
            "scene_id": "restarted_room_2d",
            "source": "workshop",
            "renderer": "2d",
            "display_name": "Restarted Room",
            "theme_tag": "retro",
            "max_occupants": 6,
            "manifest": restarted_manifest,
            "workshop_id": "ws_99",
            "scene_sha384": sha,
            "sender_device_id": str(owner["device_id"]),
            "sender_sig_b64": _b64(sig),
        },
    )
    assert r.status_code == 201
    with sqlite_db.sync_session() as db:
        row = db.execute(
            select(CustomRoom).where(CustomRoom.scene_id == "restarted_room_2d")
        ).scalar_one()
        assert row.workshop_id == "ws_99"

    # Spin up a fresh app against the same DB
    fresh_settings = Settings(
        _env_file=None,
        secret_key="66" * 32,
        dev_mode=False,
        community_name="Campfire Restart Test",
        home_domain="camp.local",
        uploads_dir=env["uploads_dir"],
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
    )
    app2 = create_app(
        settings=fresh_settings,
        session_factory=sqlite_db.session_factory,
        livekit_service=env["lk"],
    )
    with TestClient(app2) as c2:
        info = c2.get("/api/v1/info").json()
        assert "restarted_room_2d" in info["scene_ids"]


# ---------------------------------------------------------------------------
# 3. E2EE Jukebox Tracks
# ---------------------------------------------------------------------------


def test_jukebox_tracks_upload_scoping_and_delete(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    owner = env["owner"]
    alice = env["alice"]
    bob = env["bob"]
    uploads_dir: Path = env["uploads_dir"]
    ws_hub: _RecordingWsHub = env["ws_hub"]

    # Create a private channel with owner + alice only (bob excluded)
    priv_ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={
            "name": "secret-lounge",
            "type": "text",
            "is_private": True,
            "member_ids": [str(alice["user_id"])],
        },
    ).json()
    priv_ch_id = UUID(priv_ch["id"])

    track_id = uuid4()
    audio_blob = os.urandom(4096)
    audio_sha = _sha384_hex(audio_blob)
    title_nonce = os.urandom(12)
    title_ct = aead_encrypt(os.urandom(32), title_nonce, b"SUPER_SECRET_TRACK_TITLE")
    wrapped_fek_b64, nonce_b64 = _make_encrypted_fek()
    sig = sig_sign(
        owner["ik"].private_key,
        build_jukebox_sig_payload(
            str(track_id),
            str(priv_ch_id),
            1,
            185_000,
            audio_sha,
            title_ciphertext=title_ct,
            title_nonce=title_nonce,
            wrapped_fek=base64.b64decode(wrapped_fek_b64),
            nonce=base64.b64decode(nonce_b64),
        ),
        domain_prefix=JUKEBOX_SIG_DOMAIN,
    )

    r_create = client.post(
        "/api/v1/admin/jukebox/tracks",
        headers=owner["headers"],
        json={
            "id": str(track_id),
            "channel_id": str(priv_ch_id),
            "title_ciphertext_b64": _b64(title_ct),
            "title_nonce_b64": _b64(title_nonce),
            "duration_ms": 185_000,
            "epoch": 1,
            "wrapped_fek_b64": wrapped_fek_b64,
            "nonce_b64": nonce_b64,
            "blob_sha384": audio_sha,
            "sender_device_id": str(owner["device_id"]),
            "sender_sig_b64": _b64(sig),
        },
    )
    assert r_create.status_code == 201, r_create.text

    # SHA-384 mismatch returns 422
    r_bad = client.post(
        f"/api/v1/admin/jukebox/tracks/{track_id}/blob",
        headers={**owner["headers"], "Content-Type": "application/octet-stream"},
        content=b"wrong-audio",
    )
    assert r_bad.status_code == 422

    # Valid upload
    r_up = client.post(
        f"/api/v1/admin/jukebox/tracks/{track_id}/blob",
        headers={**owner["headers"], "Content-Type": "application/octet-stream"},
        content=audio_blob,
    )
    assert r_up.status_code == 200
    assert r_up.json()["has_blob"] is True

    # Member (alice) sees & downloads track with strict headers
    alice_list = client.get(
        f"/api/v1/jukebox/tracks?channel_id={priv_ch_id}", headers=alice["headers"]
    )
    assert alice_list.status_code == 200
    assert [t["id"] for t in alice_list.json()] == [str(track_id)]
    r_dl = client.get(f"/api/v1/jukebox/tracks/{track_id}/blob", headers=alice["headers"])
    assert r_dl.status_code == 200
    assert r_dl.content == audio_blob
    _assert_download_headers(r_dl.headers)

    # Non-member (bob) cannot list or download private channel track
    assert client.get("/api/v1/jukebox/tracks", headers=bob["headers"]).json() == []
    assert (
        client.get(
            f"/api/v1/jukebox/tracks?channel_id={priv_ch_id}", headers=bob["headers"]
        ).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/jukebox/tracks/{track_id}/blob", headers=bob["headers"]).status_code
        == 403
    )

    # Delete removes blob and emits jukebox_updated
    assert (
        client.delete(
            f"/api/v1/admin/jukebox/tracks/{track_id}", headers=owner["headers"]
        ).status_code
        == 204
    )
    assert not (uploads_dir / "jukebox" / f"{track_id}.ogg.enc").exists()
    assert any(ev[2] == "jukebox_updated" for ev in ws_hub.channel_events)


# ---------------------------------------------------------------------------
# 4. Custom Avatar Assets
# ---------------------------------------------------------------------------


def test_custom_avatar_assets_cap_ownership_and_bot_rejection(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    owner = env["owner"]
    alice = env["alice"]
    bob = env["bob"]
    uploads_dir: Path = env["uploads_dir"]

    blob = os.urandom(1024)
    blob_sha = _sha384_hex(blob)
    asset_id = uuid4()
    sig = sig_sign(
        alice["ik"].private_key,
        build_avatar_asset_sig_payload(str(asset_id), str(alice["user_id"]), "vrm_3d", blob_sha),
        domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
    )
    r_create = client.post(
        "/api/v1/avatars/assets",
        headers=alice["headers"],
        json={
            "id": str(asset_id),
            "asset_kind": "vrm_3d",
            "blob_sha384": blob_sha,
            "wrapped_key_meta": {"alg": "aes256gcm", "v": 1},
            "sender_device_id": str(alice["device_id"]),
            "sender_sig_b64": _b64(sig),
        },
    )
    assert r_create.status_code == 201, r_create.text

    # Non-owner cannot upload or delete
    assert (
        client.post(
            f"/api/v1/avatars/assets/{asset_id}/blob",
            headers={**bob["headers"], "Content-Type": "application/octet-stream"},
            content=blob,
        ).status_code
        == 403
    )
    assert (
        client.delete(f"/api/v1/avatars/assets/{asset_id}", headers=bob["headers"]).status_code
        == 403
    )

    # SHA-384 mismatch returns 422
    assert (
        client.post(
            f"/api/v1/avatars/assets/{asset_id}/blob",
            headers={**alice["headers"], "Content-Type": "application/octet-stream"},
            content=b"bad",
        ).status_code
        == 422
    )

    # Owner uploads valid blob
    r_up = client.post(
        f"/api/v1/avatars/assets/{asset_id}/blob",
        headers={**alice["headers"], "Content-Type": "application/octet-stream"},
        content=blob,
    )
    assert r_up.status_code == 200
    assert r_up.json()["has_blob"] is True

    # Another human can read metadata (?owner_id=...) and download encrypted blob
    listed = client.get(
        f"/api/v1/avatars/assets?owner_id={alice['user_id']}", headers=bob["headers"]
    )
    assert listed.status_code == 200
    assert [a["id"] for a in listed.json()] == [str(asset_id)]
    r_dl = client.get(f"/api/v1/avatars/assets/{asset_id}/blob", headers=bob["headers"])
    assert r_dl.status_code == 200
    assert r_dl.content == blob
    _assert_download_headers(r_dl.headers)

    # Create 9 more assets (total 10 allowed); 11th returns 409
    for _ in range(9):
        aid = uuid4()
        s = sig_sign(
            alice["ik"].private_key,
            build_avatar_asset_sig_payload(str(aid), str(alice["user_id"]), "sheet_2d", blob_sha),
            domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
        )
        rc = client.post(
            "/api/v1/avatars/assets",
            headers=alice["headers"],
            json={
                "id": str(aid),
                "asset_kind": "sheet_2d",
                "blob_sha384": blob_sha,
                "wrapped_key_meta": {"v": 1},
                "sender_device_id": str(alice["device_id"]),
                "sender_sig_b64": _b64(s),
            },
        )
        assert rc.status_code == 201, rc.text

    aid_11 = uuid4()
    s11 = sig_sign(
        alice["ik"].private_key,
        build_avatar_asset_sig_payload(str(aid_11), str(alice["user_id"]), "glb_3d", blob_sha),
        domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
    )
    r_cap = client.post(
        "/api/v1/avatars/assets",
        headers=alice["headers"],
        json={
            "id": str(aid_11),
            "asset_kind": "glb_3d",
            "blob_sha384": blob_sha,
            "wrapped_key_meta": {"v": 1},
            "sender_device_id": str(alice["device_id"]),
            "sender_sig_b64": _b64(s11),
        },
    )
    assert r_cap.status_code == 409

    # Owner deletes first asset and blob is unlinked
    assert (
        client.delete(f"/api/v1/avatars/assets/{asset_id}", headers=alice["headers"]).status_code
        == 204
    )
    assert not (uploads_dir / "avatars" / f"{asset_id}.enc").exists()

    # Bot rejected with 403
    bot_resp = client.post(
        "/api/v1/admin/bots",
        headers=owner["headers"],
        json={"username": "helper_bot", "display_name": "Helper Bot"},
    )
    assert bot_resp.status_code == 201, bot_resp.text
    bot_token = bot_resp.json()["token"]
    bot_headers = {"Authorization": f"Bearer {bot_token}"}
    bot_ik = sig_keygen()
    bot_dk = kem_keygen()
    bot_dev = UUID(bot_resp.json()["device_id"])
    bot_self_sig = sig_sign(
        bot_ik.private_key,
        build_device_self_sig_message(bot_dev, bot_ik.public_key, bot_dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    assert (
        client.post(
            "/api/v1/keys/devices",
            headers=bot_headers,
            json={
                "device_id": str(bot_dev),
                "device_label_ciphertext": _b64(b"bot"),
                "ik_sig_pub": _b64(bot_ik.public_key),
                "dk_kem_pub": _b64(bot_dk.public_key),
                "device_self_sig": _b64(bot_self_sig),
            },
        ).status_code
        == 201
    )
    r_bot_av = client.post(
        "/api/v1/avatars/assets",
        headers=bot_headers,
        json={
            "id": str(uuid4()),
            "asset_kind": "glb_3d",
            "blob_sha384": blob_sha,
            "wrapped_key_meta": {},
            "sender_device_id": str(bot_dev),
            "sender_sig_b64": _b64(s11),
        },
    )
    assert r_bot_av.status_code == 403
    r_bot_list = client.get("/api/v1/avatars/assets", headers=bot_headers)
    assert r_bot_list.status_code == 403


# ---------------------------------------------------------------------------
# 5. E2EE Group DMs, Admin Isolation, Blocks, delete_me & Zero Plaintext
# ---------------------------------------------------------------------------


def test_group_dms_lifecycle_isolation_and_delete_me(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    sqlite_db: _SqliteTestDb = env["db"]
    ws_hub: _RecordingWsHub = env["ws_hub"]
    admin = env["admin"]
    alice = env["alice"]
    bob = env["bob"]
    carol = env["carol"]
    dave = env["dave"]

    secret_group_name = b"TOP_SECRET_GROUP_TITLE_XYZ"
    name_nonce = os.urandom(12)
    name_ct = aead_encrypt(os.urandom(32), name_nonce, secret_group_name)

    # Create 3-member group DM (alice owner + bob + carol)
    r_grp = client.post(
        "/api/v1/dms/group",
        headers=alice["headers"],
        json={
            "member_user_ids": [str(bob["user_id"]), str(carol["user_id"])],
            "name_ciphertext_b64": _b64(name_ct),
            "name_nonce_b64": _b64(name_nonce),
        },
    )
    assert r_grp.status_code == 201, r_grp.text
    grp = r_grp.json()
    dm_id = UUID(grp["dm_id"])
    assert grp["is_group"] is True
    assert grp["owner_id"] == str(alice["user_id"])
    assert grp["peer"] is None
    assert len(grp["participants"]) == 3

    # Strict admin isolation: admin cannot list, fetch keys, rename, add, or remove
    assert client.get("/api/v1/dms", headers=admin["headers"]).json() == []
    assert client.get(f"/api/v1/dms/{dm_id}/keys", headers=admin["headers"]).status_code == 403
    assert (
        client.patch(
            f"/api/v1/dms/{dm_id}",
            headers=admin["headers"],
            json={"name_ciphertext_b64": None, "name_nonce_b64": None},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/members",
            headers=admin["headers"],
            json={"user_id": str(dave["user_id"])},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/dms/{dm_id}/members/{bob['user_id']}", headers=admin["headers"]
        ).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/channels/{dm_id}/messages", headers=admin["headers"]).status_code
        == 403
    )

    # Non-owner member (bob) cannot add or kick others or rename
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/members",
            headers=bob["headers"],
            json={"user_id": str(dave["user_id"])},
        ).status_code
        == 403
    )
    assert (
        client.delete(
            f"/api/v1/dms/{dm_id}/members/{carol['user_id']}", headers=bob["headers"]
        ).status_code
        == 403
    )

    # Owner adds dave -> cek_rotation_required emitted & cek_rotation_pending=True
    r_add = client.post(
        f"/api/v1/dms/{dm_id}/members",
        headers=alice["headers"],
        json={"user_id": str(dave["user_id"])},
    )
    assert r_add.status_code == 200, r_add.text
    assert len(r_add.json()["participants"]) == 4
    with sqlite_db.sync_session() as db:
        ch = db.get(Channel, dm_id)
        assert ch is not None and ch.cek_rotation_pending is True
    assert any(
        ev[2] == "cek_rotation_required" and ev[3]["reason"] == "group_dm_member_added"
        for ev in ws_hub.channel_events
    )

    # Rename group DM (owner only)
    new_nonce = os.urandom(12)
    new_ct = aead_encrypt(os.urandom(32), new_nonce, b"RENAMED_SECRET_GROUP_TITLE")
    r_ren = client.patch(
        f"/api/v1/dms/{dm_id}",
        headers=alice["headers"],
        json={
            "name_ciphertext_b64": _b64(new_ct),
            "name_nonce_b64": _b64(new_nonce),
        },
    )
    assert r_ren.status_code == 200
    assert r_ren.json()["name_ciphertext_b64"] == _b64(new_ct)

    # Blocking in a group DM does NOT block sending messages to the group DM
    assert (
        client.post(
            f"/api/v1/friends/{carol['user_id']}/block",
            headers=bob["headers"],
        ).status_code
        in (200, 201)
    )
    # Initialize epoch 1 on the group DM (just like a real client before sending messages)
    r_ep = client.post(
        f"/api/v1/channels/{dm_id}/epochs",
        headers=bob["headers"],
        json={
            "epoch": 1,
            "sender_device_id": str(bob["device_id"]),
            "rotation_reason": "initial",
        },
    )
    assert r_ep.status_code == 201, r_ep.text
    group_cek = os.urandom(32)
    secret_msg = b"GROUP_MSG_PLAINTEXT_NEVER_IN_DB"
    r_msg = client.post(
        f"/api/v1/channels/{dm_id}/messages",
        headers=bob["headers"],
        json=_sign_message(
            channel_id=dm_id,
            author_id=bob["user_id"],
            epoch=1,
            sender_device_id=bob["device_id"],
            sender_ik_priv=bob["ik"].private_key,
            cek=group_cek,
            plaintext=secret_msg,
        ),
    )
    assert r_msg.status_code == 201, r_msg.text

    # Creating a NEW group DM containing blocked pair fails with 403
    assert (
        client.post(
            "/api/v1/dms/group",
            headers=alice["headers"],
            json={"member_user_ids": [str(bob["user_id"]), str(carol["user_id"])]},
        ).status_code
        == 403
    )

    # Owner kicks dave -> dm_removed emitted
    assert (
        client.delete(
            f"/api/v1/dms/{dm_id}/members/{dave['user_id']}", headers=alice["headers"]
        ).status_code
        == 204
    )
    assert any(
        ev[0] == str(dave["user_id"]).lower() and ev[1] == "dm_removed"
        for ev in ws_hub.user_events
    )

    # Owner self-deletes account via delete_me -> leaves group DM & transfers ownership
    r_del = client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=alice["headers"],
        json={
            "auth_secret_b64": alice["password_auth_secret_b64"],
            "confirm_username": alice["username"],
        },
    )
    assert r_del.status_code == 200, r_del.text
    with sqlite_db.sync_session() as db:
        dm_row = db.get(DmThread, dm_id)
        assert dm_row is not None
        assert dm_row.owner_id in (bob["user_id"], carol["user_id"])
        assert dm_row.owner_id != alice["user_id"]
        parts = db.execute(
            select(DmParticipant.user_id).where(DmParticipant.dm_thread_id == dm_id)
        ).scalars().all()
        assert alice["user_id"] not in parts
        # Zero plaintext in DB check
        msg_row = db.execute(select(Message).where(Message.channel_id == dm_id)).scalar_one()
        assert secret_msg not in msg_row.ciphertext
        assert secret_group_name not in (dm_row.name_ciphertext or b"")
        assert b"RENAMED_SECRET_GROUP_TITLE" not in (dm_row.name_ciphertext or b"")


# ---------------------------------------------------------------------------
# 6. Canonical toy_event round-trip (human + channel-granted bot)
# ---------------------------------------------------------------------------


def test_toy_event_roundtrip_human_and_bot(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    sqlite_db: _SqliteTestDb = env["db"]
    owner = env["owner"]
    alice = env["alice"]

    ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={
            "name": "game-night",
            "type": "campfire",
            "creator_device_id": str(owner["device_id"]),
        },
    ).json()
    ch_id = UUID(ch["id"])

    # Create bot & grant channel access
    bot_resp = client.post(
        "/api/v1/admin/bots",
        headers=owner["headers"],
        json={"username": "dicebot", "display_name": "Dice Bot"},
    )
    assert bot_resp.status_code == 201
    bot_user_id = UUID(bot_resp.json()["bot"]["id"])
    bot_headers = {"Authorization": f"Bearer {bot_resp.json()['token']}"}
    bot_ik = sig_keygen()
    bot_dk = kem_keygen()
    bot_dev = UUID(bot_resp.json()["device_id"])
    bot_self_sig = sig_sign(
        bot_ik.private_key,
        build_device_self_sig_message(bot_dev, bot_ik.public_key, bot_dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    assert (
        client.post(
            "/api/v1/keys/devices",
            headers=bot_headers,
            json={
                "device_id": str(bot_dev),
                "device_label_ciphertext": _b64(b"bot"),
                "ik_sig_pub": _b64(bot_ik.public_key),
                "dk_kem_pub": _b64(bot_dk.public_key),
                "device_self_sig": _b64(bot_self_sig),
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot_user_id}/channels/{ch_id}",
            headers=owner["headers"],
        ).status_code
        in (200, 201, 204)
    )

    cek = os.urandom(32)
    human_toy = {
        "v": 1,
        "kind": "toy_event",
        "body": "Rolled 2d6+3 = 13",
        "toy": {
            "toy_id": "dice_tray",
            "action": "roll",
            "data": {
                "roll_id": str(uuid4()),
                "count": 2,
                "sides": 6,
                "modifier": 3,
                "results": [4, 6],
                "total": 13,
            },
        },
    }
    bot_toy = {
        "v": 1,
        "kind": "toy_event",
        "body": "Started 5m timer",
        "toy": {
            "toy_id": "timer",
            "action": "start",
            "data": {
                "timer_id": str(uuid4()),
                "duration_ms": 300000,
                "remaining_ms": 300000,
                "ends_at_ms": None,
            },
        },
    }

    r1 = client.post(
        f"/api/v1/channels/{ch_id}/messages",
        headers=alice["headers"],
        json=_sign_message(
            channel_id=ch_id,
            author_id=alice["user_id"],
            epoch=1,
            sender_device_id=alice["device_id"],
            sender_ik_priv=alice["ik"].private_key,
            cek=cek,
            plaintext=json.dumps(human_toy).encode("utf-8"),
        ),
    )
    assert r1.status_code == 201, r1.text

    r2 = client.post(
        f"/api/v1/channels/{ch_id}/messages",
        headers=bot_headers,
        json=_sign_message(
            channel_id=ch_id,
            author_id=bot_user_id,
            epoch=1,
            sender_device_id=bot_dev,
            sender_ik_priv=bot_ik.private_key,
            cek=cek,
            plaintext=json.dumps(bot_toy).encode("utf-8"),
        ),
    )
    assert r2.status_code == 201, r2.text

    msgs = client.get(f"/api/v1/channels/{ch_id}/messages", headers=alice["headers"]).json()
    assert len(msgs) == 2
    decoded = [
        json.loads(
            decrypt_message(
                cek=cek,
                channel_id=str(ch_id),
                obj_uuid=m["id"],
                author_id=m["author_id"],
                epoch=m["epoch"],
                nonce=base64.b64decode(m["nonce"]),
                ciphertext=base64.b64decode(m["ciphertext"]),
            ).decode("utf-8")
        )
        for m in msgs
    ]
    assert human_toy in decoded
    assert bot_toy in decoded

    with sqlite_db.sync_session() as db:
        rows = db.execute(select(Message).where(Message.channel_id == ch_id)).scalars().all()
        for row in rows:
            assert b"toy_event" not in row.ciphertext
            assert b"dice_tray" not in row.ciphertext
            assert b"timer" not in row.ciphertext


# ---------------------------------------------------------------------------
# 7. Caddyfile / Caddyfile.dev 55MB upload matcher checks
# ---------------------------------------------------------------------------


@pytest.mark.parametrize("filename", ["Caddyfile", "Caddyfile.dev"])
def test_caddyfile_blob_upload_matchers(filename: str) -> None:
    content = (_SERVER_ROOT / filename).read_text(encoding="utf-8")
    assert "@attachment_uploads" in content
    for path in (
        "/api/v1/admin/custom-rooms/*/blob",
        "/api/v1/admin/jukebox/tracks/*/blob",
        "/api/v1/avatars/assets/*/blob",
    ):
        assert path in content, f"{filename} missing {path}"
    assert "55MB" in content


# ---------------------------------------------------------------------------
# 8. Phase 6 Security & QA Audit Regression Tests
# ---------------------------------------------------------------------------


def test_audit_delete_me_cleans_avatar_assets_and_notifies_group_dm(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    sqlite_db: _SqliteTestDb = env["db"]
    uploads_dir: Path = env["uploads_dir"]
    ws_hub: _RecordingWsHub = env["ws_hub"]
    alice = env["alice"]
    bob = env["bob"]
    carol = env["carol"]

    # Alice creates & uploads a custom avatar asset
    blob = os.urandom(512)
    blob_sha = _sha384_hex(blob)
    asset_id = uuid4()
    sig = sig_sign(
        alice["ik"].private_key,
        build_avatar_asset_sig_payload(str(asset_id), str(alice["user_id"]), "glb_3d", blob_sha),
        domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
    )
    assert (
        client.post(
            "/api/v1/avatars/assets",
            headers=alice["headers"],
            json={
                "id": str(asset_id),
                "asset_kind": "glb_3d",
                "blob_sha384": blob_sha,
                "wrapped_key_meta": {"v": 1},
                "sender_device_id": str(alice["device_id"]),
                "sender_sig_b64": _b64(sig),
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/avatars/assets/{asset_id}/blob",
            headers={**alice["headers"], "Content-Type": "application/octet-stream"},
            content=blob,
        ).status_code
        == 200
    )
    avatar_blob_path = uploads_dir / "avatars" / f"{asset_id}.enc"
    assert avatar_blob_path.is_file()

    # Alice creates a group DM with bob & carol
    r_grp = client.post(
        "/api/v1/dms/group",
        headers=alice["headers"],
        json={"member_user_ids": [str(bob["user_id"]), str(carol["user_id"])]},
    )
    assert r_grp.status_code == 201, r_grp.text
    dm_id = UUID(r_grp.json()["dm_id"])
    ws_hub.user_events.clear()

    # Alice deletes her account
    r_del = client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=alice["headers"],
        json={
            "auth_secret_b64": alice["password_auth_secret_b64"],
            "confirm_username": alice["username"],
        },
    )
    assert r_del.status_code == 200, r_del.text

    # CustomAvatarAsset row & disk .enc blob are removed
    assert not avatar_blob_path.exists()
    with sqlite_db.sync_session() as db:
        assert db.get(CustomAvatarAsset, asset_id) is None
        dm_row = db.get(DmThread, dm_id)
        assert dm_row is not None and dm_row.owner_id in (bob["user_id"], carol["user_id"])
        expected_owner = str(dm_row.owner_id)

    # Surviving group DM participants received dm_members_updated with transferred owner_id
    for survivor in (bob, carol):
        ev = [
            payload
            for uid, ev_type, payload in ws_hub.user_events
            if uid == str(survivor["user_id"]).lower() and ev_type == "dm_members_updated"
        ]
        assert ev, f"missing dm_members_updated for {survivor['username']}"
        latest = ev[-1]
        assert latest["dm_id"] == str(dm_id)
        assert latest["owner_id"] == expected_owner
        assert {p["id"] for p in latest["participants"]} == {
            str(bob["user_id"]),
            str(carol["user_id"]),
        }


def test_audit_delete_channel_unlinks_jukebox_blobs(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    sqlite_db: _SqliteTestDb = env["db"]
    uploads_dir: Path = env["uploads_dir"]
    owner = env["owner"]

    ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={"name": "jb-cleanup", "type": "text"},
    ).json()
    ch_id = UUID(ch["id"])

    track_id = uuid4()
    audio_blob = os.urandom(1024)
    audio_sha = _sha384_hex(audio_blob)
    title_nonce = os.urandom(12)
    title_ct = aead_encrypt(os.urandom(32), title_nonce, b"EPHEMERAL_TRACK")
    wrapped_fek_b64, nonce_b64 = _make_encrypted_fek()
    sig = sig_sign(
        owner["ik"].private_key,
        build_jukebox_sig_payload(
            str(track_id),
            str(ch_id),
            1,
            30_000,
            audio_sha,
            title_ciphertext=title_ct,
            title_nonce=title_nonce,
            wrapped_fek=base64.b64decode(wrapped_fek_b64),
            nonce=base64.b64decode(nonce_b64),
        ),
        domain_prefix=JUKEBOX_SIG_DOMAIN,
    )
    assert (
        client.post(
            "/api/v1/admin/jukebox/tracks",
            headers=owner["headers"],
            json={
                "id": str(track_id),
                "channel_id": str(ch_id),
                "title_ciphertext_b64": _b64(title_ct),
                "title_nonce_b64": _b64(title_nonce),
                "duration_ms": 30_000,
                "epoch": 1,
                "wrapped_fek_b64": wrapped_fek_b64,
                "nonce_b64": nonce_b64,
                "blob_sha384": audio_sha,
                "sender_device_id": str(owner["device_id"]),
                "sender_sig_b64": _b64(sig),
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/admin/jukebox/tracks/{track_id}/blob",
            headers={**owner["headers"], "Content-Type": "application/octet-stream"},
            content=audio_blob,
        ).status_code
        == 200
    )
    jb_path = uploads_dir / "jukebox" / f"{track_id}.ogg.enc"
    assert jb_path.is_file()

    assert client.delete(f"/api/v1/channels/{ch_id}", headers=owner["headers"]).status_code == 204
    assert not jb_path.exists()
    with sqlite_db.sync_session() as db:
        assert db.get(CustomJukeboxTrack, track_id) is None


def test_audit_unified_quota_counts_avatar_and_attachments(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    sqlite_db: _SqliteTestDb = env["db"]
    owner = env["owner"]
    alice = env["alice"]

    ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={"name": "quota-ch", "type": "text"},
    ).json()
    ch_id = ch["id"]

    # Set a tight 1000-byte user quota in server_settings
    with sqlite_db.sync_session() as db:
        db.execute(text("UPDATE server_settings SET user_quota_bytes = 1000 WHERE id = 1"))
        db.commit()

    # Upload 600 B custom avatar asset (600 / 1000 used)
    av_blob = os.urandom(600)
    av_sha = _sha384_hex(av_blob)
    asset_id = uuid4()
    sig = sig_sign(
        alice["ik"].private_key,
        build_avatar_asset_sig_payload(str(asset_id), str(alice["user_id"]), "sheet_2d", av_sha),
        domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
    )
    assert (
        client.post(
            "/api/v1/avatars/assets",
            headers=alice["headers"],
            json={
                "id": str(asset_id),
                "asset_kind": "sheet_2d",
                "blob_sha384": av_sha,
                "wrapped_key_meta": {},
                "sender_device_id": str(alice["device_id"]),
                "sender_sig_b64": _b64(sig),
            },
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/avatars/assets/{asset_id}/blob",
            headers={**alice["headers"], "Content-Type": "application/octet-stream"},
            content=av_blob,
        ).status_code
        == 200
    )

    # Attempt 500 B attachment upload -> 600 + 500 = 1100 > 1000 -> 507
    r_att_over = client.post(
        f"/api/v1/channels/{ch_id}/attachments",
        headers={**alice["headers"], "Content-Type": "application/octet-stream"},
        content=os.urandom(500),
    )
    assert r_att_over.status_code == 507, r_att_over.text

    # 300 B attachment succeeds -> 600 + 300 = 900 <= 1000
    r_att_ok = client.post(
        f"/api/v1/channels/{ch_id}/attachments",
        headers={**alice["headers"], "Content-Type": "application/octet-stream"},
        content=os.urandom(300),
    )
    assert r_att_ok.status_code == 201, r_att_ok.text

    # Second 200 B avatar asset -> 900 + 200 = 1100 > 1000 -> 507
    av2_blob = os.urandom(200)
    av2_sha = _sha384_hex(av2_blob)
    asset2_id = uuid4()
    sig2 = sig_sign(
        alice["ik"].private_key,
        build_avatar_asset_sig_payload(str(asset2_id), str(alice["user_id"]), "vrm_3d", av2_sha),
        domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
    )
    assert (
        client.post(
            "/api/v1/avatars/assets",
            headers=alice["headers"],
            json={
                "id": str(asset2_id),
                "asset_kind": "vrm_3d",
                "blob_sha384": av2_sha,
                "wrapped_key_meta": {},
                "sender_device_id": str(alice["device_id"]),
                "sender_sig_b64": _b64(sig2),
            },
        ).status_code
        == 201
    )
    r_av2_over = client.post(
        f"/api/v1/avatars/assets/{asset2_id}/blob",
        headers={**alice["headers"], "Content-Type": "application/octet-stream"},
        content=av2_blob,
    )
    assert r_av2_over.status_code == 507, r_av2_over.text


def test_audit_pq_sig_binds_manifest_wrapped_fek_and_title(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    owner = env["owner"]

    # Room pack: tampering manifest or wrapped_fek invalidates sender_sig
    blob_sha = _sha384_hex(b"room-pack")
    wrapped_fek_b64, nonce_b64 = _make_encrypted_fek()
    manifest = {"seats": [{"id": "seat_1"}]}
    room_sig = sig_sign(
        owner["ik"].private_key,
        build_room_pack_sig_payload(
            "tamper_room_2d",
            "server_e2ee",
            "2d",
            blob_sha,
            None,
            manifest=manifest,
            wrapped_fek=base64.b64decode(wrapped_fek_b64),
            nonce=base64.b64decode(nonce_b64),
        ),
        domain_prefix=ROOM_PACK_SIG_DOMAIN,
    )
    base_room_body = {
        "scene_id": "tamper_room_2d",
        "source": "server_e2ee",
        "renderer": "2d",
        "display_name": "Tamper Room",
        "theme_tag": "forest",
        "max_occupants": 8,
        "manifest": manifest,
        "scene_sha384": blob_sha,
        "wrapped_fek_b64": wrapped_fek_b64,
        "nonce_b64": nonce_b64,
        "sender_device_id": str(owner["device_id"]),
        "sender_sig_b64": _b64(room_sig),
    }
    r_tamper_manifest = client.post(
        "/api/v1/admin/custom-rooms",
        headers=owner["headers"],
        json={**base_room_body, "manifest": {"seats": [{"id": "seat_evil"}]}},
    )
    assert r_tamper_manifest.status_code == 400, r_tamper_manifest.text

    alt_fek_b64, _ = _make_encrypted_fek()
    r_tamper_fek = client.post(
        "/api/v1/admin/custom-rooms",
        headers=owner["headers"],
        json={**base_room_body, "wrapped_fek_b64": alt_fek_b64},
    )
    assert r_tamper_fek.status_code == 400, r_tamper_fek.text

    # Jukebox track: tampering title_ciphertext or wrapped_fek invalidates sender_sig
    track_id = uuid4()
    audio_sha = _sha384_hex(b"audio-bytes")
    title_nonce = os.urandom(12)
    title_ct = aead_encrypt(os.urandom(32), title_nonce, b"Legit Title")
    jb_fek_b64, jb_nonce_b64 = _make_encrypted_fek()
    jb_sig = sig_sign(
        owner["ik"].private_key,
        build_jukebox_sig_payload(
            str(track_id),
            None,
            1,
            30_000,
            audio_sha,
            title_ciphertext=title_ct,
            title_nonce=title_nonce,
            wrapped_fek=base64.b64decode(jb_fek_b64),
            nonce=base64.b64decode(jb_nonce_b64),
        ),
        domain_prefix=JUKEBOX_SIG_DOMAIN,
    )
    base_jb_body = {
        "id": str(track_id),
        "channel_id": None,
        "title_ciphertext_b64": _b64(title_ct),
        "title_nonce_b64": _b64(title_nonce),
        "duration_ms": 30_000,
        "epoch": 1,
        "wrapped_fek_b64": jb_fek_b64,
        "nonce_b64": jb_nonce_b64,
        "blob_sha384": audio_sha,
        "sender_device_id": str(owner["device_id"]),
        "sender_sig_b64": _b64(jb_sig),
    }
    tampered_title_ct = aead_encrypt(os.urandom(32), title_nonce, b"Evil Title!")
    r_tamper_title = client.post(
        "/api/v1/admin/jukebox/tracks",
        headers=owner["headers"],
        json={**base_jb_body, "title_ciphertext_b64": _b64(tampered_title_ct)},
    )
    assert r_tamper_title.status_code == 400, r_tamper_title.text

    alt_jb_fek_b64, _ = _make_encrypted_fek()
    r_tamper_jb_fek = client.post(
        "/api/v1/admin/jukebox/tracks",
        headers=owner["headers"],
        json={**base_jb_body, "wrapped_fek_b64": alt_jb_fek_b64},
    )
    assert r_tamper_jb_fek.status_code == 400, r_tamper_jb_fek.text


def test_audit_disk_reserve_check_returns_507(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    import shutil
    from collections import namedtuple

    client: TestClient = env["client"]
    alice = env["alice"]

    blob = os.urandom(256)
    blob_sha = _sha384_hex(blob)
    asset_id = uuid4()
    sig = sig_sign(
        alice["ik"].private_key,
        build_avatar_asset_sig_payload(str(asset_id), str(alice["user_id"]), "vrm_3d", blob_sha),
        domain_prefix=AVATAR_ASSET_SIG_DOMAIN,
    )
    assert (
        client.post(
            "/api/v1/avatars/assets",
            headers=alice["headers"],
            json={
                "id": str(asset_id),
                "asset_kind": "vrm_3d",
                "blob_sha384": blob_sha,
                "wrapped_key_meta": {},
                "sender_device_id": str(alice["device_id"]),
                "sender_sig_b64": _b64(sig),
            },
        ).status_code
        == 201
    )

    Usage = namedtuple("Usage", ["total", "used", "free"])
    monkeypatch.setattr(shutil, "disk_usage", lambda _p: Usage(100, 99, 1024))
    r = client.post(
        f"/api/v1/avatars/assets/{asset_id}/blob",
        headers={**alice["headers"], "Content-Type": "application/octet-stream"},
        content=blob,
    )
    assert r.status_code == 507, r.text

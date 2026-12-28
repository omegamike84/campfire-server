"""Phase 5.1 backend tests: avatars, local friends graph, and E2EE DM threads."""

from __future__ import annotations

import base64
import hashlib
import io
import os
import secrets
import struct
import zlib
from contextlib import asynccontextmanager, redirect_stdout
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
    ChannelMember,
    DmParticipant,
    DmThread,
    Friendship,
    Message,
    User,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_EDIT_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    aead_decrypt,
    aead_encrypt,
    build_cek_envelope_aad,
    build_message_edit_aad,
    decrypt_message,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    kem_decapsulate,
    kem_encapsulate,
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
    _AsyncSessionAdapter,
    _FakeLiveKitService,
    _SqliteTestDb,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


def _make_png(width: int, height: int, rgb: tuple[int, int, int] = (72, 180, 120)) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    idat = zlib.compress(raw_rows)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _make_webp_vp8x(width: int, height: int) -> bytes:
    w_m1 = (width - 1).to_bytes(3, "little")
    h_m1 = (height - 1).to_bytes(3, "little")
    vp8x_payload = b"\x00\x00\x00\x00" + w_m1 + h_m1
    chunk = b"VP8X" + struct.pack("<I", len(vp8x_payload)) + vp8x_payload
    riff_body = b"WEBP" + chunk
    return b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.all_events: list[tuple[str, dict[str, Any]]] = []
        self.user_events: list[tuple[str, str, dict[str, Any]]] = []
        self.channel_events: list[tuple[str, set[str] | None, str, dict[str, Any]]] = []
        self._forced_presence: dict[str, str] = {}

    def set_forced_presence(self, user_id: str | UUID, status: str) -> None:
        self._forced_presence[str(user_id).lower()] = status

    def get_presence(self, user_id: str | UUID) -> str:
        key = str(user_id).lower()
        if key in self._forced_presence:
            return self._forced_presence[key]
        return super().get_presence(user_id)

    async def broadcast_all(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
        exclude_user_ids: set[str] | set[UUID] | None = None,
    ) -> int:
        self.all_events.append((event_type, payload))
        return await super().broadcast_all(
            event_type,
            payload,
            exclude_user_id=exclude_user_id,
            exclude_user_ids=exclude_user_ids,
        )

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        self.user_events.append((str(user_id).lower(), event_type, payload))
        return await super().send_to_user(user_id, event_type, payload)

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
            {str(uid).lower() for uid in member_user_ids}
            if member_user_ids is not None
            else None
        )
        self.channel_events.append((str(channel_id).lower(), normalized, event_type, payload))
        return await super().broadcast_channel(
            channel_id,
            member_user_ids,
            event_type,
            payload,
            exclude_user_id=exclude_user_id,
        )


def _seed_invite(db: _SqliteTestDb, role: str = "member") -> str:
    from campfire_server.db import Invite

    code = f"inv-{secrets.token_urlsafe(12)}"
    with db.sync_session() as s:
        s.add(
            Invite(
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                grants_role=role,
                max_uses=1,
            )
        )
        s.commit()
    return code


def _register_pq_user(
    client: TestClient,
    db: _SqliteTestDb,
    *,
    username: str,
    role: str = "member",
    is_bot: bool = False,
) -> dict[str, Any]:
    code = _seed_invite(db, role=role)
    ik = sig_keygen()
    dk = kem_keygen()
    device_id = uuid4()
    auth_salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(
        f"pw-{username}".encode(),
        auth_salt,
        memory_kib=65536,
        time_cost=3,
        parallelism=4,
    )
    rec_keys = derive_recovery_keys(
        f"rec-{username}".encode(),
        rec_salt,
        memory_kib=65536,
        time_cost=3,
        parallelism=4,
    )
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": code,
            "username": username,
            "display_name": username.capitalize(),
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(os.urandom(36)),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(os.urandom(48)),
                "recovery_wrapped_vault": _b64(os.urandom(48)),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    uid = body["user"]["id"]
    if is_bot:
        with db.sync_session() as s:
            row = s.get(User, UUID(uid))
            assert row is not None
            row.is_bot = True
            s.commit()
    return {
        "user_id": uid,
        "username": username,
        "device_id": str(device_id),
        "ik": ik,
        "dk": dk,
        "access_token": body["access_token"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
        "user_public": body["user"],
    }


def _wrap_cek_envelope(
    *,
    channel_id: str,
    epoch: int,
    sender: dict[str, Any],
    recipient_device_id: str,
    recipient_dk_pub: bytes,
    cek: bytes,
) -> dict[str, str]:
    kem_ct, shared_secret = kem_encapsulate(recipient_dk_pub)
    aad = build_cek_envelope_aad(channel_id, epoch, sender["device_id"], recipient_device_id)
    nonce = os.urandom(12)
    wrapped = nonce + aead_encrypt(shared_secret, nonce, cek, aad=aad)
    sig = sig_sign(
        sender["ik"].private_key,
        aad + b"|" + kem_ct + wrapped,
        domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
    )
    return {
        "recipient_device_id": recipient_device_id,
        "kem_ciphertext": _b64(kem_ct),
        "wrapped_cek": _b64(wrapped),
        "sender_sig": _b64(sig),
    }


def _sign_message_payload(
    *,
    channel_id: str,
    message_id: str,
    sender: dict[str, Any],
    epoch: int,
    cek: bytes,
    plaintext: bytes,
    reply_to_id: str | None = None,
) -> dict[str, Any]:
    enc = encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid=message_id,
        author_id=sender["user_id"],
        epoch=epoch,
        plaintext=plaintext,
        reply_to_id=reply_to_id,
    )
    sig = sig_sign(
        sender["ik"].private_key,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": message_id,
        "sender_device_id": sender["device_id"],
        "epoch": epoch,
        "reply_to_id": reply_to_id,
        "message_type": "default",
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }


def _sign_edit_payload(
    *,
    channel_id: str,
    message_id: str,
    sender: dict[str, Any],
    epoch: int,
    cek: bytes,
    plaintext: bytes,
) -> dict[str, Any]:
    aad = build_message_edit_aad(channel_id, message_id, sender["user_id"], epoch)
    nonce = os.urandom(12)
    ct = aead_encrypt(cek, nonce, plaintext, aad=aad)
    sig = sig_sign(
        sender["ik"].private_key,
        aad + b"|" + nonce + ct,
        domain_prefix=MSG_EDIT_SIG_DOMAIN,
    )
    return {
        "sender_device_id": sender["device_id"],
        "epoch": epoch,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
    }


class _Phase51AsyncAdapter(_AsyncSessionAdapter):
    @asynccontextmanager
    async def begin_nested(self):
        with self._s.begin_nested():
            yield self


class _Phase51SqliteDb(_SqliteTestDb):
    @asynccontextmanager
    async def session_factory(self):
        from sqlalchemy.orm import Session as SyncSession

        raw = SyncSession(bind=self.engine, expire_on_commit=False)
        try:
            yield _Phase51AsyncAdapter(raw)
        finally:
            raw.close()


@pytest.fixture
def env(tmp_path: Path) -> Any:
    db = _Phase51SqliteDb()
    lk = _FakeLiveKitService()
    hub = _RecordingWsHub()
    cfg = Settings(
        dev_mode=False,
        secret_key=secrets.token_hex(32),
        community_name="Campfire 5.1",
        home_domain="camp.example",
        uploads_dir=tmp_path / "uploads",
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url="wss://camp.example/livekit",
    )
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=lk, ws_hub=hub)
    with TestClient(app) as client:
        yield client, app, cfg, db, hub
    db.dispose()


# ---------------------------------------------------------------------------
# 1. Alembic migration 0012_phase51_avatars_friends_dms
# ---------------------------------------------------------------------------


def test_alembic_0012_single_head_upgrade_downgrade_and_pg_sql(tmp_path: Path) -> None:
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(alembic_cfg)
    assert len(script.get_heads()) == 1
    rev = script.get_revision("0012_phase51_avatars_friends_dms")
    assert rev is not None
    assert rev.down_revision == "0011_default_2d_campfire"

    # PostgreSQL offline DDL compiles cleanly.
    buf = io.StringIO()
    with redirect_stdout(buf):
        command.upgrade(
            alembic_cfg,
            "0011_default_2d_campfire:0012_phase51_avatars_friends_dms",
            sql=True,
        )
    sql_out = buf.getvalue()
    assert "CREATE TABLE friendships" in sql_out
    assert "CREATE TABLE dm_threads" in sql_out
    assert "CREATE TABLE dm_participants" in sql_out
    assert "avatar_sha256" in sql_out
    assert "'dm'" in sql_out

    # SQLite upgrade + downgrade round-trip.
    sqlite_path = tmp_path / "phase51.db"
    sq_url = f"sqlite:///{sqlite_path}"
    sq_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    sq_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    sq_cfg.set_main_option("sqlalchemy.url", sq_url)
    command.upgrade(sq_cfg, "0011_default_2d_campfire")
    command.upgrade(sq_cfg, "head")

    eng = create_engine(sq_url)
    try:
        insp = inspect(eng)
        user_cols = {c["name"] for c in insp.get_columns("users")}
        assert {"avatar_bytes", "avatar_mime", "avatar_sha256"}.issubset(user_cols)
        tables = set(insp.get_table_names())
        assert {"friendships", "dm_threads", "dm_participants"}.issubset(tables)

        # Verify 'dm' channel type check works after upgrade.
        with eng.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO channels (id, name, type, position, is_private, "
                    "federation_access, current_key_epoch, cek_rotation_pending, "
                    "max_occupants, created_at) "
                    "VALUES (:id, 'dm-test', 'dm', 0, 1, 'local_only', 1, 0, 2, "
                    "'2026-12-26T00:00:00+00:00')"
                ),
                {"id": str(uuid4())},
            )
            conn.execute(text("DELETE FROM channels WHERE type = 'dm'"))

        # Downgrade back to 0011.
        command.downgrade(sq_cfg, "0011_default_2d_campfire")
        insp = inspect(eng)
        tables_after = set(insp.get_table_names())
        assert "friendships" not in tables_after
        assert "dm_threads" not in tables_after
        assert "dm_participants" not in tables_after
        user_cols_after = {c["name"] for c in insp.get_columns("users")}
        assert "avatar_bytes" not in user_cols_after
        assert "avatar_mime" not in user_cols_after
        assert "avatar_sha256" not in user_cols_after
    finally:
        eng.dispose()


# ---------------------------------------------------------------------------
# 2. Capabilities, UserPublic/AdminUserPublic, Avatars
# ---------------------------------------------------------------------------


def test_capabilities_and_user_avatar_lifecycle(env: Any) -> None:
    client, _app, _cfg, db, hub = env
    info = client.get("/api/v1/info")
    assert info.status_code == 200
    caps = info.json()["capabilities"]
    assert {"user_avatars", "friends_local", "dm_e2ee"}.issubset(set(caps))

    owner = _register_pq_user(client, db, username="owner", role="owner")
    alice = _register_pq_user(client, db, username="alice", role="member")

    # Verify UserPublic extended fields on registration.
    assert alice["user_public"]["handle"] == "alice@camp.example"
    assert alice["user_public"]["has_avatar"] is False
    assert alice["user_public"]["avatar_sha256"] is None
    assert alice["user_public"]["is_bot"] is False

    # Verify AdminUserPublic extended fields.
    adm_users = client.get("/api/v1/admin/users", headers=owner["headers"])
    assert adm_users.status_code == 200
    adm_alice = next(u for u in adm_users.json()["users"] if u["username"] == "alice")
    assert adm_alice["handle"] == "alice@camp.example"
    assert adm_alice["has_avatar"] is False
    assert adm_alice["avatar_sha256"] is None
    assert adm_alice["is_bot"] is False

    # Reject bad avatar payloads.
    bad_payloads = [
        b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>",
        b"\xff\xd8\xff\xe0" + b"\x00" * 64,
        _make_png(8, 8),
        _make_png(257, 64),
        _make_png(64, 257),
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 30,
    ]
    for raw in bad_payloads:
        r = client.put(
            "/api/v1/users/me/avatar",
            headers=alice["headers"],
            json={"image_b64": _b64(raw)},
        )
        assert r.status_code == 422, f"Expected 422, got {r.status_code}: {r.text}"

    # Oversized payload (> 256 KiB).
    huge = b"\x89PNG\r\n\x1a\n" + b"\x00" * 262_200
    assert (
        client.put(
            "/api/v1/users/me/avatar",
            headers=alice["headers"],
            json={"image_b64": _b64(huge)},
        ).status_code
        == 422
    )

    # Extra field forbidden.
    png = _make_png(128, 128)
    expected_sha = hashlib.sha256(png).hexdigest()
    assert (
        client.put(
            "/api/v1/users/me/avatar",
            headers=alice["headers"],
            json={"image_b64": _b64(png), "filename": "evil.png"},
        ).status_code
        == 422
    )

    # Unauthenticated avatar fetch rejected.
    assert client.get(f"/api/v1/users/{alice['user_id']}/avatar").status_code == 401
    # Missing avatar returns 404.
    assert (
        client.get(f"/api/v1/users/{alice['user_id']}/avatar", headers=owner["headers"]).status_code
        == 404
    )

    # Upload valid PNG avatar.
    put = client.put(
        "/api/v1/users/me/avatar",
        headers=alice["headers"],
        json={"image_b64": _b64(png)},
    )
    assert put.status_code == 200, put.text
    assert put.json()["has_avatar"] is True
    assert put.json()["avatar_sha256"] == expected_sha
    assert put.json()["handle"] == "alice@camp.example"

    assert hub.all_events[-1] == (
        "user_avatar_updated",
        {
            "user_id": alice["user_id"],
            "username": "alice",
            "has_avatar": True,
            "avatar_sha256": expected_sha,
        },
    )

    # GET /api/v1/users/me and /api/v1/users reflect avatar & presence.
    hub.set_forced_presence(alice["user_id"], "idle")
    me = client.get("/api/v1/users/me", headers=alice["headers"])
    assert me.status_code == 200
    assert me.json()["has_avatar"] is True
    assert me.json()["avatar_sha256"] == expected_sha

    directory = client.get("/api/v1/users", headers=owner["headers"])
    assert directory.status_code == 200
    dir_alice = next(u for u in directory.json() if u["username"] == "alice")
    assert dir_alice["presence"] == "idle"
    assert dir_alice["handle"] == "alice@camp.example"
    assert dir_alice["avatar_sha256"] == expected_sha

    # Fetch avatar + verify security headers & ETag 304.
    get_av = client.get(f"/api/v1/users/{alice['user_id']}/avatar", headers=owner["headers"])
    assert get_av.status_code == 200
    assert get_av.content == png
    assert get_av.headers["content-type"] == "image/png"
    assert get_av.headers["etag"] == f'"{expected_sha}"'
    assert get_av.headers["cache-control"] == "private, max-age=300"
    assert get_av.headers["x-content-type-options"] == "nosniff"
    assert get_av.headers["content-security-policy"] == "default-src 'none'"

    not_mod = client.get(
        f"/api/v1/users/{alice['user_id']}/avatar",
        headers={**owner["headers"], "If-None-Match": f'"{expected_sha}"'},
    )
    assert not_mod.status_code == 304

    # WebP VP8X accepted too.
    webp = _make_webp_vp8x(64, 64)
    w_res = client.put(
        "/api/v1/users/me/avatar",
        headers=alice["headers"],
        json={"image_b64": _b64(webp)},
    )
    assert w_res.status_code == 200
    assert (
        client.get(f"/api/v1/users/{alice['user_id']}/avatar", headers=owner["headers"]).headers[
            "content-type"
        ]
        == "image/webp"
    )

    # Delete avatar clears columns and broadcasts WS.
    del_av = client.delete("/api/v1/users/me/avatar", headers=alice["headers"])
    assert del_av.status_code == 200
    assert del_av.json()["has_avatar"] is False
    assert del_av.json()["avatar_sha256"] is None
    assert (
        client.get(f"/api/v1/users/{alice['user_id']}/avatar", headers=owner["headers"]).status_code
        == 404
    )
    assert hub.all_events[-1] == (
        "user_avatar_updated",
        {
            "user_id": alice["user_id"],
            "username": "alice",
            "has_avatar": False,
            "avatar_sha256": None,
        },
    )


# ---------------------------------------------------------------------------
# 3. Friends graph, auto-accept, removal & block invariants
# ---------------------------------------------------------------------------


def test_friends_request_accept_remove_and_block_invariants(env: Any) -> None:
    client, _app, _cfg, db, hub = env
    alice = _register_pq_user(client, db, username="alice")
    bob = _register_pq_user(client, db, username="bob")
    carol = _register_pq_user(client, db, username="carol")
    bot = _register_pq_user(client, db, username="helperbot", is_bot=True)

    hub.set_forced_presence(bob["user_id"], "online")
    hub.set_forced_presence(alice["user_id"], "dnd")

    # Rejections: self, remote domain, bot, unknown.
    assert (
        client.post(
            "/api/v1/friends/request",
            headers=alice["headers"],
            json={"handle": "alice"},
        ).status_code
        == 400
    )
    fed_res = client.post(
        "/api/v1/friends/request",
        headers=alice["headers"],
        json={"handle": "eve@other.example"},
    )
    assert fed_res.status_code == 403
    assert fed_res.json()["detail"] == "peer_not_trusted"
    assert (
        client.post(
            "/api/v1/friends/request",
            headers=alice["headers"],
            json={"handle": bot["username"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/friends/request",
            headers=alice["headers"],
            json={"handle": "nobody"},
        ).status_code
        == 404
    )

    # Extra field rejected.
    assert (
        client.post(
            "/api/v1/friends/request",
            headers=alice["headers"],
            json={"handle": "bob", "note": "hi"},
        ).status_code
        == 422
    )

    # Alice requests Bob using canonical handle.
    hub.user_events.clear()
    req = client.post(
        "/api/v1/friends/request",
        headers=alice["headers"],
        json={"handle": "BOB@CAMP.EXAMPLE"},
    )
    assert req.status_code == 201, req.text
    assert req.json()["status"] == "pending_out"
    assert req.json()["peer_handle"] == "bob@camp.example"
    assert req.json()["presence"] == "online"

    assert any(
        uid == bob["user_id"] and evt == "friend_request_received"
        for uid, evt, _ in hub.user_events
    )
    assert any(
        uid == alice["user_id"] and evt == "friend_updated"
        for uid, evt, _ in hub.user_events
    )

    # Bob sees pending_in, accepts via mutual request (auto-accept!).
    bob_list = client.get("/api/v1/friends", headers=bob["headers"]).json()
    assert len(bob_list) == 1
    assert bob_list[0]["status"] == "pending_in"

    hub.user_events.clear()
    auto = client.post(
        "/api/v1/friends/request",
        headers=bob["headers"],
        json={"handle": "alice"},
    )
    assert auto.status_code == 200
    assert auto.json()["status"] == "accepted"
    assert any(
        uid == alice["user_id"] and evt == "friend_updated" and p["status"] == "accepted"
        for uid, evt, p in hub.user_events
    )
    assert any(
        uid == bob["user_id"] and evt == "friend_updated" and p["status"] == "accepted"
        for uid, evt, p in hub.user_events
    )

    # Normal accept flow with Carol.
    c_req = client.post(
        "/api/v1/friends/request",
        headers=carol["headers"],
        json={"handle": "alice"},
    )
    assert c_req.status_code == 201
    acc = client.post(
        f"/api/v1/friends/{carol['user_id']}/accept",
        headers=alice["headers"],
    )
    assert acc.status_code == 200
    assert acc.json()["status"] == "accepted"

    # Remove friend (Alice removes Carol) -> removes both rows & notifies both.
    hub.user_events.clear()
    rem = client.delete(f"/api/v1/friends/{carol['user_id']}", headers=alice["headers"])
    assert rem.status_code == 204
    assert client.get("/api/v1/friends", headers=carol["headers"]).json() == []
    assert sum(1 for _u, e, _p in hub.user_events if e == "friend_removed") == 2

    # Block: Alice blocks Bob.
    hub.user_events.clear()
    blk = client.post(f"/api/v1/friends/{bob['user_id']}/block", headers=alice["headers"])
    assert blk.status_code == 200
    assert blk.json()["status"] == "blocked"
    assert blk.json()["presence"] is None  # Never leak presence on blocked row!

    # Target receives friend_removed (NOT block status) and has no row left.
    assert any(
        uid == bob["user_id"] and evt == "friend_removed"
        for uid, evt, _ in hub.user_events
    )
    assert not any(
        uid == bob["user_id"] and evt == "friend_updated"
        for uid, evt, _ in hub.user_events
    )
    assert client.get("/api/v1/friends", headers=bob["headers"]).json() == []

    # Alice's GET /api/v1/friends hides presence for blocked row.
    alice_friends = client.get("/api/v1/friends", headers=alice["headers"]).json()
    assert len(alice_friends) == 1
    assert alice_friends[0]["status"] == "blocked"
    assert alice_friends[0]["presence"] is None

    # Bob CANNOT clear Alice's block via DELETE /api/v1/friends/{alice_id}.
    del_attempt = client.delete(f"/api/v1/friends/{alice['user_id']}", headers=bob["headers"])
    assert del_attempt.status_code == 404
    with db.sync_session() as s:
        still_blocked = (
            s.execute(
                select(Friendship).where(
                    Friendship.user_id == UUID(alice["user_id"]),
                    Friendship.peer_user_id == UUID(bob["user_id"]),
                    Friendship.status == "blocked",
                )
            )
        ).scalar_one_or_none()
        assert still_blocked is not None

    # Friend request rejected identically in either direction (403 generic message).
    bob_to_alice = client.post(
        "/api/v1/friends/request",
        headers=bob["headers"],
        json={"handle": "alice"},
    )
    alice_to_bob = client.post(
        "/api/v1/friends/request",
        headers=alice["headers"],
        json={"handle": "bob"},
    )
    assert bob_to_alice.status_code == 403
    assert alice_to_bob.status_code == 403
    assert bob_to_alice.json()["detail"] == alice_to_bob.json()["detail"]

    # Unblock clears Alice's blocked row cleanly.
    unblk = client.delete(f"/api/v1/friends/{bob['user_id']}/block", headers=alice["headers"])
    assert unblk.status_code == 204
    assert client.get("/api/v1/friends", headers=alice["headers"]).json() == []


# ---------------------------------------------------------------------------
# 4. E2EE DMs: idempotency, PQ round-trip, zero-plaintext, block, admin isolation
# ---------------------------------------------------------------------------


def test_dm_e2ee_roundtrip_blocking_and_strict_admin_isolation(env: Any) -> None:
    client, _app, _cfg, db, hub = env
    owner = _register_pq_user(client, db, username="owner", role="owner")
    alice = _register_pq_user(client, db, username="alice", role="member")
    bob = _register_pq_user(client, db, username="bob", role="member")
    bot = _register_pq_user(client, db, username="botuser", is_bot=True)

    hub.set_forced_presence(bob["user_id"], "online")

    # Reject self, bot, remote domain.
    assert (
        client.post(
            "/api/v1/dms",
            headers=alice["headers"],
            json={"peer_user_id": alice["user_id"]},
        ).status_code
        == 400
    )
    assert (
        client.post(
            "/api/v1/dms",
            headers=alice["headers"],
            json={"peer_user_id": bot["user_id"]},
        ).status_code
        == 400
    )
    fed_dm = client.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_handle": "eve@remote.example"},
    )
    assert fed_dm.status_code == 403
    assert fed_dm.json()["detail"] == "peer_not_trusted"

    # Alice creates DM with Bob.
    hub.user_events.clear()
    c1 = client.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_handle": "bob@camp.example"},
    )
    assert c1.status_code == 201, c1.text
    dm_body = c1.json()
    dm_id = dm_body["dm_id"]
    assert dm_body["channel_id"] == dm_id
    assert dm_body["peer"]["username"] == "bob"
    assert dm_body["peer"]["handle"] == "bob@camp.example"
    assert dm_body["peer"]["presence"] == "online"
    assert dm_body["current_key_epoch"] == 1

    # Both users received dm_thread_created.
    assert any(
        uid == alice["user_id"] and evt == "dm_thread_created"
        for uid, evt, _ in hub.user_events
    )
    assert any(
        uid == bob["user_id"] and evt == "dm_thread_created"
        for uid, evt, _ in hub.user_events
    )

    # Bob creating DM with Alice is idempotent (200, same dm_id, no duplicate WS event).
    hub.user_events.clear()
    c2 = client.post(
        "/api/v1/dms",
        headers=bob["headers"],
        json={"peer_user_id": alice["user_id"]},
    )
    assert c2.status_code == 200
    assert c2.json()["dm_id"] == dm_id
    assert not any(evt == "dm_thread_created" for _u, evt, _p in hub.user_events)

    # Strictly verify DB records.
    with db.sync_session() as s:
        ch = s.get(Channel, UUID(dm_id))
        assert ch is not None and ch.type == "dm" and ch.is_private and ch.max_occupants == 2
        assert s.get(DmThread, UUID(dm_id)) is not None
        parts = s.execute(
            select(DmParticipant).where(DmParticipant.dm_thread_id == UUID(dm_id))
        ).scalars().all()
        assert len(parts) == 2

    # STRICT ADMIN ISOLATION: owner (not a participant) cannot discover or touch this DM!
    assert all(
        ch["id"] != dm_id
        for ch in client.get("/api/v1/channels", headers=owner["headers"]).json()
    )
    assert client.get("/api/v1/dms", headers=owner["headers"]).json() == []
    assert all(
        rs["channel_id"] != dm_id
        for rs in client.get("/api/v1/read-states", headers=owner["headers"]).json()
    )
    assert client.get(f"/api/v1/dms/{dm_id}/keys", headers=owner["headers"]).status_code == 403
    assert client.get(f"/api/v1/channels/{dm_id}/keys", headers=owner["headers"]).status_code == 403
    assert (
        client.get(f"/api/v1/channels/{dm_id}/messages", headers=owner["headers"]).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/channels/{dm_id}",
            headers=owner["headers"],
            json={"name": "hijack"},
        ).status_code
        == 404
    )
    assert client.delete(f"/api/v1/channels/{dm_id}", headers=owner["headers"]).status_code == 404
    assert (
        client.get(f"/api/v1/channels/{dm_id}/members", headers=owner["headers"]).status_code
        == 404
    )
    assert (
        client.post(
            f"/api/v1/channels/{dm_id}/members",
            headers=owner["headers"],
            json={"user_id": owner["user_id"]},
        ).status_code
        == 404
    )
    assert (
        client.delete(
            f"/api/v1/channels/{dm_id}/members/{alice['user_id']}",
            headers=owner["headers"],
        ).status_code
        == 404
    )
    health = client.get("/api/v1/admin/health", headers=owner["headers"])
    assert health.status_code == 200
    owner_channels = client.get("/api/v1/channels", headers=owner["headers"]).json()
    assert health.json()["counts"]["channels"] == len(owner_channels)

    # DM channels excluded from regular /api/v1/channels for participants too.
    assert all(
        ch["id"] != dm_id
        for ch in client.get("/api/v1/channels", headers=alice["headers"]).json()
    )

    # LiveKit /join rejected on DM (400).
    assert (
        client.post(f"/api/v1/channels/{dm_id}/join", headers=alice["headers"]).status_code
        == 400
    )

    # Regular member Alice fetches PQ device keys for the DM and bootstraps epoch 1.
    dm_keys_res = client.get(f"/api/v1/dms/{dm_id}/keys", headers=alice["headers"])
    assert dm_keys_res.status_code == 200
    dm_keys = dm_keys_res.json()
    assert len(dm_keys) == 2

    ep_res = client.post(
        f"/api/v1/channels/{dm_id}/epochs",
        headers=alice["headers"],
        json={
            "epoch": 1,
            "sender_device_id": alice["device_id"],
            "rotation_reason": "initial_dm",
        },
    )
    assert ep_res.status_code == 201, ep_res.text

    cek = os.urandom(32)
    envelopes = [
        _wrap_cek_envelope(
            channel_id=dm_id,
            epoch=1,
            sender=alice,
            recipient_device_id=k["device_id"],
            recipient_dk_pub=_b64d(k["dk_kem_pub"]),
            cek=cek,
        )
        for k in dm_keys
    ]
    env_res = client.post(
        f"/api/v1/channels/{dm_id}/envelopes",
        headers=alice["headers"],
        json={
            "epoch": 1,
            "sender_device_id": alice["device_id"],
            "envelopes": envelopes,
        },
    )
    assert env_res.status_code == 201, env_res.text
    assert env_res.json()["stored_count"] == 2

    # Bob fetches and unwraps his PQ envelope.
    bob_envs = client.get(f"/api/v1/channels/{dm_id}/envelopes/me", headers=bob["headers"])
    assert bob_envs.status_code == 200
    bob_env = bob_envs.json()[0]
    shared = kem_decapsulate(
        bob["dk"].private_key,
        _b64d(bob_env["kem_ciphertext"]),
        dk_kem_pub=bob["dk"].public_key,
    )
    wrapped = _b64d(bob_env["wrapped_cek"])
    aad = build_cek_envelope_aad(dm_id, 1, bob_env["sender_device_id"], bob["device_id"])
    bob_cek = aead_decrypt(shared, wrapped[:12], wrapped[12:], aad=aad)
    assert bob_cek == cek

    # Alice posts an E2EE DM message; verify WS scoping & Bob decrypts it.
    plaintext_secret = b"TOP-SECRET-DM-CAMPFIRE-51-TOKEN"
    msg_id = str(uuid4())
    hub.channel_events.clear()
    post_res = client.post(
        f"/api/v1/channels/{dm_id}/messages",
        headers=alice["headers"],
        json=_sign_message_payload(
            channel_id=dm_id,
            message_id=msg_id,
            sender=alice,
            epoch=1,
            cek=cek,
            plaintext=plaintext_secret,
        ),
    )
    assert post_res.status_code == 201, post_res.text

    # WS broadcast strictly scoped to the 2 participant UUIDs (never None!).
    msg_events = [e for e in hub.channel_events if e[2] == "message_created"]
    assert len(msg_events) == 1
    assert msg_events[0][1] == {alice["user_id"].lower(), bob["user_id"].lower()}

    # Bob fetches and decrypts.
    msgs = client.get(f"/api/v1/channels/{dm_id}/messages", headers=bob["headers"]).json()
    assert len(msgs) == 1
    dec = decrypt_message(
        cek=bob_cek,
        channel_id=dm_id,
        obj_uuid=msgs[0]["id"],
        author_id=msgs[0]["author_id"],
        epoch=msgs[0]["epoch"],
        nonce=_b64d(msgs[0]["nonce"]),
        ciphertext=_b64d(msgs[0]["ciphertext"]),
    )
    assert dec == plaintext_secret

    # Zero-plaintext DB scan!
    with db.sync_session() as s:
        raw_ct = s.execute(
            select(Message.ciphertext).where(Message.id == UUID(msg_id))
        ).scalar_one()
        assert plaintext_secret not in bytes(raw_ct)

    # Bob sees unread_count == 1 and last_message_at populated in GET /api/v1/dms.
    bob_dms = client.get("/api/v1/dms", headers=bob["headers"]).json()
    assert len(bob_dms) == 1
    assert bob_dms[0]["unread_count"] == 1
    assert bob_dms[0]["last_message_at"] is not None

    # Blocking enforces 403 across DM write endpoints and hides presence in GET /api/v1/dms.
    assert (
        client.post(f"/api/v1/friends/{bob['user_id']}/block", headers=alice["headers"]).status_code
        == 200
    )
    assert (
        client.get("/api/v1/dms", headers=alice["headers"]).json()[0]["peer"]["presence"] is None
    )
    assert (
        client.get("/api/v1/dms", headers=bob["headers"]).json()[0]["peer"]["presence"] is None
    )
    assert (
        client.post(
            "/api/v1/dms",
            headers=bob["headers"],
            json={"peer_user_id": alice["user_id"]},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/channels/{dm_id}/messages",
            headers=bob["headers"],
            json=_sign_message_payload(
                channel_id=dm_id,
                message_id=str(uuid4()),
                sender=bob,
                epoch=1,
                cek=bob_cek,
                plaintext=b"blocked-msg",
            ),
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/channels/{dm_id}/messages/{msg_id}",
            headers=alice["headers"],
            json=_sign_edit_payload(
                channel_id=dm_id,
                message_id=msg_id,
                sender=alice,
                epoch=1,
                cek=cek,
                plaintext=b"blocked-edit",
            ),
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/channels/{dm_id}/epochs",
            headers=alice["headers"],
            json={
                "epoch": 2,
                "sender_device_id": alice["device_id"],
                "rotation_reason": "blocked_rot",
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/channels/{dm_id}/messages/{msg_id}/reactions",
            headers=bob["headers"],
            json={
                "reaction_slot_id": "a" * 32,
                "ciphertext_emoji": _b64(os.urandom(24)),
                "nonce": _b64(os.urandom(12)),
                "epoch": 1,
            },
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/channels/{dm_id}/attachments",
            headers={**bob["headers"], "Content-Type": "application/octet-stream"},
            content=os.urandom(64),
        ).status_code
        == 403
    )

    # Ensure channel_members count for DM stays 2.
    with db.sync_session() as s:
        cnt = len(
            s.execute(select(ChannelMember).where(ChannelMember.channel_id == UUID(dm_id)))
            .scalars()
            .all()
        )
        assert cnt == 2


# ---------------------------------------------------------------------------
# 5. Phase 5.1 Security & QA Audit regression tests
# ---------------------------------------------------------------------------


def test_epoch1_dm_bootstrap_integrity_error_returns_409(
    env: Any,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from sqlalchemy.exc import IntegrityError

    client, _app, _cfg, db, _hub = env
    alice = _register_pq_user(client, db, username="alice")
    bob = _register_pq_user(client, db, username="bob")

    dm = client.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_user_id": bob["user_id"]},
    )
    assert dm.status_code == 201
    dm_id = dm.json()["dm_id"]

    orig_commit = _Phase51AsyncAdapter.commit
    state = {"triggered": False}

    async def _race_commit(self: _Phase51AsyncAdapter) -> None:
        if not state["triggered"]:
            state["triggered"] = True
            raise IntegrityError("INSERT INTO channel_key_epochs", {}, Exception("UNIQUE"))
        await orig_commit(self)

    monkeypatch.setattr(_Phase51AsyncAdapter, "commit", _race_commit)

    res = client.post(
        f"/api/v1/channels/{dm_id}/epochs",
        headers=alice["headers"],
        json={
            "epoch": 1,
            "sender_device_id": alice["device_id"],
            "rotation_reason": "initial_dm",
        },
    )
    assert res.status_code == 409
    assert "Epoch already exists" in res.json()["detail"]


def test_staff_cannot_delete_peer_dm_message_and_no_mod_log(env: Any) -> None:
    from campfire_server.db import ModerationLog

    client, _app, _cfg, db, _hub = env
    owner = _register_pq_user(client, db, username="owner", role="owner")
    alice = _register_pq_user(client, db, username="alice", role="member")

    dm = client.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_user_id": owner["user_id"]},
    )
    assert dm.status_code == 201
    dm_id = dm.json()["dm_id"]

    ep = client.post(
        f"/api/v1/channels/{dm_id}/epochs",
        headers=alice["headers"],
        json={
            "epoch": 1,
            "sender_device_id": alice["device_id"],
            "rotation_reason": "initial_dm",
        },
    )
    assert ep.status_code == 201
    cek = os.urandom(32)
    msg_id = str(uuid4())
    post_res = client.post(
        f"/api/v1/channels/{dm_id}/messages",
        headers=alice["headers"],
        json=_sign_message_payload(
            channel_id=dm_id,
            message_id=msg_id,
            sender=alice,
            epoch=1,
            cek=cek,
            plaintext=b"private-dm-msg",
        ),
    )
    assert post_res.status_code == 201

    del_res = client.delete(
        f"/api/v1/channels/{dm_id}/messages/{msg_id}",
        headers=owner["headers"],
    )
    assert del_res.status_code == 403
    assert "direct message" in del_res.json()["detail"]

    with db.sync_session() as s:
        mod_logs = (
            s.execute(
                select(ModerationLog).where(ModerationLog.action == "message_delete")
            )
            .scalars()
            .all()
        )
        assert mod_logs == []


def test_account_deletion_scrubs_avatar_friendships_and_dm_handles(env: Any) -> None:
    client, _app, _cfg, db, hub = env
    alice = _register_pq_user(client, db, username="alice")
    bob = _register_pq_user(client, db, username="bob")
    carol = _register_pq_user(client, db, username="carol")

    # Give Alice an avatar.
    png = _make_png(64, 64)
    up = client.put(
        "/api/v1/users/me/avatar",
        headers=alice["headers"],
        json={"image_b64": _b64(png)},
    )
    assert up.status_code == 200

    # Alice & Bob are friends + have a DM.
    assert (
        client.post(
            "/api/v1/friends/request",
            headers=alice["headers"],
            json={"handle": "bob"},
        ).status_code
        == 201
    )
    assert (
        client.post(
            f"/api/v1/friends/{alice['user_id']}/accept",
            headers=bob["headers"],
        ).status_code
        == 200
    )
    dm = client.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_user_id": bob["user_id"]},
    )
    assert dm.status_code == 201
    dm_id = dm.json()["dm_id"]

    # Carol blocks Alice (retained blocked row must have peer_handle anonymized).
    assert (
        client.post(
            f"/api/v1/friends/{alice['user_id']}/block",
            headers=carol["headers"],
        ).status_code
        == 200
    )

    # Re-derive Alice's auth_secret to delete her account.
    with db.sync_session() as s:
        alice_row = s.get(User, UUID(alice["user_id"]))
        assert alice_row is not None
        auth_salt = alice_row.auth_salt
    pw_keys = derive_password_keys(
        b"pw-alice",
        auth_salt,
        memory_kib=65536,
        time_cost=3,
        parallelism=4,
    )

    hub.all_events.clear()
    del_resp = client.request(
        "DELETE",
        "/api/v1/auth/me",
        headers=alice["headers"],
        json={
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "confirm_username": "alice",
        },
    )
    assert del_resp.status_code == 200, del_resp.text

    expected_anon_username = f"deleted-{UUID(alice['user_id']).hex[:12]}"
    expected_anon_handle = f"{expected_anon_username}@camp.example"

    with db.sync_session() as s:
        u = s.get(User, UUID(alice["user_id"]))
        assert u is not None
        assert u.avatar_bytes is None
        assert u.avatar_mime is None
        assert u.avatar_sha256 is None

        # Alice's own friendship rows & Bob's accepted row are gone.
        alice_rows = (
            s.execute(select(Friendship).where(Friendship.user_id == UUID(alice["user_id"])))
            .scalars()
            .all()
        )
        assert alice_rows == []
        bob_rows = (
            s.execute(select(Friendship).where(Friendship.user_id == UUID(bob["user_id"])))
            .scalars()
            .all()
        )
        assert bob_rows == []

        # Carol's retained blocked row has anonymized peer_handle (no 'alice' PII).
        carol_block = (
            s.execute(select(Friendship).where(Friendship.user_id == UUID(carol["user_id"])))
            .scalars()
            .one()
        )
        assert carol_block.status == "blocked"
        assert carol_block.peer_handle == expected_anon_handle

        # Bob's DM participant row (which held alice@camp.example) is anonymized.
        bob_part = s.get(DmParticipant, (UUID(dm_id), UUID(bob["user_id"])))
        assert bob_part is not None
        assert bob_part.peer_handle == expected_anon_handle

    # user_avatar_updated(has_avatar=False, avatar_sha256=None) was broadcast.
    assert any(
        evt == "user_avatar_updated"
        and p["user_id"] == alice["user_id"]
        and p["has_avatar"] is False
        and p["avatar_sha256"] is None
        for evt, p in hub.all_events
    )


def test_blocked_pair_hides_presence_in_directory_and_ws(env: Any) -> None:
    import json

    client, _app, _cfg, db, hub = env
    alice = _register_pq_user(client, db, username="alice")
    bob = _register_pq_user(client, db, username="bob")
    carol = _register_pq_user(client, db, username="carol")

    hub.set_forced_presence(alice["user_id"], "online")
    hub.set_forced_presence(bob["user_id"], "online")
    hub.set_forced_presence(carol["user_id"], "online")

    # Friend Carol with both Alice and Bob so Carol is in their presence fanout scope.
    r_req_ac = client.post(
        "/api/v1/friends/request",
        headers=alice["headers"],
        json={"handle": "carol"},
    )
    assert r_req_ac.status_code == 201, r_req_ac.text
    assert (
        client.post(
            f"/api/v1/friends/{alice['user_id']}/accept",
            headers=carol["headers"],
        ).status_code
        == 200
    )
    r_req_bc = client.post(
        "/api/v1/friends/request",
        headers=bob["headers"],
        json={"handle": "carol"},
    )
    assert r_req_bc.status_code == 201, r_req_bc.text
    assert (
        client.post(
            f"/api/v1/friends/{bob['user_id']}/accept",
            headers=carol["headers"],
        ).status_code
        == 200
    )

    # Alice blocks Bob.
    assert (
        client.post(
            f"/api/v1/friends/{bob['user_id']}/block",
            headers=alice["headers"],
        ).status_code
        == 200
    )

    # GET /api/v1/users hides presence symmetrically for blocked pair, keeps Carol visible.
    alice_dir = {
        u["username"]: u for u in client.get("/api/v1/users", headers=alice["headers"]).json()
    }
    bob_dir = {u["username"]: u for u in client.get("/api/v1/users", headers=bob["headers"]).json()}
    assert alice_dir["bob"]["presence"] is None
    assert alice_dir["carol"]["presence"] == "online"
    assert bob_dir["alice"]["presence"] is None
    assert bob_dir["carol"]["presence"] == "online"

    # WebSocket presence_update excludes blocked peer while still notifying Carol.
    with (
        client.websocket_connect("/api/v1/ws") as ws_bob,
        client.websocket_connect("/api/v1/ws") as ws_carol,
    ):
        ws_bob.send_text(json.dumps({"type": "auth", "token": bob["access_token"]}))
        assert json.loads(ws_bob.receive_text())["type"] == "auth_ok"
        bob_self = json.loads(ws_bob.receive_text())
        assert bob_self["type"] == "presence_update"
        assert bob_self["payload"]["user_id"] == bob["user_id"]

        ws_carol.send_text(json.dumps({"type": "auth", "token": carol["access_token"]}))
        assert json.loads(ws_carol.receive_text())["type"] == "auth_ok"
        carol_self = json.loads(ws_carol.receive_text())
        assert carol_self["type"] == "presence_update"
        assert carol_self["payload"]["user_id"] == carol["user_id"]
        # Bob receives Carol's online presence_update (not blocked).
        bob_carol = json.loads(ws_bob.receive_text())
        assert bob_carol["type"] == "presence_update"
        assert bob_carol["payload"]["user_id"] == carol["user_id"]

        with client.websocket_connect("/api/v1/ws") as ws_alice:
            ws_alice.send_text(json.dumps({"type": "auth", "token": alice["access_token"]}))
            assert json.loads(ws_alice.receive_text())["type"] == "auth_ok"

            carol_evt = json.loads(ws_carol.receive_text())
            assert carol_evt["type"] == "presence_update"
            assert carol_evt["payload"]["user_id"] == alice["user_id"]
            assert carol_evt["payload"]["status"] == "online"

            # Verify Bob was excluded from Alice's online broadcast by triggering a ping/pong
            # barrier (FIFO on Bob's writer queue).
            ws_bob.send_text(json.dumps({"type": "ping"}))
            bob_next = json.loads(ws_bob.receive_text())
            assert bob_next["type"] == "pong"


def test_dm_create_rate_limit_enforced(env: Any) -> None:
    client, _app, _cfg, db, _hub = env
    alice = _register_pq_user(client, db, username="alice")
    bob = _register_pq_user(client, db, username="bob")

    statuses: list[int] = []
    for _ in range(21):
        r = client.post(
            "/api/v1/dms",
            headers=alice["headers"],
            json={"peer_user_id": bob["user_id"]},
        )
        statuses.append(r.status_code)
    assert 429 in statuses


def test_strict_png_and_webp_validation() -> None:
    from fastapi import HTTPException

    from campfire_server.security.images import validate_image_bytes

    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    def _png_with_extra(extra_chunks: bytes = b"", trailing: bytes = b"") -> bytes:
        ihdr = struct.pack(">IIBBBBB", 32, 32, 8, 2, 0, 0, 0)
        idat = zlib.compress(b"\x00" + b"\x00" * (32 * 3))
        return (
            b"\x89PNG\r\n\x1a\n"
            + _chunk(b"IHDR", ihdr)
            + extra_chunks
            + _chunk(b"IDAT", idat)
            + _chunk(b"IEND", b"")
            + trailing
        )

    # Valid baseline PNG & VP8X WebP pass.
    assert validate_image_bytes(_make_png(32, 32), min_dim=16, max_dim=256)[0] == "image/png"
    assert validate_image_bytes(_make_webp_vp8x(32, 32), min_dim=16, max_dim=256)[0] == "image/webp"

    # PNG with IHDR len=0.
    bad_ihdr = (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", b"")
        + _chunk(b"IDAT", b"x")
        + _chunk(b"IEND", b"")
    )
    # PNG with eXIf, tEXt, trailing bytes after IEND.
    bad_exif = _png_with_extra(extra_chunks=_chunk(b"eXIf", b"exifdata"))
    bad_text = _png_with_extra(extra_chunks=_chunk(b"tEXt", b"Comment\x00hi"))
    bad_trailing = _png_with_extra(trailing=b"junk")

    # WebP mismatched RIFF size.
    valid_webp = _make_webp_vp8x(32, 32)
    bad_riff_size = b"RIFF" + struct.pack("<I", len(valid_webp) - 4) + valid_webp[8:]

    # Animated (0x02) and EXIF (0x08) VP8X WebP.
    def _make_vp8x_flags(flags: int) -> bytes:
        payload = bytes([flags, 0, 0, 0]) + (31).to_bytes(3, "little") + (31).to_bytes(3, "little")
        body = b"WEBP" + b"VP8X" + struct.pack("<I", len(payload)) + payload
        return b"RIFF" + struct.pack("<I", len(body)) + body

    for bad in (
        bad_ihdr,
        bad_exif,
        bad_text,
        bad_trailing,
        bad_riff_size,
        _make_vp8x_flags(0x02),  # ANIM
        _make_vp8x_flags(0x08),  # EXIF
        _make_vp8x_flags(0x04),  # XMP
    ):
        with pytest.raises(HTTPException) as exc_info:
            validate_image_bytes(bad, min_dim=16, max_dim=256)
        assert exc_info.value.status_code == 422


def test_banned_user_avatar_returns_404_and_unblock_emits_friend_removed(env: Any) -> None:
    client, _app, _cfg, db, hub = env
    alice = _register_pq_user(client, db, username="alice")
    bob = _register_pq_user(client, db, username="bob")

    png = _make_png(64, 64)
    assert (
        client.put(
            "/api/v1/users/me/avatar",
            headers=bob["headers"],
            json={"image_b64": _b64(png)},
        ).status_code
        == 200
    )
    assert (
        client.get(f"/api/v1/users/{bob['user_id']}/avatar", headers=alice["headers"]).status_code
        == 200
    )

    # Block + unblock emits friend_removed to caller.
    assert (
        client.post(f"/api/v1/friends/{bob['user_id']}/block", headers=alice["headers"]).status_code
        == 200
    )
    hub.user_events.clear()
    assert (
        client.delete(
            f"/api/v1/friends/{bob['user_id']}/block", headers=alice["headers"]
        ).status_code
        == 204
    )
    assert any(
        uid == alice["user_id"]
        and evt == "friend_removed"
        and p["peer_user_id"] == bob["user_id"]
        for uid, evt, p in hub.user_events
    )

    # Ban Bob -> his avatar returns 404.
    with db.sync_session() as s:
        bob_row = s.get(User, UUID(bob["user_id"]))
        assert bob_row is not None
        bob_row.is_banned = True
        s.commit()

    assert (
        client.get(f"/api/v1/users/{bob['user_id']}/avatar", headers=alice["headers"]).status_code
        == 404
    )

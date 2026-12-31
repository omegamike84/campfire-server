"""Phase 10 Wave 4 tests: Archived read-only channels, batch E2EE archive import,
Caddyfile/Compose overrides, turnkey bootstrapper, pure-stdlib QR renderer, and cloud-init.
"""

from __future__ import annotations

import base64
import os
import re
import secrets
import shutil
import stat
import subprocess
import sys
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import yaml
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
    ChannelKeyEpoch,
    ChannelMember,
    ChannelReadState,
    DmParticipant,
    DmThread,
    Message,
    User,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    MSG_EDIT_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    TRACE_SIG_DOMAIN,
    aead_encrypt,
    build_message_aad,
    build_message_edit_aad,
    build_trace_meta_aad,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomStateManager
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent
_SCRIPTS_DIR = _SERVER_ROOT / "scripts"
_CLOUD_INIT_DIR = _SERVER_ROOT / "deploy" / "cloud-init"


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
            self._s.flush()
        except Exception:
            nested.rollback()
            raise


class _SessionContext:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._session: SyncSession | None = None

    async def __aenter__(self) -> _AsyncSessionAdapter:
        self._session = SyncSession(self._engine, expire_on_commit=False)
        return _AsyncSessionAdapter(self._session)

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        if self._session is not None:
            self._session.close()


class _FakeWsHub:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    async def broadcast_channel(
        self,
        channel_id: UUID,
        member_ids: set[str] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | None = None,
    ) -> None:
        self.events.append((event_type, payload))

    async def broadcast_users(
        self,
        user_ids: set[str],
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        self.events.append((event_type, payload))

    async def disconnect_user(self, user_id: str | UUID, reason: str = "") -> None:
        return None


def _build_env(tmp_path: Path):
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

    def _sf() -> _SessionContext:
        return _SessionContext(engine)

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
    app = create_app(
        cfg,
        session_factory=_sf,
        room_state=RoomStateManager(),
        ws_hub=ws_hub,
    )
    return app, engine, ws_hub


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
    }


def _sign_msg(
    user: dict[str, Any],
    channel_id: str,
    *,
    msg_id: str | None = None,
    epoch: int = 1,
    reply_to_id: str | None = None,
    plaintext: bytes = b"archived history",
) -> dict[str, Any]:
    mid = msg_id or str(uuid4())
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = build_message_aad(channel_id, mid, user["user_id"], epoch, reply_to_id)
    ct = aead_encrypt(os.urandom(32), nonce, plaintext, aad)
    sig = sig_sign(
        user["ik_kp"].private_key,
        aad + b"|" + nonce + ct,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": mid,
        "epoch": epoch,
        "reply_to_id": reply_to_id,
        "message_type": "default",
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
    }


def _sign_edit(
    user: dict[str, Any],
    channel_id: str,
    msg_id: str,
    *,
    epoch: int = 1,
) -> dict[str, Any]:
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = build_message_edit_aad(channel_id, msg_id, user["user_id"], epoch)
    ct = aead_encrypt(os.urandom(32), nonce, b"edited", aad)
    sig = sig_sign(
        user["ik_kp"].private_key,
        aad + b"|" + nonce + ct,
        domain_prefix=MSG_EDIT_SIG_DOMAIN,
    )
    return {
        "sender_device_id": user["device_id"],
        "epoch": epoch,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
    }


def _seed_dm_channel(engine: Engine, user_ids: list[str]) -> str:
    cid = uuid4()
    with SyncSession(engine) as s:
        s.add(
            Channel(
                id=cid,
                name="dm",
                type="dm",
                is_private=True,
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
        s.add(DmThread(id=cid, is_group=False, pair_key=f"{cid}:dm"))
        s.flush()
        for uid in user_ids:
            s.add(
                DmParticipant(
                    dm_thread_id=cid,
                    user_id=UUID(uid),
                    peer_handle="peer@campfire.local",
                )
            )
            s.add(ChannelMember(channel_id=cid, user_id=UUID(uid)))
        s.commit()
    return str(cid)


# ---------------------------------------------------------------------------
# 1. Alembic migration & server capability
# ---------------------------------------------------------------------------


def test_alembic_0023_single_head_and_roundtrip(tmp_path: Path) -> None:
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(alembic_cfg)
    assert script.get_heads() == ["0032_phase22_privacy_and_constellation"]

    db_path = tmp_path / "mig_0023.db"
    db_url = f"sqlite:///{db_path}"
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")

    eng = create_engine(db_url)
    cols = {c["name"] for c in inspect(eng).get_columns("channels")}
    assert "is_archived" in cols
    eng.dispose()

    command.downgrade(alembic_cfg, "0022_phase10_wave3_traces_and_ember")
    eng2 = create_engine(db_url)
    cols_after = {c["name"] for c in inspect(eng2).get_columns("channels")}
    assert "is_archived" not in cols_after
    eng2.dispose()


def test_server_info_advertises_archive_import(tmp_path: Path) -> None:
    app, _eng, _hub = _build_env(tmp_path)
    with TestClient(app) as client:
        resp = client.get("/api/v1/info")
        assert resp.status_code == 200
        assert "archive_import" in resp.json()["capabilities"]


# ---------------------------------------------------------------------------
# 2. Archived channels lifecycle & read-only enforcement
# ---------------------------------------------------------------------------


def test_archived_channel_lifecycle_and_read_only_enforcement(tmp_path: Path) -> None:
    app, engine, ws_hub = _build_env(tmp_path)
    with TestClient(app) as client:
        owner = _register_user(client, "owner", role_override=(engine, "owner"))
        member = _register_user(client, "member")

        # Reject is_archived=True on DM creation with 422.
        r_dm = client.post(
            "/api/v1/channels",
            headers=_bearer(owner["access_token"]),
            json={"name": "nope-dm", "type": "dm", "is_archived": True},
        )
        assert r_dm.status_code == 422

        # Create channel archived from the start.
        r_arch_create = client.post(
            "/api/v1/channels",
            headers=_bearer(owner["access_token"]),
            json={
                "name": "legacy-archive",
                "type": "text",
                "is_archived": True,
                "creator_device_id": owner["device_id"],
            },
        )
        assert r_arch_create.status_code == 201, r_arch_create.text
        assert r_arch_create.json()["is_archived"] is True

        # Create live campfire channel, post a message as member, then archive it via PATCH.
        r_ch = client.post(
            "/api/v1/channels",
            headers=_bearer(owner["access_token"]),
            json={
                "name": "campfire-old",
                "type": "campfire",
                "scene_id": "retro_forest_camp_2d_v1",
                "creator_device_id": owner["device_id"],
            },
        )
        assert r_ch.status_code == 201, r_ch.text
        ch_id = r_ch.json()["id"]
        assert r_ch.json()["is_archived"] is False

        m1 = _sign_msg(member, ch_id, plaintext=b"before archive")
        r_post_ok = client.post(
            f"/api/v1/channels/{ch_id}/messages",
            headers=_bearer(member["access_token"]),
            json={**m1, "sender_device_id": member["device_id"]},
        )
        assert r_post_ok.status_code == 201, r_post_ok.text

        # Member cannot PATCH is_archived.
        r_forbidden_patch = client.patch(
            f"/api/v1/channels/{ch_id}",
            headers=_bearer(member["access_token"]),
            json={"is_archived": True},
        )
        assert r_forbidden_patch.status_code == 403

        # Owner archives channel -> WS channel_updated carries is_archived=True.
        ws_hub.events.clear()
        r_patch = client.patch(
            f"/api/v1/channels/{ch_id}",
            headers=_bearer(owner["access_token"]),
            json={"is_archived": True},
        )
        assert r_patch.status_code == 200, r_patch.text
        assert r_patch.json()["is_archived"] is True
        ch_updated_events = [p for et, p in ws_hub.events if et == "channel_updated"]
        assert len(ch_updated_events) == 1
        assert ch_updated_events[0]["channel"]["is_archived"] is True

        # Read-only: POST message rejected (even for owner).
        m2 = _sign_msg(owner, ch_id, plaintext=b"blocked")
        r_post_blocked = client.post(
            f"/api/v1/channels/{ch_id}/messages",
            headers=_bearer(owner["access_token"]),
            json={**m2, "sender_device_id": owner["device_id"]},
        )
        assert r_post_blocked.status_code == 403
        assert r_post_blocked.json()["detail"] == "channel_archived"

        # Read-only: PATCH message rejected.
        r_edit_blocked = client.patch(
            f"/api/v1/channels/{ch_id}/messages/{m1['id']}",
            headers=_bearer(member["access_token"]),
            json=_sign_edit(member, ch_id, m1["id"]),
        )
        assert r_edit_blocked.status_code == 403
        assert r_edit_blocked.json()["detail"] == "channel_archived"

        # Read-only: member DELETE own message rejected.
        r_del_member = client.delete(
            f"/api/v1/channels/{ch_id}/messages/{m1['id']}",
            headers=_bearer(member["access_token"]),
        )
        assert r_del_member.status_code == 403
        assert r_del_member.json()["detail"] == "channel_archived"

        # Read-only: POST trace rejected.
        tid = str(uuid4())
        nonce = os.urandom(AES256GCM_NONCE_LEN)
        meta_aad = build_trace_meta_aad(
            ch_id, tid, "Trace_noticeboard_01", owner["user_id"], 1
        )
        meta_ct = aead_encrypt(os.urandom(32), nonce, b'{"note":"x"}', meta_aad)
        tsig = sig_sign(
            owner["ik_kp"].private_key,
            meta_aad + b"|" + nonce + meta_ct + b"|0",
            domain_prefix=TRACE_SIG_DOMAIN,
        )
        r_trace = client.post(
            f"/api/v1/channels/{ch_id}/traces",
            headers=_bearer(owner["access_token"]),
            json={
                "id": tid,
                "surface_id": "Trace_noticeboard_01",
                "trace_kind": "pin_note",
                "epoch": 1,
                "sender_device_id": owner["device_id"],
                "meta_nonce": _b64(nonce),
                "meta_ciphertext": _b64(meta_ct),
                "sender_sig": _b64(tsig),
                "expected_blob_bytes": 0,
            },
        )
        assert r_trace.status_code == 403
        assert r_trace.json()["detail"] == "channel_archived"

        # Owner moderation DELETE IS allowed on archived channel.
        r_del_owner = client.delete(
            f"/api/v1/channels/{ch_id}/messages/{m1['id']}",
            headers=_bearer(owner["access_token"]),
        )
        assert r_del_owner.status_code == 204


# ---------------------------------------------------------------------------
# 3. Batch E2EE archive import
# ---------------------------------------------------------------------------


def test_import_message_batch_rbac_validation_idempotency_and_links(tmp_path: Path) -> None:
    app, engine, ws_hub = _build_env(tmp_path)
    with TestClient(app) as client:
        owner = _register_user(client, "owner", role_override=(engine, "owner"))
        member = _register_user(client, "member")

        r_ch1 = client.post(
            "/api/v1/channels",
            headers=_bearer(owner["access_token"]),
            json={
                "name": "slack-import",
                "type": "text",
                "is_archived": True,
                "creator_device_id": owner["device_id"],
            },
        )
        assert r_ch1.status_code == 201
        ch1 = r_ch1.json()["id"]

        r_ch2 = client.post(
            "/api/v1/channels",
            headers=_bearer(owner["access_token"]),
            json={
                "name": "other-archive",
                "type": "text",
                "is_archived": True,
                "creator_device_id": owner["device_id"],
            },
        )
        assert r_ch2.status_code == 201
        ch2 = r_ch2.json()["id"]

        dm_id = _seed_dm_channel(engine, [owner["user_id"], member["user_id"]])

        # Plaintext fields rejected via extra="forbid" (422) at top level and item level.
        valid_item = _sign_msg(owner, ch1)
        for bad_field in ("body", "content", "text"):
            r_bad_item = client.post(
                f"/api/v1/channels/{ch1}/messages/import-batch",
                headers=_bearer(owner["access_token"]),
                json={
                    "sender_device_id": owner["device_id"],
                    "messages": [{**valid_item, bad_field: "leak"}],
                },
            )
            assert r_bad_item.status_code == 422
            r_bad_top = client.post(
                f"/api/v1/channels/{ch1}/messages/import-batch",
                headers=_bearer(owner["access_token"]),
                json={
                    "sender_device_id": owner["device_id"],
                    "messages": [valid_item],
                    bad_field: "leak",
                },
            )
            assert r_bad_top.status_code == 422

        # Non-staff RBAC rejection (403).
        r_member = client.post(
            f"/api/v1/channels/{ch1}/messages/import-batch",
            headers=_bearer(member["access_token"]),
            json={
                "sender_device_id": member["device_id"],
                "messages": [_sign_msg(member, ch1)],
            },
        )
        assert r_member.status_code == 403

        # DM channel rejected (400).
        r_dm = client.post(
            f"/api/v1/channels/{dm_id}/messages/import-batch",
            headers=_bearer(owner["access_token"]),
            json={
                "sender_device_id": owner["device_id"],
                "messages": [_sign_msg(owner, dm_id)],
            },
        )
        assert r_dm.status_code in (400, 403)

        # Future created_at (> now + 5m) rejected (422).
        future_ts = (datetime.now(UTC) + timedelta(minutes=10)).isoformat()
        r_future = client.post(
            f"/api/v1/channels/{ch1}/messages/import-batch",
            headers=_bearer(owner["access_token"]),
            json={
                "sender_device_id": owner["device_id"],
                "messages": [{**valid_item, "created_at": future_ts}],
            },
        )
        assert r_future.status_code == 422

        # Duplicate ID in same batch rejected (400).
        r_dup = client.post(
            f"/api/v1/channels/{ch1}/messages/import-batch",
            headers=_bearer(owner["access_token"]),
            json={
                "sender_device_id": owner["device_id"],
                "messages": [valid_item, valid_item],
            },
        )
        assert r_dup.status_code == 400

        # Tampered PQ signature rejected (400).
        tampered = dict(valid_item)
        sig_bytes = bytearray(base64.b64decode(tampered["sender_sig"]))
        sig_bytes[0] ^= 0xFF
        tampered["sender_sig"] = _b64(bytes(sig_bytes))
        r_bad_sig = client.post(
            f"/api/v1/channels/{ch1}/messages/import-batch",
            headers=_bearer(owner["access_token"]),
            json={
                "sender_device_id": owner["device_id"],
                "messages": [tampered],
            },
        )
        assert r_bad_sig.status_code == 400

        # Upload an encrypted attachment for ch1 to link during batch import.
        r_att = client.post(
            f"/api/v1/channels/{ch1}/attachments",
            headers={
                **_bearer(owner["access_token"]),
                "Content-Type": "application/octet-stream",
            },
            content=os.urandom(128),
        )
        assert r_att.status_code == 201, r_att.text
        att_id = r_att.json()["attachment_id"]

        # Valid batch: historical tz-aware timestamp (non-UTC -> UTC), in-batch reply_to_id,
        # attachment link, NO ember bump, NO WS message_created broadcast.
        hist_ts = "2021-06-15T14:30:00+02:00"
        m_root = _sign_msg(owner, ch1, plaintext=b"root historical")
        m_root["created_at"] = hist_ts
        m_root["attachment_ids"] = [att_id]

        m_reply = _sign_msg(owner, ch1, reply_to_id=m_root["id"], plaintext=b"reply historical")
        m_reply["created_at"] = "2021-06-15T12:35:00Z"

        ws_hub.events.clear()
        r_ok = client.post(
            f"/api/v1/channels/{ch1}/messages/import-batch",
            headers=_bearer(owner["access_token"]),
            json={
                "sender_device_id": owner["device_id"],
                "messages": [m_root, m_reply],
            },
        )
        assert r_ok.status_code == 201, r_ok.text
        body = r_ok.json()
        assert body["channel_id"] == ch1
        assert body["imported_count"] == 2
        assert body["skipped_duplicate_count"] == 0
        assert body["imported_ids"] == [m_root["id"], m_reply["id"]]
        assert not any(et == "message_created" for et, _ in ws_hub.events)

        with SyncSession(engine) as s:
            ch_row = s.get(Channel, UUID(ch1))
            assert ch_row is not None
            assert int(ch_row.last_message_seq) == 2
            assert float(ch_row.ember_score) == 0.0
            rs = s.get(ChannelReadState, (UUID(owner["user_id"]), UUID(ch1)))
            assert rs is not None
            assert int(rs.last_read_seq) == 2
            root_db = s.get(Message, UUID(m_root["id"]))
            assert root_db is not None
            stored_ts = root_db.created_at
            if stored_ts.tzinfo is None:
                stored_ts = stored_ts.replace(tzinfo=UTC)
            assert stored_ts == datetime(2021, 6, 15, 12, 30, tzinfo=UTC)

        # Verify attachment linked on GET /messages.
        r_list = client.get(
            f"/api/v1/channels/{ch1}/messages",
            headers=_bearer(owner["access_token"]),
        )
        assert r_list.status_code == 200
        by_id = {m["id"]: m for m in r_list.json()}
        assert by_id[m_root["id"]]["attachments"][0]["attachment_id"] == att_id
        assert by_id[m_reply["id"]]["reply_to_id"] == m_root["id"]

        # Re-import same batch -> idempotent skip, last_message_seq unchanged.
        r_reimport = client.post(
            f"/api/v1/channels/{ch1}/messages/import-batch",
            headers=_bearer(owner["access_token"]),
            json={
                "sender_device_id": owner["device_id"],
                "messages": [m_root, m_reply],
            },
        )
        assert r_reimport.status_code == 201, r_reimport.text
        re_body = r_reimport.json()
        assert re_body["imported_count"] == 0
        assert re_body["skipped_duplicate_count"] == 2
        assert re_body["imported_ids"] == []
        with SyncSession(engine) as s:
            ch_row = s.get(Channel, UUID(ch1))
            assert ch_row is not None
            assert int(ch_row.last_message_seq) == 2

        # Cross-channel message ID collision -> 409 Conflict.
        m_cross = _sign_msg(owner, ch2, msg_id=m_root["id"], plaintext=b"collision")
        r_cross = client.post(
            f"/api/v1/channels/{ch2}/messages/import-batch",
            headers=_bearer(owner["access_token"]),
            json={
                "sender_device_id": owner["device_id"],
                "messages": [m_cross],
            },
        )
        assert r_cross.status_code == 409


# ---------------------------------------------------------------------------
# 4. Caddyfiles, Docker Compose, Bootstrapper, QR Renderer, Cloud-Init
# ---------------------------------------------------------------------------


def test_caddyfiles_and_compose_overrides_valid() -> None:
    for name in ("Caddyfile", "Caddyfile.dev", "Caddyfile.tailscale", "Caddyfile.lan"):
        text = (_SERVER_ROOT / name).read_text(encoding="utf-8")
        assert "@trace_blob_uploads" in text, name
        assert "method PUT" in text, name
        assert "/api/v1/channels/*/traces/*/blob" in text, name
        assert "@archive_import_batch" in text, name
        assert "/api/v1/channels/*/messages/import-batch" in text, name
        assert "max_size 10MB" in text, name
        assert "protocols tls1.3" in text, name
        # Never restrict TLS curves (must preserve Caddy 2.10+ PQ X25519MLKEM768).
        assert not re.search(r"(?m)^\s*curves\b", text), name

    docker_bin = shutil.which("docker")
    if docker_bin is not None:
        env = {
            **os.environ,
            "CAMPFIRE_DOMAIN": "camp.example.com",
            "CAMPFIRE_SECRET_KEY": "a" * 64,
            "POSTGRES_PASSWORD": "b" * 48,
            "CAMPFIRE_LIVEKIT_API_KEY": "cf" + "c" * 24,
            "CAMPFIRE_LIVEKIT_API_SECRET": "d" * 48,
        }
        combos = [
            ["-f", "docker-compose.yml"],
            ["-f", "docker-compose.yml", "-f", "docker-compose.tailscale.yml"],
            ["-f", "docker-compose.yml", "-f", "docker-compose.lan.yml"],
        ]
        for args in combos:
            res = subprocess.run(  # noqa: S603
                [docker_bin, "compose", *args, "config", "-q"],
                cwd=_SERVER_ROOT,
                env=env,
                capture_output=True,
                text=True,
            )
            assert res.returncode == 0, f"{args}: {res.stderr}"


def test_bootstrap_script_syntax_and_dry_run_modes(tmp_path: Path) -> None:
    script = _SCRIPTS_DIR / "bootstrap_campfire.sh"
    bash_bin = shutil.which("bash") or "/bin/bash"
    res_syn = subprocess.run([bash_bin, "-n", str(script)], capture_output=True, text=True)  # noqa: S603
    assert res_syn.returncode == 0, res_syn.stderr

    for mode, expected_ext_ip in (
        ("acme", "true"),
        ("tailscale", "false"),
        ("lan", "false"),
    ):
        out_dir = tmp_path / mode
        domain = f"{mode}.camp.example"
        res = subprocess.run(  # noqa: S603
            [
                str(script),
                "--non-interactive",
                "--dry-run",
                "--mode",
                mode,
                "--domain",
                domain,
                "--community-name",
                f"Test {mode}",
                "--output-dir",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, f"{mode}: {res.stderr}"

        env_path = out_dir / ".env"
        assert env_path.exists()
        assert stat.S_IMODE(env_path.stat().st_mode) == 0o600
        env_text = env_path.read_text(encoding="utf-8")
        assert "REPLACE_WITH" not in env_text
        kv = dict(
            line.split("=", 1)
            for line in env_text.splitlines()
            if line and not line.startswith("#") and "=" in line
        )
        assert re.fullmatch(r"[0-9a-f]{64}", kv["CAMPFIRE_SECRET_KEY"])
        assert re.fullmatch(r"[0-9a-f]{48}", kv["POSTGRES_PASSWORD"])
        assert re.fullmatch(r"cf[0-9a-f]{24}", kv["CAMPFIRE_LIVEKIT_API_KEY"])
        assert re.fullmatch(r"[0-9a-f]{48}", kv["CAMPFIRE_LIVEKIT_API_SECRET"])

        lk_cfg = yaml.safe_load((out_dir / "livekit.yaml").read_text(encoding="utf-8"))
        assert lk_cfg["webhook"]["api_key"] == kv["CAMPFIRE_LIVEKIT_API_KEY"]
        assert str(lk_cfg["rtc"]["use_external_ip"]).lower() == expected_ext_ip

        expected_uri = f"campfire://join/{domain}/DRYRUN_SAMPLE_CODE"
        assert expected_uri in res.stdout

        # Refuse to overwrite existing .env without --force.
        res_no_force = subprocess.run(  # noqa: S603
            [
                str(script),
                "--non-interactive",
                "--dry-run",
                "--mode",
                mode,
                "--domain",
                domain,
                "--output-dir",
                str(out_dir),
            ],
            capture_output=True,
            text=True,
        )
        assert res_no_force.returncode != 0


def test_render_qr_matrix_structure_and_unicode() -> None:
    sys.path.insert(0, str(_SCRIPTS_DIR))
    try:
        import render_qr
    finally:
        sys.path.remove(str(_SCRIPTS_DIR))

    uri = "campfire://join/camp.example.com/DRYRUN_SAMPLE_CODE"
    matrix = render_qr.encode_qr_matrix(uri)
    size = len(matrix)
    assert size in {17 + 4 * v for v in range(1, 11)}
    assert all(len(row) == size for row in matrix)

    # Check 3 finder patterns (7x7 outer ring dark, center 3x3 dark).
    for top, left in ((0, 0), (0, size - 7), (size - 7, 0)):
        for r in range(7):
            for c in range(7):
                expected = r in (0, 6) or c in (0, 6) or (2 <= r <= 4 and 2 <= c <= 4)
                assert matrix[top + r][left + c] is expected

    # Dark module at (size - 8, 8).
    assert matrix[size - 8][8] is True

    rendered = render_qr.render_qr_unicode(uri)
    assert set(rendered).issubset({"\u2580", "\u2584", "\u2588", " ", "\n"})


def test_cloud_init_templates_valid_yaml() -> None:
    expected = (
        "ubuntu-debian.yaml",
        "hetzner.yaml",
        "digitalocean.yaml",
        "tailscale-node.yaml",
    )
    for name in expected:
        path = _CLOUD_INIT_DIR / name
        assert path.exists(), f"Missing {path}"
        raw = path.read_text(encoding="utf-8")
        assert raw.startswith("#cloud-config"), name
        data = yaml.safe_load(raw)
        assert isinstance(data, dict), name
        assert "runcmd" in data, name
        assert any("bootstrap_campfire.sh" in str(cmd) for cmd in data["runcmd"]), name

"""Phase 16.5 tests: deniable 1:1 DMs, retention_mode & delete-on-delivery queue."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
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
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.base import Base
from campfire_server.db.models import (
    Attachment,
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    DmDeliveryReceipt,
    DmParticipant,
    DmThread,
    FederatedPeer,
    FederationDmOutbox,
    Friendship,
    HearthKeeper,
    Invite,
    Message,
    Poll,
    User,
)
from campfire_server.federation.crypto import make_federated_dm_id, sign_s2s_request
from campfire_server.main import create_app, reap_expired_messages
from campfire_server.pqc import (
    MSG_SIG_DOMAIN,
    build_message_aad,
    derive_password_keys,
    derive_recovery_keys,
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
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _AsyncSessionAdapter,
    _FakeLiveKitService,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


class _RecordingWsHub:
    """Minimal AppWsHub spy capturing broadcast_channel and send_to_user events."""

    def __init__(self) -> None:
        self.events: list[tuple[UUID, list[UUID] | None, str, dict[str, Any]]] = []
        self.user_events: list[tuple[UUID, str, dict[str, Any]]] = []

    async def broadcast_channel(
        self,
        channel_id: UUID,
        member_ids: list[UUID] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        mids = list(member_ids) if member_ids is not None else None
        self.events.append((channel_id, mids, event_type, dict(payload)))

    def set_activity_cleared_callback(self, _cb: Any) -> None:
        return None

    def clear_guest_channels(self, _uid: UUID) -> None:
        return None

    def excluded_user_ids(self, _cid: UUID) -> set[str]:
        return set()

    def get_presence(self, _uid: UUID) -> str:
        return "offline"

    async def broadcast_users(
        self,
        _user_ids: list[UUID],
        _event_type: str,
        _payload: dict[str, Any],
    ) -> None:
        return None

    async def send_to_user(
        self,
        user_id: UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        self.user_events.append((user_id, event_type, dict(payload)))

    async def disconnect_device(
        self,
        _user_id: UUID,
        _device_id: UUID,
        *,
        code: int = 4401,
        reason: str = "device_revoked",
    ) -> None:
        return None


class _SqliteTestDb:
    def __init__(self, db_file: Path) -> None:
        self.db_file = db_file
        self.engine = create_engine(
            f"sqlite:///{db_file}",
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(self.engine, "connect")
        def _enable_fks(dbapi_conn: Any, _rec: Any) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(self.engine)

    @asynccontextmanager
    async def session_factory(self):
        raw = SyncSession(bind=self.engine, expire_on_commit=False)
        try:
            yield _AsyncSessionAdapter(raw)
        finally:
            raw.close()

    def dispose(self) -> None:
        self.engine.dispose()


def _make_settings(
    tmp_path: Path,
    *,
    domain: str = "hearth.example",
    uploads_subdir: str = "uploads",
) -> Settings:
    uploads_dir = tmp_path / uploads_subdir
    uploads_dir.mkdir(parents=True, exist_ok=True)
    return Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        home_domain=domain,
        community_name=f"Campfire ({domain})",
        require_invite=True,
        livekit_public_url="wss://lk.example.test",
        livekit_internal_url=None,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        uploads_dir=uploads_dir,
        server_key_path=None,
        federation_allowlist="hearth.example,ember.example",
        public_base_url=f"http://{domain}",
    )


def _seed_invite(db: _SqliteTestDb) -> str:
    code = f"inv-{secrets.token_urlsafe(12)}"
    with SyncSession(bind=db.engine) as s:
        s.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                max_uses=1,
                use_count=0,
                expires_at=datetime.now(UTC) + timedelta(days=1),
            )
        )
        s.commit()
    return code


def _register(
    client: TestClient,
    db: _SqliteTestDb,
    username: str,
    *,
    role: str = "member",
) -> dict[str, Any]:
    invite_code = _seed_invite(db)
    ik = sig_keygen()
    dk = kem_keygen()
    device_id = str(uuid4())
    pw_salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(b"correct horse battery staple", pw_salt)
    rec_keys = derive_recovery_keys(b"recovery-key-1234567890", rec_salt)
    self_sig_msg = build_device_self_sig_message(device_id, ik.public_key, dk.public_key)
    self_sig = sig_sign(ik.private_key, self_sig_msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite_code,
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(pw_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label-ct"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                "password_wrapped_vault": _b64(b"p" * 40),
                "recovery_wrapped_vault": _b64(b"r" * 40),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    if role != "member":
        with SyncSession(bind=db.engine) as s:
            u = s.get(User, UUID(body["user"]["id"]))
            assert u is not None
            u.role = role
            s.commit()
    return {
        "user_id": body["user"]["id"],
        "username": body["user"]["username"],
        "device_id": device_id,
        "auth_secret_b64": _b64(pw_keys.auth_secret),
        "ik": ik,
        "dk": dk,
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _login_device(
    client: TestClient,
    user: dict[str, Any],
    device: dict[str, Any],
) -> dict[str, str]:
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": user["username"],
            "auth_secret_b64": user["auth_secret_b64"],
            "device_id": device["device_id"],
        },
    )
    assert resp.status_code == 200, resp.text
    return {"Authorization": f"Bearer {resp.json()['access_token']}"}


def _add_second_device(client: TestClient, headers: dict[str, str]) -> dict[str, Any]:
    ik = sig_keygen()
    dk = kem_keygen()
    device_id = str(uuid4())
    self_sig_msg = build_device_self_sig_message(device_id, ik.public_key, dk.public_key)
    self_sig = sig_sign(ik.private_key, self_sig_msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    resp = client.post(
        "/api/v1/keys/devices",
        headers=headers,
        json={
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"second-device-label"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
        },
    )
    assert resp.status_code == 201, resp.text
    return {"device_id": device_id, "ik": ik, "dk": dk}


def _make_signed_msg_payload(
    *,
    channel_id: str,
    author_id: str,
    device_id: str,
    ik_priv: bytes,
    epoch: int = 1,
    msg_id: str | None = None,
    message_type: str = "default",
    ciphertext: bytes = b"ciphertext-body-0123456789abcdef",
) -> dict[str, Any]:
    mid = msg_id or str(uuid4())
    nonce = os.urandom(12)
    aad = build_message_aad(channel_id, mid, author_id, epoch, None)
    sig = sig_sign(ik_priv, aad + b"|" + nonce + ciphertext, domain_prefix=MSG_SIG_DOMAIN)
    return {
        "id": mid,
        "sender_device_id": device_id,
        "epoch": epoch,
        "message_type": message_type,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ciphertext),
        "sender_sig": _b64(sig),
    }


def _make_unsigned_msg_payload(
    *,
    device_id: str,
    epoch: int = 1,
    msg_id: str | None = None,
    message_type: str = "default",
    ciphertext: bytes = b"ciphertext-body-0123456789abcdef",
    attachment_ids: list[str] | None = None,
    include_ratchet: bool = True,
) -> dict[str, Any]:
    payload: dict[str, Any] = {
        "id": msg_id or str(uuid4()),
        "sender_device_id": device_id,
        "epoch": epoch,
        "message_type": message_type,
        "nonce": _b64(os.urandom(12)),
        "ciphertext": _b64(ciphertext),
        "sender_sig": None,
    }
    if include_ratchet:
        payload["ratchet_header"] = {"dh_pub": _b64(os.urandom(32)), "pn": 0, "n": 1}
    if attachment_ids is not None:
        payload["attachment_ids"] = attachment_ids
    return payload


def _create_1on1_dm(
    client: TestClient,
    db: _SqliteTestDb,
    alice: dict[str, Any],
    bob: dict[str, Any],
) -> str:
    resp = client.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_user_id": bob["user_id"]},
    )
    assert resp.status_code in (200, 201), resp.text
    dm_id = str(resp.json()["dm_id"])
    with SyncSession(bind=db.engine) as s:
        if s.get(ChannelKeyEpoch, (UUID(dm_id), 1)) is None:
            s.add(
                ChannelKeyEpoch(
                    channel_id=UUID(dm_id),
                    epoch=1,
                    created_by_device_id=UUID(alice["device_id"]),
                    rotation_reason="init",
                )
            )
            s.commit()
    return dm_id


def _seed_attachment_with_blob(
    db: _SqliteTestDb,
    uploads_dir: Path,
    *,
    channel_id: UUID,
    uploader_id: UUID,
    with_preview: bool = False,
) -> tuple[UUID, Path, Path | None]:
    att_id = uuid4()
    main_rel = f"{att_id}.enc"
    main_path = uploads_dir / main_rel
    main_bytes = b"encrypted-attachment-bytes-" + os.urandom(32)
    main_path.write_bytes(main_bytes)

    preview_rel: str | None = None
    preview_path: Path | None = None
    if with_preview:
        preview_rel = f"{att_id}.preview.enc"
        preview_path = uploads_dir / preview_rel
        preview_path.write_bytes(b"encrypted-preview-bytes-" + os.urandom(16))

    with SyncSession(bind=db.engine) as s:
        s.add(
            Attachment(
                id=att_id,
                channel_id=channel_id,
                uploader_id=uploader_id,
                storage_uuid_path=main_rel,
                preview_uuid_path=preview_rel,
                ciphertext_byte_size=len(main_bytes),
            )
        )
        s.commit()
    return att_id, main_path, preview_path


def _seed_public_channel(db: _SqliteTestDb, owner_id: str) -> str:
    cid = uuid4()
    with SyncSession(bind=db.engine) as s:
        ch = Channel(
            id=cid,
            name="general",
            type="text",
            is_private=False,
            current_key_epoch=1,
        )
        s.add(ch)
        s.flush()
        s.add(
            ChannelKeyEpoch(
                channel_id=cid,
                epoch=1,
                created_by_device_id=uuid4(),
                rotation_reason="init",
            )
        )
        s.commit()
    return str(cid)


def _seed_group_dm(
    db: _SqliteTestDb,
    user_ids: list[str],
    owner_id: str,
) -> str:
    cid = uuid4()
    with SyncSession(bind=db.engine) as s:
        s.add(
            Channel(
                id=cid,
                name="group-dm-test",
                type="dm",
                is_private=True,
                current_key_epoch=1,
            )
        )
        s.flush()
        s.add(
            DmThread(
                id=cid,
                pair_key=None,
                is_group=True,
                owner_id=UUID(owner_id),
                retention_mode="archive",
            )
        )
        s.flush()
        s.add(
            ChannelKeyEpoch(
                channel_id=cid,
                epoch=1,
                created_by_device_id=uuid4(),
                rotation_reason="init",
            )
        )
        for uid in user_ids:
            s.add(DmParticipant(dm_thread_id=cid, user_id=UUID(uid)))
            s.add(ChannelMember(channel_id=cid, user_id=UUID(uid)))
        s.commit()
    return str(cid)


def test_alembic_0029_upgrade_downgrade_and_constraints(tmp_path: Path) -> None:
    db_file = tmp_path / "mig165.db"
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    script = ScriptDirectory.from_config(cfg)
    assert script.get_current_head() == "0032_phase22_privacy_and_constellation"

    command.upgrade(cfg, "0028_phase16_merkle_treekem_scale")
    command.upgrade(cfg, "0029_phase165_deniable_dm_queue")

    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    msg_cols = {c["name"]: c for c in insp.get_columns("messages")}
    assert msg_cols["sender_sig"]["nullable"] is True
    assert "queue_expires_at" in msg_cols
    assert "remote_ack_pending" in msg_cols
    msg_indexes = {idx["name"] for idx in insp.get_indexes("messages")}
    assert "ix_messages_queue_expires_at" in msg_indexes

    dm_cols = {c["name"]: c for c in insp.get_columns("dm_threads")}
    assert "retention_mode" in dm_cols
    assert "dm_delivery_receipts" in insp.get_table_names()

    # Check group_no_delete_on_delivery constraint rejects invalid row.
    ch_id = uuid4()
    with SyncSession(bind=eng) as s:
        s.add(Channel(id=ch_id, name="g", type="dm", is_private=True, current_key_epoch=1))
        s.flush()
        s.add(
            DmThread(
                id=ch_id,
                pair_key=None,
                is_group=True,
                retention_mode="delete_on_delivery",
            )
        )
        with pytest.raises(IntegrityError):
            s.commit()
        s.rollback()
    eng.dispose()

    command.downgrade(cfg, "0028_phase16_merkle_treekem_scale")
    command.upgrade(cfg, "0029_phase165_deniable_dm_queue")

    eng2 = create_engine(f"sqlite:///{db_file}")
    assert "dm_delivery_receipts" in inspect(eng2).get_table_names()
    eng2.dispose()


def test_alembic_0030_indexes_upgrade_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "mig166.db"
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(cfg, "0029_phase165_deniable_dm_queue")
    command.upgrade(cfg, "0030_phase166_indexes_and_cutover")

    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    rep_idxs = {i["name"] for i in insp.get_indexes("replication_log_entries")}
    assert "ix_replication_log_entry_entity_seq" in rep_idxs
    opk_idxs = {i["name"] for i in insp.get_indexes("user_one_time_prekeys")}
    assert "ix_user_one_time_prekeys_device_created_opk" in opk_idxs
    assert "ix_user_one_time_prekeys_device_id" not in opk_idxs
    grant_idxs = {i["name"] for i in insp.get_indexes("federated_guest_grants")}
    assert "ix_federated_guest_grants_expires_at" in grant_idxs
    trace_idxs = {i["name"] for i in insp.get_indexes("hearth_traces")}
    assert "ix_hearth_traces_expires_at" in trace_idxs
    msg_idxs = {i["name"] for i in insp.get_indexes("messages")}
    assert "ix_messages_expires_at" in msg_idxs
    assert "ix_messages_queue_expires_at" in msg_idxs
    eng.dispose()

    command.downgrade(cfg, "0029_phase165_deniable_dm_queue")
    eng_d = create_engine(f"sqlite:///{db_file}")
    insp_d = inspect(eng_d)
    assert "ix_user_one_time_prekeys_device_id" in {
        i["name"] for i in insp_d.get_indexes("user_one_time_prekeys")
    }
    assert "ix_replication_log_entry_entity_seq" not in {
        i["name"] for i in insp_d.get_indexes("replication_log_entries")
    }
    eng_d.dispose()

    command.upgrade(cfg, "0030_phase166_indexes_and_cutover")


def test_message_ciphertext_byte_rate_limit_1mib_per_minute(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "byterl.db")
    cfg = _make_settings(tmp_path)
    app = create_app(
        settings=cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(app) as client:
            alice = _register(client, db, "alice", role="owner")
            bob = _register(client, db, "bob")
            dm_id = _create_1on1_dm(client, db, alice, bob)
            big_ct = os.urandom(64 * 1024)  # 64 KiB each; 16 == 1 MiB, 17th must 429
            for _ in range(16):
                r_ok = client.post(
                    f"/api/v1/channels/{dm_id}/messages",
                    headers=alice["headers"],
                    json=_make_unsigned_msg_payload(
                        device_id=alice["device_id"],
                        ciphertext=big_ct,
                    ),
                )
                assert r_ok.status_code == 201, r_ok.text

            r_429 = client.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(
                    device_id=alice["device_id"],
                    ciphertext=big_ct,
                ),
            )
            assert r_429.status_code == 429, r_429.text
            assert "Retry-After" in r_429.headers
    finally:
        db.dispose()


def test_info_capabilities_and_deniable_dm_rules(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "deniable.db")
    cfg = _make_settings(tmp_path)
    assert cfg.enable_deniable_dm_v1 is True
    assert cfg.require_ratchet_for_deniable_dm is True
    disabled_cfg = _make_settings(tmp_path)
    disabled_cfg.enable_deniable_dm_v1 = False
    default_app = create_app(settings=disabled_cfg, livekit_service=_FakeLiveKitService())
    with TestClient(default_app) as default_client:
        default_caps = default_client.get("/api/v1/info").json()["capabilities"]
        assert "deniable_dm_v1" not in default_caps
        assert "cf_pad_v1" in default_caps
        assert "dm_delete_on_delivery" in default_caps

    cfg.enable_deniable_dm_v1 = True
    ws_hub = _RecordingWsHub()
    app = create_app(
        settings=cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_hub,
    )
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info")
            assert info.status_code == 200
            caps = info.json()["capabilities"]
            assert "deniable_dm_v1" in caps
            assert "cf_pad_v1" in caps
            assert "dm_delete_on_delivery" in caps

            alice = _register(client, db, "alice", role="owner")
            bob = _register(client, db, "bob")
            carol = _register(client, db, "carol")

            dm_id = _create_1on1_dm(client, db, alice, bob)
            ch_id = _seed_public_channel(db, alice["user_id"])
            group_id = _seed_group_dm(
                db, [alice["user_id"], bob["user_id"], carol["user_id"]], alice["user_id"]
            )

            # Phase 16.6: require_ratchet_for_deniable_dm=True rejects null sig without ratchet.
            assert cfg.require_ratchet_for_deniable_dm is True
            r_no_ratchet = client.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(
                    device_id=alice["device_id"],
                    include_ratchet=False,
                ),
            )
            assert r_no_ratchet.status_code == 422, r_no_ratchet.text

            # 1:1 DM accepts sender_sig=None on POST and emits null in WS message_created.
            unsigned_post = _make_unsigned_msg_payload(device_id=alice["device_id"])
            r_post = client.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=unsigned_post,
            )
            assert r_post.status_code == 201, r_post.text
            assert r_post.json()["sender_sig"] is None
            msg_id = r_post.json()["id"]

            ws_created = [
                p
                for cid, _mids, evt, p in ws_hub.events
                if cid == UUID(dm_id) and evt == "message_created" and p["id"] == msg_id
            ]
            assert len(ws_created) == 1
            assert ws_created[0]["sender_sig"] is None

            with SyncSession(bind=db.engine) as s:
                row = s.get(Message, UUID(msg_id))
                assert row is not None
                assert row.sender_sig is None

            # 1:1 DM accepts sender_sig=None on PATCH and emits null in WS message_updated.
            r_patch = client.patch(
                f"/api/v1/channels/{dm_id}/messages/{msg_id}",
                headers=alice["headers"],
                json={
                    "sender_device_id": alice["device_id"],
                    "epoch": 1,
                    "nonce": _b64(os.urandom(12)),
                    "ciphertext": _b64(b"edited-ciphertext-0123456789abcd"),
                    "sender_sig": None,
                },
            )
            assert r_patch.status_code == 200, r_patch.text
            assert r_patch.json()["sender_sig"] is None
            ws_updated = [
                p
                for cid, _mids, evt, p in ws_hub.events
                if cid == UUID(dm_id) and evt == "message_updated" and p["id"] == msg_id
            ]
            assert len(ws_updated) == 1
            assert ws_updated[0]["sender_sig"] is None

            # Invalid non-null sender_sig still rejected (400) on POST & PATCH.
            bad_sig = _b64(b"\xaa" * 3373)
            bad_post = _make_unsigned_msg_payload(device_id=alice["device_id"])
            bad_post["sender_sig"] = bad_sig
            assert (
                client.post(
                    f"/api/v1/channels/{dm_id}/messages",
                    headers=alice["headers"],
                    json=bad_post,
                ).status_code
                == 400
            )
            assert (
                client.patch(
                    f"/api/v1/channels/{dm_id}/messages/{msg_id}",
                    headers=alice["headers"],
                    json={
                        "sender_device_id": alice["device_id"],
                        "epoch": 1,
                        "nonce": _b64(os.urandom(12)),
                        "ciphertext": _b64(b"edited-bad-sig-0123456789abcdef"),
                        "sender_sig": bad_sig,
                    },
                ).status_code
                == 400
            )

            # Non-DM channel rejects sender_sig=None (422).
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/messages",
                    headers=alice["headers"],
                    json=_make_unsigned_msg_payload(device_id=alice["device_id"]),
                ).status_code
                == 422
            )
            # Group DM rejects sender_sig=None (422).
            assert (
                client.post(
                    f"/api/v1/channels/{group_id}/messages",
                    headers=alice["headers"],
                    json=_make_unsigned_msg_payload(device_id=alice["device_id"]),
                ).status_code
                == 422
            )
            # Poll & system messages in 1:1 DM reject sender_sig=None (422).
            assert (
                client.post(
                    f"/api/v1/channels/{dm_id}/messages",
                    headers=alice["headers"],
                    json=_make_unsigned_msg_payload(
                        device_id=alice["device_id"], message_type="poll"
                    ),
                ).status_code
                == 422
            )
            assert (
                client.post(
                    f"/api/v1/channels/{dm_id}/messages",
                    headers=alice["headers"],
                    json=_make_unsigned_msg_payload(
                        device_id=alice["device_id"], message_type="system"
                    ),
                ).status_code
                == 422
            )
            # import-batch strictly requires sender_sig (422).
            assert (
                client.post(
                    f"/api/v1/channels/{dm_id}/messages/import-batch",
                    headers=alice["headers"],
                    json={
                        "sender_device_id": alice["device_id"],
                        "messages": [
                            {
                                "id": str(uuid4()),
                                "epoch": 1,
                                "nonce": _b64(os.urandom(12)),
                                "ciphertext": _b64(b"import-ct-0123456789abcdef"),
                                "sender_sig": None,
                            }
                        ],
                    },
                ).status_code
                == 422
            )
    finally:
        db.dispose()


def test_retention_modes_and_multidevice_ack_lifecycle(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "queue.db")
    cfg = _make_settings(tmp_path)
    ws_hub = _RecordingWsHub()
    app = create_app(
        settings=cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_hub,
    )
    try:
        with TestClient(app) as client:
            alice = _register(client, db, "alice", role="owner")
            alice_d2 = _add_second_device(client, alice["headers"])
            alice_d2["headers"] = _login_device(client, alice, alice_d2)
            bob = _register(client, db, "bob")
            bob_d2 = _add_second_device(client, bob["headers"])
            bob_d2["headers"] = _login_device(client, bob, bob_d2)
            carol = _register(client, db, "carol")

            dm_id = _create_1on1_dm(client, db, alice, bob)
            group_id = _seed_group_dm(
                db, [alice["user_id"], bob["user_id"], carol["user_id"]], alice["user_id"]
            )
            other_dm_id = _create_1on1_dm(client, db, alice, carol)

            # Group DM rejects delete_on_delivery (422).
            r_grp = client.put(
                f"/api/v1/dms/{group_id}/retention",
                headers=alice["headers"],
                json={"retention_mode": "delete_on_delivery"},
            )
            assert r_grp.status_code == 422

            # Backwards compat: omitting retention_mode infers disappearing / archive.
            r_bc_on = client.put(
                f"/api/v1/dms/{dm_id}/retention",
                headers=alice["headers"],
                json={"disappearing_ttl_seconds": 600},
            )
            assert r_bc_on.status_code == 200
            assert r_bc_on.json()["retention_mode"] == "disappearing"
            assert r_bc_on.json()["disappearing_ttl_seconds"] == 600

            r_bc_off = client.put(
                f"/api/v1/dms/{dm_id}/retention",
                headers=alice["headers"],
                json={"disappearing_ttl_seconds": None},
            )
            assert r_bc_off.status_code == 200
            assert r_bc_off.json()["retention_mode"] == "archive"
            assert r_bc_off.json()["disappearing_ttl_seconds"] is None

            # disappearing without TTL rejected (422).
            assert (
                client.put(
                    f"/api/v1/dms/{dm_id}/retention",
                    headers=alice["headers"],
                    json={"retention_mode": "disappearing"},
                ).status_code
                == 422
            )

            # Enable delete_on_delivery on 1:1 DM.
            r_dod = client.put(
                f"/api/v1/dms/{dm_id}/retention",
                headers=alice["headers"],
                json={"retention_mode": "delete_on_delivery"},
            )
            assert r_dod.status_code == 200, r_dod.text
            assert r_dod.json()["retention_mode"] == "delete_on_delivery"
            assert r_dod.json()["disappearing_ttl_seconds"] is None

            # Confirm DmThreadPublic exposes retention_mode.
            dms_list = client.get("/api/v1/dms", headers=alice["headers"]).json()
            dm_entry = next(d for d in dms_list if d["dm_id"] == dm_id)
            assert dm_entry["retention_mode"] == "delete_on_delivery"

            # Attach encrypted file + preview blob and post unsigned queued DM.
            att_id, main_blob, preview_blob = _seed_attachment_with_blob(
                db,
                cfg.uploads_dir,
                channel_id=UUID(dm_id),
                uploader_id=UUID(alice["user_id"]),
                with_preview=True,
            )
            assert preview_blob is not None
            assert main_blob.is_file() and preview_blob.is_file()

            r_msg = client.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(
                    device_id=alice["device_id"], attachment_ids=[str(att_id)]
                ),
            )
            assert r_msg.status_code == 201, r_msg.text
            assert r_msg.json()["requires_delivery_ack"] is True
            msg_id = UUID(r_msg.json()["id"])

            # Creating a poll in a delete_on_delivery 1:1 DM is rejected (422).
            r_poll_dod = client.post(
                f"/api/v1/channels/{dm_id}/polls",
                headers=alice["headers"],
                json={
                    "message_id": str(uuid4()),
                    "sender_device_id": alice["device_id"],
                    "epoch": 1,
                    "question_ciphertext": _b64(b"poll-question-ct-0123456789abcdef"),
                    "question_nonce": _b64(os.urandom(12)),
                    "allows_multi_select": False,
                    "sender_sig": _b64(b"\xaa" * 3373),
                    "options": [
                        {
                            "id": str(uuid4()),
                            "label_ciphertext": _b64(b"opt-a-ct-0123456789abcdef"),
                            "label_nonce": _b64(os.urandom(12)),
                        },
                        {
                            "id": str(uuid4()),
                            "label_ciphertext": _b64(b"opt-b-ct-0123456789abcdef"),
                            "label_nonce": _b64(os.urandom(12)),
                        },
                    ],
                },
            )
            assert r_poll_dod.status_code == 422, r_poll_dod.text

            with SyncSession(bind=db.engine) as s:
                row = s.get(Message, msg_id)
                assert row is not None
                assert row.expires_at is None
                assert row.queue_expires_at is not None
                receipts = (
                    s.execute(
                        select(DmDeliveryReceipt.device_id).where(
                            DmDeliveryReceipt.message_id == msg_id
                        )
                    )
                    .scalars()
                    .all()
                )
                assert set(receipts) == {
                    UUID(alice_d2["device_id"]),
                    UUID(bob["device_id"]),
                    UUID(bob_d2["device_id"]),
                }

            # Unauthorized ACK spoofing rejected (403), including same-user other device (M1).
            assert (
                client.post(
                    f"/api/v1/dms/{dm_id}/acks",
                    headers=alice["headers"],
                    json={"device_id": alice_d2["device_id"], "message_ids": [str(msg_id)]},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/dms/{dm_id}/acks",
                    headers=bob["headers"],
                    json={"device_id": alice_d2["device_id"], "message_ids": [str(msg_id)]},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/dms/{dm_id}/acks",
                    headers=carol["headers"],
                    json={"device_id": carol["device_id"], "message_ids": [str(msg_id)]},
                ).status_code
                == 403
            )
            # Wrong channel DM ACK must not touch receipts for msg_id.
            r_wrong_ch = client.post(
                f"/api/v1/dms/{other_dm_id}/acks",
                headers=alice_d2["headers"],
                json={"device_id": alice_d2["device_id"], "message_ids": [str(msg_id)]},
            )
            assert r_wrong_ch.status_code == 200
            assert r_wrong_ch.json()["acked_count"] == 0

            # Bob device 1 ACKs — still pending on bob_d2 and alice_d2.
            r_ack1 = client.post(
                f"/api/v1/dms/{dm_id}/acks",
                headers=bob["headers"],
                json={"device_id": bob["device_id"], "message_ids": [str(msg_id)]},
            )
            assert r_ack1.status_code == 200
            assert r_ack1.json()["acked_count"] == 1
            assert r_ack1.json()["purged_message_ids"] == []
            assert main_blob.is_file() and preview_blob.is_file()

            # Bob device 2 ACKs — still pending on alice_d2.
            r_ack2 = client.post(
                f"/api/v1/dms/{dm_id}/acks",
                headers=bob_d2["headers"],
                json={"device_id": bob_d2["device_id"], "message_ids": [str(msg_id)]},
            )
            assert r_ack2.status_code == 200
            assert r_ack2.json()["purged_message_ids"] == []
            assert main_blob.is_file() and preview_blob.is_file()

            # Alice device 2 ACKs — final receipt cleared -> hard-delete + unlink + WS purge.
            ws_hub.events.clear()
            r_ack3 = client.post(
                f"/api/v1/dms/{dm_id}/acks",
                headers=alice_d2["headers"],
                json={"device_id": alice_d2["device_id"], "message_ids": [str(msg_id)]},
            )
            assert r_ack3.status_code == 200
            assert r_ack3.json()["purged_message_ids"] == [str(msg_id)]
            assert not main_blob.exists()
            assert not preview_blob.exists()

            with SyncSession(bind=db.engine) as s:
                assert s.get(Message, msg_id) is None
                assert s.get(Attachment, att_id) is None
                assert (
                    s.execute(
                        select(DmDeliveryReceipt).where(DmDeliveryReceipt.message_id == msg_id)
                    ).all()
                    == []
                )

            purged_evts = [
                (evt, p) for cid, _m, evt, p in ws_hub.events if cid == UUID(dm_id)
            ]
            assert any(
                evt == "dm_server_purged" and str(msg_id) in p["message_ids"]
                for evt, p in purged_evts
            )
            assert not any(evt == "messages_expired" for evt, _p in purged_evts)
    finally:
        db.dispose()


def test_device_revocation_and_queue_ttl_reaper(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "revoke_reap.db")
    cfg = _make_settings(tmp_path)
    ws_hub = _RecordingWsHub()
    app = create_app(
        settings=cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_hub,
    )
    try:
        with TestClient(app) as client:
            alice = _register(client, db, "alice", role="owner")
            bob = _register(client, db, "bob")
            bob_d2 = _add_second_device(client, bob["headers"])
            dm_id = _create_1on1_dm(client, db, alice, bob)
            assert (
                client.put(
                    f"/api/v1/dms/{dm_id}/retention",
                    headers=alice["headers"],
                    json={"retention_mode": "delete_on_delivery"},
                ).status_code
                == 200
            )

            # Message 1: cleared by device revocation (POST /revoke).
            r1 = client.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(device_id=alice["device_id"]),
            )
            assert r1.status_code == 201
            m1_id = UUID(r1.json()["id"])

            # Revoke bob_d2 first (still pending bob device 1), then revoke bob device 1.
            assert (
                client.post(
                    f"/api/v1/keys/devices/{bob_d2['device_id']}/revoke",
                    headers=alice["headers"],
                ).status_code
                == 200
            )
            with SyncSession(bind=db.engine) as s:
                assert s.get(Message, m1_id) is not None

            ws_hub.events.clear()
            r_rev = client.post(
                f"/api/v1/keys/devices/{bob['device_id']}/revoke",
                headers=alice["headers"],
            )
            assert r_rev.status_code == 200, r_rev.text
            with SyncSession(bind=db.engine) as s:
                assert s.get(Message, m1_id) is None
            assert any(
                evt == "dm_server_purged" and str(m1_id) in p["message_ids"]
                for cid, _m, evt, p in ws_hub.events
                if cid == UUID(dm_id)
            )

            # Test DELETE /keys/devices/{id} path using alice's second device.
            alice_d2 = _add_second_device(client, alice["headers"])
            r2 = client.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(device_id=alice["device_id"]),
            )
            assert r2.status_code == 201
            m2_id = UUID(r2.json()["id"])
            # Only alice_d2 has a pending receipt because both of bob's devices are revoked.
            with SyncSession(bind=db.engine) as s:
                assert s.get(Message, m2_id) is not None
            ws_hub.events.clear()
            assert (
                client.delete(
                    f"/api/v1/keys/devices/{alice_d2['device_id']}",
                    headers=alice["headers"],
                ).status_code
                == 204
            )
            with SyncSession(bind=db.engine) as s:
                assert s.get(Message, m2_id) is None
            assert any(
                evt == "dm_server_purged" and str(m2_id) in p["message_ids"]
                for cid, _m, evt, p in ws_hub.events
                if cid == UUID(dm_id)
            )

            # Message 3: queue TTL expiry reaper emits dm_server_purged (NEVER messages_expired).
            att_id, blob_path, _ = _seed_attachment_with_blob(
                db,
                cfg.uploads_dir,
                channel_id=UUID(dm_id),
                uploader_id=UUID(alice["user_id"]),
            )
            r3 = client.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(
                    device_id=alice["device_id"], attachment_ids=[str(att_id)]
                ),
            )
            assert r3.status_code == 201
            m3_id = UUID(r3.json()["id"])
            with SyncSession(bind=db.engine) as s:
                row = s.get(Message, m3_id)
                assert row is not None
                row.queue_expires_at = datetime.now(UTC) - timedelta(seconds=10)
                s.commit()

            ws_hub.events.clear()
            reap_res = asyncio.run(reap_expired_messages(app.state, db.session_factory))
            assert reap_res["queue_messages_purged"] == 1
            assert reap_res["messages_expired"] == 0
            assert not blob_path.exists()
            with SyncSession(bind=db.engine) as s:
                assert s.get(Message, m3_id) is None
                assert s.get(Attachment, att_id) is None
            assert any(
                evt == "dm_server_purged" and str(m3_id) in p["message_ids"]
                for cid, _m, evt, p in ws_hub.events
                if cid == UUID(dm_id)
            )
            assert not any(
                evt == "messages_expired" for _cid, _m, evt, _p in ws_hub.events
            )
    finally:
        db.dispose()


def test_federated_deniable_dm_and_s2s_ack_flow(tmp_path: Path) -> None:
    db_a = _SqliteTestDb(tmp_path / "hearth.db")
    db_b = _SqliteTestDb(tmp_path / "ember.db")
    cfg_a = _make_settings(tmp_path, domain="hearth.example", uploads_subdir="uploads_a")
    cfg_b = _make_settings(tmp_path, domain="ember.example", uploads_subdir="uploads_b")
    ws_a = _RecordingWsHub()
    ws_b = _RecordingWsHub()
    app_a = create_app(
        settings=cfg_a,
        session_factory=db_a.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_a,
    )
    app_b = create_app(
        settings=cfg_b,
        session_factory=db_b.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_b,
    )
    try:
        with TestClient(app_a) as client_a, TestClient(app_b) as client_b:
            alice = _register(client_a, db_a, "alice", role="owner")
            bob = _register(client_b, db_b, "bob", role="owner")

            # Exchange peering keys between hearth.example and ember.example.
            info_a = client_a.get("/api/v1/info").json()
            info_b = client_b.get("/api/v1/info").json()
            with SyncSession(bind=db_a.engine) as s:
                s.add(
                    FederatedPeer(
                        domain="ember.example",
                        base_url="http://ember.example",
                        community_name="Ember",
                        server_sig_public_key=base64.b64decode(info_b["server_sig_public_key"]),
                        fingerprint_sha384=info_b["server_sig_fingerprint_sha384"],
                        status="peered",
                    )
                )
                s.commit()
            with SyncSession(bind=db_b.engine) as s:
                s.add(
                    FederatedPeer(
                        domain="hearth.example",
                        base_url="http://hearth.example",
                        community_name="Hearth",
                        server_sig_public_key=base64.b64decode(info_a["server_sig_public_key"]),
                        fingerprint_sha384=info_a["server_sig_fingerprint_sha384"],
                        status="peered",
                    )
                )
                # Accepted friendship on ember.example for alice@hearth.example.
                s.add(
                    Friendship(
                        id=uuid4(),
                        user_id=UUID(bob["user_id"]),
                        peer_handle="alice@hearth.example",
                        peer_domain="hearth.example",
                        status="accepted",
                    )
                )
                s.commit()

            # Seed remote shadow user for bob@ember.example on hearth.example + DM thread.
            dm_id = make_federated_dm_id("alice@hearth.example", "bob@ember.example")
            with SyncSession(bind=db_a.engine) as s:
                bob_shadow = User(
                    id=uuid4(),
                    username="bob__ember.example",
                    remote_username="bob",
                    display_name="Bob",
                    home_domain="ember.example",
                    is_remote=True,
                    role="member",
                    status="active",
                    auth_salt=os.urandom(16),
                    password_hash="shadow-no-login",
                )
                s.add(bob_shadow)
                s.flush()
                s.add(
                    Channel(
                        id=dm_id,
                        name="dm-fed",
                        type="dm",
                        is_private=True,
                        current_key_epoch=1,
                    )
                )
                s.flush()
                s.add(
                    DmThread(
                        id=dm_id,
                        pair_key="alice@hearth.example:bob@ember.example",
                        is_group=False,
                        retention_mode="delete_on_delivery",
                    )
                )
                s.flush()
                s.add(
                    ChannelKeyEpoch(
                        channel_id=dm_id,
                        epoch=1,
                        created_by_device_id=UUID(alice["device_id"]),
                        rotation_reason="init",
                    )
                )
                s.add(DmParticipant(dm_thread_id=dm_id, user_id=UUID(alice["user_id"])))
                s.add(DmParticipant(dm_thread_id=dm_id, user_id=bob_shadow.id))
                s.add(ChannelMember(channel_id=dm_id, user_id=UUID(alice["user_id"])))
                s.add(ChannelMember(channel_id=dm_id, user_id=bob_shadow.id))
                s.commit()

            # Alice posts deniable delete_on_delivery message on hearth.example.
            r_post = client_a.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(device_id=alice["device_id"]),
            )
            assert r_post.status_code == 201, r_post.text
            msg_id = UUID(r_post.json()["id"])

            with SyncSession(bind=db_a.engine) as s:
                msg_a = s.get(Message, msg_id)
                assert msg_a is not None
                assert msg_a.remote_ack_pending is True
                assert msg_a.sender_sig is None
                outbox_item = (
                    s.execute(
                        select(FederationDmOutbox).where(
                            FederationDmOutbox.endpoint_path == "/api/v1/federation/dm/deliver"
                        )
                    )
                    .scalars()
                    .first()
                )
                assert outbox_item is not None
                fed_body = dict(outbox_item.payload_json)
                assert fed_body["sender_sig"] is None
                assert fed_body["request_delivery_ack"] is True

            def _sign_s2s(
                src_app: Any,
                origin: str,
                target: str,
                path: str,
                raw: bytes,
            ) -> dict[str, str]:
                hdrs = asyncio.run(
                    sign_s2s_request(
                        server_sig_priv=src_app.state.server_identity.private_key,
                        server_sig_fp_hex=src_app.state.server_sig_fingerprint_sha384,
                        method="POST",
                        path_with_query=path,
                        origin_domain=origin,
                        target_domain=target,
                        raw_body=raw,
                    )
                )
                hdrs["Content-Type"] = "application/json"
                return hdrs

            # Deliver signed S2S payload to ember.example.
            deliver_bytes = json.dumps(fed_body).encode("utf-8")
            deliver_headers = _sign_s2s(
                app_a,
                "hearth.example",
                "ember.example",
                "/api/v1/federation/dm/deliver",
                deliver_bytes,
            )
            r_del = client_b.post(
                "/api/v1/federation/dm/deliver",
                content=deliver_bytes,
                headers=deliver_headers,
            )
            assert r_del.status_code == 200, r_del.text

            # QA H2: Recipient WS message_created and REST GET expose requires_delivery_ack=True
            # even though recipient local DmThread.retention_mode == "archive".
            with SyncSession(bind=db_b.engine) as s:
                bob_dm = s.get(DmThread, dm_id)
                assert bob_dm is not None
                assert bob_dm.retention_mode == "archive"
            fed_ws = [
                p
                for uid, evt, p in ws_b.user_events
                if uid == UUID(bob["user_id"])
                and evt == "message_created"
                and p["id"] == str(msg_id)
            ]
            assert len(fed_ws) == 1
            assert fed_ws[0]["requires_delivery_ack"] is True
            r_bob_list = client_b.get(
                f"/api/v1/channels/{dm_id}/messages",
                headers=bob["headers"],
            )
            assert r_bob_list.status_code == 200, r_bob_list.text
            bob_msg_entry = next(m for m in r_bob_list.json() if m["id"] == str(msg_id))
            assert bob_msg_entry["requires_delivery_ack"] is True

            # Phase 16.6: S2S dm/deliver rejects null sender_sig without ratchet_header (422).
            bad_noratchet = dict(fed_body)
            bad_noratchet["id"] = str(uuid4())
            bad_noratchet.pop("ratchet_header", None)
            bad_noratchet_bytes = json.dumps(bad_noratchet).encode("utf-8")
            bad_noratchet_hdrs = _sign_s2s(
                app_a,
                "hearth.example",
                "ember.example",
                "/api/v1/federation/dm/deliver",
                bad_noratchet_bytes,
            )
            assert (
                client_b.post(
                    "/api/v1/federation/dm/deliver",
                    content=bad_noratchet_bytes,
                    headers=bad_noratchet_hdrs,
                ).status_code
                == 422
            )

            # L1: Reject unknown message_type on S2S dm/deliver fail-closed (422).
            bad_type = dict(fed_body)
            bad_type["id"] = str(uuid4())
            bad_type["message_type"] = "bogus_unknown"
            bad_type_bytes = json.dumps(bad_type).encode("utf-8")
            bad_type_hdrs = _sign_s2s(
                app_a,
                "hearth.example",
                "ember.example",
                "/api/v1/federation/dm/deliver",
                bad_type_bytes,
            )
            assert (
                client_b.post(
                    "/api/v1/federation/dm/deliver",
                    content=bad_type_bytes,
                    headers=bad_type_hdrs,
                ).status_code
                == 422
            )

            # Reject unsigned system message on S2S dm/deliver (422).
            bad_sys = dict(fed_body)
            bad_sys["id"] = str(uuid4())
            bad_sys["message_type"] = "system"
            bad_sys_bytes = json.dumps(bad_sys).encode("utf-8")
            bad_sys_hdrs = _sign_s2s(
                app_a,
                "hearth.example",
                "ember.example",
                "/api/v1/federation/dm/deliver",
                bad_sys_bytes,
            )
            assert (
                client_b.post(
                    "/api/v1/federation/dm/deliver",
                    content=bad_sys_bytes,
                    headers=bad_sys_hdrs,
                ).status_code
                == 422
            )

            # Bob ACKs on ember.example -> purges locally & enqueues S2S /dm/ack.
            r_bob_ack = client_b.post(
                f"/api/v1/dms/{dm_id}/acks",
                headers=bob["headers"],
                json={"device_id": bob["device_id"], "message_ids": [str(msg_id)]},
            )
            assert r_bob_ack.status_code == 200, r_bob_ack.text
            assert r_bob_ack.json()["purged_message_ids"] == [str(msg_id)]

            with SyncSession(bind=db_b.engine) as s:
                assert s.get(Message, msg_id) is None
                ack_outbox = (
                    s.execute(
                        select(FederationDmOutbox).where(
                            FederationDmOutbox.endpoint_path == "/api/v1/federation/dm/ack"
                        )
                    )
                    .scalars()
                    .first()
                )
                assert ack_outbox is not None
                ack_body_dict = dict(ack_outbox.payload_json)
                assert ack_body_dict["dm_id"] == str(dm_id)
                assert ack_body_dict["message_ids"] == [str(msg_id)]

            # Mismatched dm_id on S2S ACK rejected (403).
            spoof_ack = dict(ack_body_dict)
            spoof_ack["dm_id"] = str(uuid4())
            spoof_bytes = json.dumps(spoof_ack).encode("utf-8")
            spoof_hdrs = _sign_s2s(
                app_b,
                "ember.example",
                "hearth.example",
                "/api/v1/federation/dm/ack",
                spoof_bytes,
            )
            assert (
                client_a.post(
                    "/api/v1/federation/dm/ack",
                    content=spoof_bytes,
                    headers=spoof_hdrs,
                ).status_code
                == 403
            )

            # Deliver valid signed S2S ACK to hearth.example -> clears remote_ack_pending & purges!
            ack_bytes = json.dumps(ack_body_dict).encode("utf-8")
            ack_hdrs = _sign_s2s(
                app_b,
                "ember.example",
                "hearth.example",
                "/api/v1/federation/dm/ack",
                ack_bytes,
            )
            ws_a.events.clear()
            r_s2s_ack = client_a.post(
                "/api/v1/federation/dm/ack",
                content=ack_bytes,
                headers=ack_hdrs,
            )
            assert r_s2s_ack.status_code == 200, r_s2s_ack.text
            assert r_s2s_ack.json()["purged_message_ids"] == [str(msg_id)]
            with SyncSession(bind=db_a.engine) as s:
                assert s.get(Message, msg_id) is None
            assert any(
                evt == "dm_server_purged" and str(msg_id) in p["message_ids"]
                for cid, _m, evt, p in ws_a.events
                if cid == dm_id
            )
    finally:
        db_a.dispose()
        db_b.dispose()


def test_keeper_snapshot_excludes_queue_and_repitch_deniability(tmp_path: Path) -> None:
    src_db = _SqliteTestDb(tmp_path / "src.db")
    dst_db = _SqliteTestDb(tmp_path / "dst.db")
    src_cfg = _make_settings(tmp_path, domain="hearth.example", uploads_subdir="uploads_src")
    dst_cfg = _make_settings(tmp_path, domain="ember.example", uploads_subdir="uploads_dst")
    src_app = create_app(
        settings=src_cfg,
        session_factory=src_db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    dst_app = create_app(
        settings=dst_cfg,
        session_factory=dst_db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(src_app) as src_client, TestClient(dst_app) as dst_client:
            alice = _register(src_client, src_db, "alice", role="owner")
            bob = _register(src_client, src_db, "bob")

            with SyncSession(bind=src_db.engine) as s:
                s.add(
                    HearthKeeper(
                        user_id=UUID(alice["user_id"]),
                        device_id=UUID(alice["device_id"]),
                        quota_bytes=2 * 1024 * 1024 * 1024,
                    )
                )
                s.commit()

            # Archived deniable 1:1 DM (should be snapshotted with sender_sig=None).
            arch_dm_id = _create_1on1_dm(src_client, src_db, alice, bob)
            r_arch = src_client.post(
                f"/api/v1/channels/{arch_dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(device_id=alice["device_id"]),
            )
            assert r_arch.status_code == 201
            arch_msg_id = r_arch.json()["id"]

            # Separate delete_on_delivery DM with attachment (MUST be excluded).
            carol = _register(src_client, src_db, "carol")
            dod_dm_id = _create_1on1_dm(src_client, src_db, alice, carol)
            assert (
                src_client.put(
                    f"/api/v1/dms/{dod_dm_id}/retention",
                    headers=alice["headers"],
                    json={"retention_mode": "delete_on_delivery"},
                ).status_code
                == 200
            )
            dod_att_id, _dod_blob, _ = _seed_attachment_with_blob(
                src_db,
                src_cfg.uploads_dir,
                channel_id=UUID(dod_dm_id),
                uploader_id=UUID(alice["user_id"]),
            )
            r_dod = src_client.post(
                f"/api/v1/channels/{dod_dm_id}/messages",
                headers=alice["headers"],
                json=_make_unsigned_msg_payload(
                    device_id=alice["device_id"], attachment_ids=[str(dod_att_id)]
                ),
            )
            assert r_dod.status_code == 201
            dod_msg_id = r_dod.json()["id"]

            # Seed a Poll inside the delete_on_delivery DM (must be excluded from snapshot).
            dod_poll_id = uuid4()
            with SyncSession(bind=src_db.engine) as s:
                s.add(
                    Poll(
                        id=dod_poll_id,
                        message_id=UUID(dod_msg_id),
                        channel_id=UUID(dod_dm_id),
                        epoch=1,
                        question_ciphertext=b"q-ct-0123456789abcdef",
                        question_nonce=os.urandom(12),
                        sender_device_id=UUID(alice["device_id"]),
                        sender_sig=b"s" * 3373,
                        allows_multi_select=False,
                    )
                )
                s.commit()

            # Take snapshot and fetch replication log.
            r_snap = src_client.post("/api/v1/keeper/snapshot", headers=alice["headers"])
            assert r_snap.status_code == 200, r_snap.text
            r_log = src_client.get(
                "/api/v1/keeper/log?since_seq=0&limit=500",
                headers=alice["headers"],
            )
            assert r_log.status_code == 200, r_log.text
            entries = r_log.json()["entries"]

            # Verify archived deniable DM message is present with sender_sig=None.
            arch_entries = [
                e
                for e in entries
                if e["entry_type"] == "message_ciphertext" and e["entity_id"] == arch_msg_id
            ]
            assert len(arch_entries) == 1
            assert arch_entries[0]["payload_json"]["sender_sig"] is None

            # Verify delete_on_delivery message, tombstone, and blob_manifest are EXCLUDED.
            assert not any(
                e["entity_id"] == dod_msg_id
                and e["entry_type"] in ("message_ciphertext", "message_tombstone")
                for e in entries
            )
            assert not any(
                e["entry_type"] == "blob_manifest" and e["entity_id"] == str(dod_att_id)
                for e in entries
            )
            assert not any(
                e["entry_type"] == "poll_ciphertext" and e["entity_id"] == str(dod_poll_id)
                for e in entries
            )

            # Repitch on fresh destination server restores deniable 1:1 DM (sender_sig=None).
            dst_owner = _register(dst_client, dst_db, "newowner", role="owner")
            src_info = src_client.get("/api/v1/info").json()
            r_repitch = dst_client.post(
                "/api/v1/admin/community/repitch",
                headers=dst_owner["headers"],
                json={
                    "source_server_sig_pub": src_info["server_sig_public_key"],
                    "entries": entries,
                    "blobs": {},
                },
            )
            assert r_repitch.status_code == 200, r_repitch.text
            with SyncSession(bind=dst_db.engine) as s:
                restored_msg = s.get(Message, UUID(arch_msg_id))
                assert restored_msg is not None
                assert restored_msg.sender_sig is None

            # Repitch rejects sender_sig=None for non-1:1 channel (fail-closed 422).
            from campfire_server.pqc import (
                compute_replication_entry_hash,
                sign_replication_entry,
            )

            bad_ch_id = str(uuid4())
            bad_msg_id = str(uuid4())
            bad_ch_payload = {
                "id": bad_ch_id,
                "name": "general",
                "type": "text",
                "position": 0,
                "is_private": False,
                "is_archived": False,
                "is_listed": False,
                "federation_access": "local_only",
                "current_key_epoch": 1,
                "max_occupants": 16,
            }
            bad_msg_payload = {
                "message_id": bad_msg_id,
                "channel_id": bad_ch_id,
                "author_id": dst_owner["user_id"],
                "sender_device_id": dst_owner["device_id"],
                "epoch": 1,
                "message_type": "default",
                "nonce": _b64(os.urandom(12)),
                "ciphertext": _b64(b"ct-0123456789abcdef012345"),
                "sender_sig": None,
            }
            zero_hash = "0" * 96
            ch_h = compute_replication_entry_hash(
                zero_hash, 1, "channel_state", bad_ch_id, bad_ch_payload
            )
            msg_h = compute_replication_entry_hash(
                ch_h, 2, "message_ciphertext", bad_msg_id, bad_msg_payload
            )
            src_priv = src_app.state.server_identity.private_key
            bad_entries = [
                {
                    "seq": 1,
                    "entry_type": "channel_state",
                    "entity_id": bad_ch_id,
                    "payload_json": bad_ch_payload,
                    "prev_entry_hash": zero_hash,
                    "entry_hash": ch_h,
                    "server_sig": _b64(sign_replication_entry(src_priv, ch_h)),
                },
                {
                    "seq": 2,
                    "entry_type": "message_ciphertext",
                    "entity_id": bad_msg_id,
                    "payload_json": bad_msg_payload,
                    "prev_entry_hash": ch_h,
                    "entry_hash": msg_h,
                    "server_sig": _b64(sign_replication_entry(src_priv, msg_h)),
                },
            ]
            r_bad_repitch = dst_client.post(
                "/api/v1/admin/community/repitch",
                headers=dst_owner["headers"],
                json={
                    "source_server_sig_pub": src_info["server_sig_public_key"],
                    "entries": bad_entries,
                    "blobs": {},
                },
            )
            assert r_bad_repitch.status_code == 422, r_bad_repitch.text

            # L3: repitch rejects empty string and wrong-length non-null sender_sig (422).
            for invalid_sig in ("", _b64(b"\x01" * 16)):
                dm_bad_ch_id = str(uuid4())
                dm_bad_msg_id = str(uuid4())
                dm_ch_payload = {
                    "id": dm_bad_ch_id,
                    "name": f"private-{dm_bad_ch_id[:8]}",
                    "type": "dm",
                    "position": 0,
                    "is_private": True,
                    "is_archived": False,
                    "is_listed": False,
                    "federation_access": "local_only",
                    "current_key_epoch": 1,
                    "max_occupants": 16,
                    "is_group": False,
                }
                dm_msg_payload = {
                    "message_id": dm_bad_msg_id,
                    "channel_id": dm_bad_ch_id,
                    "author_id": dst_owner["user_id"],
                    "sender_device_id": dst_owner["device_id"],
                    "epoch": 1,
                    "message_type": "default",
                    "nonce": _b64(os.urandom(12)),
                    "ciphertext": _b64(b"ct-0123456789abcdef012345"),
                    "sender_sig": invalid_sig,
                }
                dm_ch_h = compute_replication_entry_hash(
                    zero_hash, 1, "channel_state", dm_bad_ch_id, dm_ch_payload
                )
                dm_msg_h = compute_replication_entry_hash(
                    dm_ch_h, 2, "message_ciphertext", dm_bad_msg_id, dm_msg_payload
                )
                r_bad_sig = dst_client.post(
                    "/api/v1/admin/community/repitch",
                    headers=dst_owner["headers"],
                    json={
                        "source_server_sig_pub": src_info["server_sig_public_key"],
                        "entries": [
                            {
                                "seq": 1,
                                "entry_type": "channel_state",
                                "entity_id": dm_bad_ch_id,
                                "payload_json": dm_ch_payload,
                                "prev_entry_hash": zero_hash,
                                "entry_hash": dm_ch_h,
                                "server_sig": _b64(sign_replication_entry(src_priv, dm_ch_h)),
                            },
                            {
                                "seq": 2,
                                "entry_type": "message_ciphertext",
                                "entity_id": dm_bad_msg_id,
                                "payload_json": dm_msg_payload,
                                "prev_entry_hash": dm_ch_h,
                                "entry_hash": dm_msg_h,
                                "server_sig": _b64(sign_replication_entry(src_priv, dm_msg_h)),
                            },
                        ],
                        "blobs": {},
                    },
                )
                assert r_bad_sig.status_code == 422, r_bad_sig.text
    finally:
        src_db.dispose()
        dst_db.dispose()

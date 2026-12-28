"""Phase 14.5 Wave 14.5.1 tests: PQ-Megolm ratchet headers, PQXDH/SPQR prekeys & TTL reaper."""

from __future__ import annotations

import asyncio
import base64
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.base import Base
from campfire_server.db.models import (
    Attachment,
    Channel,
    ChannelKeyEpoch,
    FederatedPeer,
    Friendship,
    Invite,
    Message,
    ServerSettings,
    User,
)
from campfire_server.federation.crypto import sign_s2s_request
from campfire_server.main import create_app, reap_expired_messages
from campfire_server.pqc import (
    MLKEM768_PUB_LEN,
    MSG_RATCHET_AAD_PREFIX,
    MSG_RATCHET_STEP_INFO,
    MSG_SIG_DOMAIN,
    PQXDH_SALT,
    PREKEY_SIG_DOMAIN,
    SENDER_CHAIN_INIT_PREFIX,
    SPQR_CHAIN_STEP_INFO,
    SPQR_DH_RATCHET_INFO,
    SPQR_PQ_RATCHET_INFO,
    X25519_PUB_LEN,
    build_message_aad,
    build_prekey_sig_payload,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    sig_verify,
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


class _RecordingWsHub:
    """Minimal AppWsHub spy capturing broadcast_channel events."""

    def __init__(self) -> None:
        self.events: list[tuple[UUID, list[UUID] | None, str, dict[str, Any]]] = []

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
        _user_id: UUID,
        _event_type: str,
        _payload: dict[str, Any],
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


def _make_settings(tmp_path: Path, *, domain: str = "hearth.example") -> Settings:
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
        uploads_dir=tmp_path / "uploads",
        server_key_path=None,
        federation_allowlist=f"{domain},ember.example",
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
        "ik": ik,
        "dk": dk,
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _make_spk_payload(
    device_id: str,
    ik_priv: bytes,
    *,
    signed_prekey_id: int = 1,
    opk_ids: list[int] | None = None,
) -> dict[str, Any]:
    spk_kem = kem_keygen()
    spk_x25519 = spk_kem.public_key[:X25519_PUB_LEN]
    spk_mlkem = spk_kem.public_key[X25519_PUB_LEN : X25519_PUB_LEN + MLKEM768_PUB_LEN]
    sig_payload = build_prekey_sig_payload(device_id, signed_prekey_id, spk_x25519, spk_mlkem)
    spk_sig = sig_sign(ik_priv, sig_payload, domain_prefix=PREKEY_SIG_DOMAIN)
    opks = []
    for opk_id in opk_ids or []:
        ok = kem_keygen()
        opks.append(
            {
                "opk_id": opk_id,
                "opk_x25519_pub_b64": _b64(ok.public_key[:X25519_PUB_LEN]),
                "opk_mlkem_pub_b64": _b64(
                    ok.public_key[X25519_PUB_LEN : X25519_PUB_LEN + MLKEM768_PUB_LEN]
                ),
            }
        )
    return {
        "device_id": device_id,
        "signed_prekey_id": signed_prekey_id,
        "spk_x25519_pub_b64": _b64(spk_x25519),
        "spk_mlkem_pub_b64": _b64(spk_mlkem),
        "spk_sig_b64": _b64(spk_sig),
        "one_time_prekeys": opks,
    }


def _sign_message(
    user: dict[str, Any],
    channel_id: str,
    msg_id: str,
    epoch: int,
    ciphertext: bytes,
    nonce: bytes,
    *,
    reply_to_id: str | None = None,
) -> str:
    aad = build_message_aad(channel_id, msg_id, user["user_id"], epoch, reply_to_id)
    sig = sig_sign(
        user["ik"].private_key,
        aad + b"|" + nonce + ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return _b64(sig)


def _seed_channel(db: _SqliteTestDb, owner_device_id: str, name: str = "general") -> UUID:
    ch_id = uuid4()
    with SyncSession(bind=db.engine) as s:
        s.add(Channel(id=ch_id, name=name, type="text", is_private=False, current_key_epoch=1))
        s.add(
            ChannelKeyEpoch(
                channel_id=ch_id,
                epoch=1,
                created_by_device_id=UUID(owner_device_id),
                rotation_reason="initial",
            )
        )
        s.commit()
    return ch_id


def test_alembic_0026_single_head_upgrade_downgrade(tmp_path: Path) -> None:
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    db_file = tmp_path / "mig145.sqlite"
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    script = ScriptDirectory.from_config(alembic_cfg)
    assert script.get_heads() == ["0026_phase145_ratchet_prekeys_ttl"]

    command.upgrade(alembic_cfg, "head")
    eng = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(eng)
        tables = set(insp.get_table_names())
        assert "user_prekey_bundles" in tables
        assert "user_one_time_prekeys" in tables
        msg_cols = {c["name"] for c in insp.get_columns("messages")}
        assert {"chain_index", "ratchet_header_json", "expires_at"} <= msg_cols
        msg_idx = {ix["name"] for ix in insp.get_indexes("messages")}
        assert "ix_messages_expires_at" in msg_idx
        ch_cols = {c["name"] for c in insp.get_columns("channels")}
        assert "disappearing_ttl_seconds" in ch_cols
        dm_cols = {c["name"] for c in insp.get_columns("dm_threads")}
        assert "disappearing_ttl_seconds" in dm_cols
    finally:
        eng.dispose()

    command.downgrade(alembic_cfg, "0025_phase14_portals_reachability")
    eng = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(eng)
        tables = set(insp.get_table_names())
        assert "user_prekey_bundles" not in tables
        assert "user_one_time_prekeys" not in tables
        msg_cols = {c["name"] for c in insp.get_columns("messages")}
        assert "chain_index" not in msg_cols
        assert "ratchet_header_json" not in msg_cols
        assert "expires_at" not in msg_cols
        ch_cols = {c["name"] for c in insp.get_columns("channels")}
        assert "disappearing_ttl_seconds" not in ch_cols
        dm_cols = {c["name"] for c in insp.get_columns("dm_threads")}
        assert "disappearing_ttl_seconds" not in dm_cols
    finally:
        eng.dispose()

    command.upgrade(alembic_cfg, "head")


def test_pqc_phase145_domains_and_prekey_sig_payload() -> None:
    assert SENDER_CHAIN_INIT_PREFIX == b"campfire-sender-chain-v1|"
    assert MSG_RATCHET_STEP_INFO == b"campfire-msg-ratchet-v1"
    assert MSG_RATCHET_AAD_PREFIX == b"campfire-msg-ratchet-aad-v1|"
    assert PREKEY_SIG_DOMAIN == b"campfire-prekey-sig-v1|"
    assert PQXDH_SALT == b"campfire-pqxdh-v1"
    assert SPQR_DH_RATCHET_INFO == b"campfire-dm-dh-ratchet-v1"
    assert SPQR_PQ_RATCHET_INFO == b"campfire-dm-pq-ratchet-v1"
    assert SPQR_CHAIN_STEP_INFO == b"campfire-dm-chain-v1"

    ik = sig_keygen()
    kem = kem_keygen()
    x_pub = kem.public_key[:X25519_PUB_LEN]
    ml_pub = kem.public_key[X25519_PUB_LEN : X25519_PUB_LEN + MLKEM768_PUB_LEN]
    dev_id = str(uuid4()).upper()
    payload = build_prekey_sig_payload(dev_id, 7, x_pub, ml_pub)
    assert payload == f"{dev_id.lower()}|7|".encode() + x_pub + ml_pub
    sig = sig_sign(ik.private_key, payload, domain_prefix=PREKEY_SIG_DOMAIN)
    assert sig_verify(ik.public_key, payload, sig, domain_prefix=PREKEY_SIG_DOMAIN)
    assert not sig_verify(ik.public_key, payload, sig, domain_prefix=MSG_SIG_DOMAIN)


def test_capabilities_prekeys_atomic_opk_blocks_and_s2s(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "app.sqlite")
    ws_hub = _RecordingWsHub()
    app = create_app(
        _make_settings(tmp_path),
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_hub,  # type: ignore[arg-type]
    )
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info")
            assert info.status_code == 200
            caps = set(info.json()["capabilities"])
            assert {"pq_megolm_ratchet", "pqxdh_spqr_dm", "disappearing_messages"} <= caps

            alice = _register(client, db, "alice", role="owner")
            bob = _register(client, db, "bob", role="member")
            eve = _register(client, db, "eve", role="member")

            # Empty count initially.
            c0 = client.get("/api/v1/keys/prekeys/me/count", headers=alice["headers"])
            assert c0.status_code == 200
            assert c0.json() == {
                "device_id": alice["device_id"],
                "opk_remaining": 0,
                "has_signed_prekey": False,
            }

            # Cannot upload for another device.
            cross_dev = _make_spk_payload(bob["device_id"], bob["ik"].private_key, opk_ids=[1])
            r_cross = client.post(
                "/api/v1/keys/prekeys",
                json=cross_dev,
                headers=alice["headers"],
            )
            assert r_cross.status_code == 403

            # Tampered signature rejected.
            bad_spk = _make_spk_payload(alice["device_id"], alice["ik"].private_key, opk_ids=[1])
            raw_sig = bytearray(base64.b64decode(bad_spk["spk_sig_b64"]))
            raw_sig[0] ^= 0xFF
            bad_spk["spk_sig_b64"] = _b64(bytes(raw_sig))
            r_bad = client.post(
                "/api/v1/keys/prekeys",
                json=bad_spk,
                headers=alice["headers"],
            )
            assert r_bad.status_code == 400

            # Valid upload with 2 OPKs.
            good_spk = _make_spk_payload(
                alice["device_id"],
                alice["ik"].private_key,
                signed_prekey_id=1,
                opk_ids=[10, 20],
            )
            r_ok = client.post(
                "/api/v1/keys/prekeys",
                json=good_spk,
                headers=alice["headers"],
            )
            assert r_ok.status_code == 200, r_ok.text
            assert r_ok.json() == {
                "device_id": alice["device_id"],
                "signed_prekey_id": 1,
                "opk_added": 2,
                "opk_remaining": 2,
            }

            # Duplicate opk_id skipped safely.
            dup_spk = _make_spk_payload(
                alice["device_id"],
                alice["ik"].private_key,
                signed_prekey_id=2,
                opk_ids=[20, 30],
            )
            r_dup = client.post(
                "/api/v1/keys/prekeys",
                json=dup_spk,
                headers=alice["headers"],
            )
            assert r_dup.status_code == 200, r_dup.text
            assert r_dup.json()["signed_prekey_id"] == 2
            assert r_dup.json()["opk_added"] == 1
            assert r_dup.json()["opk_remaining"] == 3

            # me/count reflects update.
            c1 = client.get("/api/v1/keys/prekeys/me/count", headers=alice["headers"])
            assert c1.status_code == 200
            assert c1.json() == {
                "device_id": alice["device_id"],
                "opk_remaining": 3,
                "has_signed_prekey": True,
            }

            # 1st claim consumes OPK #10.
            claim1 = client.get(
                f"/api/v1/keys/prekeys/{alice['user_id']}",
                headers=bob["headers"],
            )
            assert claim1.status_code == 200, claim1.text
            b1 = claim1.json()["bundles"]
            assert len(b1) == 1
            assert b1[0]["signed_prekey_id"] == 2
            assert b1[0]["one_time_prekey"]["opk_id"] == 10

            # 2nd claim consumes OPK #20.
            claim2 = client.get(
                f"/api/v1/keys/prekeys/{alice['user_id']}",
                headers=bob["headers"],
            )
            assert claim2.status_code == 200
            assert claim2.json()["bundles"][0]["one_time_prekey"]["opk_id"] == 20

            # Blocked user is excluded (403).
            with SyncSession(bind=db.engine) as s:
                s.add(
                    Friendship(
                        id=uuid4(),
                        user_id=UUID(alice["user_id"]),
                        peer_user_id=UUID(eve["user_id"]),
                        peer_handle="eve@hearth.example",
                        peer_domain="hearth.example",
                        status="blocked",
                    )
                )
                s.commit()
            r_blk = client.get(
                f"/api/v1/keys/prekeys/{alice['user_id']}",
                headers=eve["headers"],
            )
            assert r_blk.status_code == 403

            # S2S prekey lookup consumes OPK #30.
            peer_kp = sig_keygen()
            peer_fp = sig_fingerprint_sha384(peer_kp.public_key).hex().lower()
            with SyncSession(bind=db.engine) as s:
                s.add(
                    FederatedPeer(
                        domain="ember.example",
                        base_url="http://ember.example",
                        community_name="Ember",
                        server_sig_public_key=peer_kp.public_key,
                        fingerprint_sha384=peer_fp,
                        status="peered",
                        allow_campfires=True,
                        allow_text_channels=True,
                        allow_stream_broadcast=False,
                        max_concurrent_guests=4,
                        verified_at=datetime.now(UTC),
                    )
                )
                s.commit()
            s2s_path = "/api/v1/federation/users/alice@hearth.example/prekeys"
            s2s_headers = asyncio.run(
                sign_s2s_request(
                    origin_domain="ember.example",
                    target_domain="hearth.example",
                    server_sig_fp_hex=peer_fp,
                    server_sig_priv=peer_kp.private_key,
                    method="GET",
                    path_with_query=s2s_path,
                    raw_body=b"",
                )
            )
            r_s2s = client.get(s2s_path, headers=s2s_headers)
            assert r_s2s.status_code == 200, r_s2s.text
            assert r_s2s.json()["bundles"][0]["one_time_prekey"]["opk_id"] == 30

            # Next claim receives one_time_prekey == None.
            claim4 = client.get(
                f"/api/v1/keys/prekeys/{alice['user_id']}",
                headers=bob["headers"],
            )
            assert claim4.status_code == 200
            assert claim4.json()["bundles"][0]["one_time_prekey"] is None

            # S2S blocked when dm_federation_policy == local_only.
            with SyncSession(bind=db.engine) as s:
                cfg_row = s.get(ServerSettings, 1)
                assert cfg_row is not None
                cfg_row.dm_federation_policy = "local_only"
                s.commit()
            s2s_headers_2 = asyncio.run(
                sign_s2s_request(
                    origin_domain="ember.example",
                    target_domain="hearth.example",
                    server_sig_fp_hex=peer_fp,
                    server_sig_priv=peer_kp.private_key,
                    method="GET",
                    path_with_query=s2s_path,
                    raw_body=b"",
                )
            )
            r_s2s_denied = client.get(s2s_path, headers=s2s_headers_2)
            assert r_s2s_denied.status_code == 403
    finally:
        db.dispose()


def test_retention_ratchet_headers_and_reaper(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "app.sqlite")
    ws_hub = _RecordingWsHub()
    settings = _make_settings(tmp_path)
    app = create_app(
        settings,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_hub,  # type: ignore[arg-type]
    )
    try:
        with TestClient(app) as client:
            alice = _register(client, db, "alice", role="owner")
            bob = _register(client, db, "bob", role="member")
            ch_id = _seed_channel(db, alice["device_id"])

            # Create a 1:1 DM between alice and bob.
            dm_resp = client.post(
                "/api/v1/dms",
                json={"peer_user_id": bob["user_id"]},
                headers=alice["headers"],
            )
            assert dm_resp.status_code in (200, 201), dm_resp.text
            dm_id = dm_resp.json()["dm_id"]

            # TTL bounds validation (299 & 2592001 rejected 422).
            assert (
                client.put(
                    f"/api/v1/channels/{ch_id}/retention",
                    json={"disappearing_ttl_seconds": 299},
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            assert (
                client.put(
                    f"/api/v1/channels/{ch_id}/retention",
                    json={"disappearing_ttl_seconds": 2_592_001},
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            # Non-staff cannot update channel retention.
            assert (
                client.put(
                    f"/api/v1/channels/{ch_id}/retention",
                    json={"disappearing_ttl_seconds": 300},
                    headers=bob["headers"],
                ).status_code
                == 403
            )
            # Valid channel retention update emits WS retention_updated.
            r_ch_ttl = client.put(
                f"/api/v1/channels/{ch_id}/retention",
                json={"disappearing_ttl_seconds": 300},
                headers=alice["headers"],
            )
            assert r_ch_ttl.status_code == 200, r_ch_ttl.text
            assert r_ch_ttl.json()["disappearing_ttl_seconds"] == 300
            assert any(
                evt == "retention_updated"
                and payload["channel_id"] == str(ch_id)
                and payload["disappearing_ttl_seconds"] == 300
                and payload["actor_user_id"] == alice["user_id"]
                for _cid, _mids, evt, payload in ws_hub.events
            )

            # DM retention update by participant works; staff channel endpoint rejects DM.
            assert (
                client.put(
                    f"/api/v1/channels/{dm_id}/retention",
                    json={"disappearing_ttl_seconds": 300},
                    headers=alice["headers"],
                ).status_code
                == 400
            )
            r_dm_ttl = client.put(
                f"/api/v1/dms/{dm_id}/retention",
                json={"disappearing_ttl_seconds": 600},
                headers=bob["headers"],
            )
            assert r_dm_ttl.status_code == 200, r_dm_ttl.text
            assert r_dm_ttl.json()["disappearing_ttl_seconds"] == 600

            # Upload an encrypted attachment blob for the disappearing message.
            att_id = str(uuid4())
            r_att = client.post(
                f"/api/v1/channels/{ch_id}/attachments?attachment_id={att_id}",
                content=b"encrypted-blob-bytes",
                headers={**alice["headers"], "Content-Type": "application/octet-stream"},
            )
            assert r_att.status_code == 201, r_att.text
            blob_path = settings.uploads_dir / f"{att_id}.enc"
            assert blob_path.is_file()

            # Message with ratchet_header > 4096 B rejected 422.
            big_msg_id = str(uuid4())
            nonce = os.urandom(12)
            ct = os.urandom(32)
            r_big = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                json={
                    "id": big_msg_id,
                    "sender_device_id": alice["device_id"],
                    "epoch": 1,
                    "nonce": _b64(nonce),
                    "ciphertext": _b64(ct),
                    "sender_sig": _sign_message(alice, str(ch_id), big_msg_id, 1, ct, nonce),
                    "chain_index": 0,
                    "ratchet_header": {"pad": "x" * 4100},
                },
                headers=alice["headers"],
            )
            assert r_big.status_code == 422

            # Valid message with chain_index, ratchet_header & attachment sets expires_at.
            exp_msg_id = str(uuid4())
            ratchet_hdr = {"sender_chain_id": "sc-1", "iter": 3}
            ws_hub.events.clear()
            r_msg = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                json={
                    "id": exp_msg_id,
                    "sender_device_id": alice["device_id"],
                    "epoch": 1,
                    "nonce": _b64(nonce),
                    "ciphertext": _b64(ct),
                    "sender_sig": _sign_message(alice, str(ch_id), exp_msg_id, 1, ct, nonce),
                    "attachment_ids": [att_id],
                    "chain_index": 3,
                    "ratchet_header": ratchet_hdr,
                },
                headers=alice["headers"],
            )
            assert r_msg.status_code == 201, r_msg.text
            mbody = r_msg.json()
            assert mbody["chain_index"] == 3
            assert mbody["ratchet_header"] == ratchet_hdr
            assert mbody["expires_at"] is not None
            created_dt = datetime.fromisoformat(mbody["created_at"])
            expires_dt = datetime.fromisoformat(mbody["expires_at"])
            assert round((expires_dt - created_dt).total_seconds()) == 300
            assert any(
                evt == "message_created"
                and payload.get("chain_index") == 3
                and payload.get("ratchet_header") == ratchet_hdr
                and payload.get("expires_at") is not None
                for _cid, _mids, evt, payload in ws_hub.events
            )

            # Disable retention and send an unexpired message.
            r_off = client.put(
                f"/api/v1/channels/{ch_id}/retention",
                json={"disappearing_ttl_seconds": None},
                headers=alice["headers"],
            )
            assert r_off.status_code == 200
            assert r_off.json()["disappearing_ttl_seconds"] is None

            keep_msg_id = str(uuid4())
            r_keep = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                json={
                    "id": keep_msg_id,
                    "sender_device_id": alice["device_id"],
                    "epoch": 1,
                    "nonce": _b64(nonce),
                    "ciphertext": _b64(ct),
                    "sender_sig": _sign_message(alice, str(ch_id), keep_msg_id, 1, ct, nonce),
                },
                headers=alice["headers"],
            )
            assert r_keep.status_code == 201
            assert r_keep.json()["expires_at"] is None

            # Backdate exp_msg_id so reaper treats it as expired.
            with SyncSession(bind=db.engine) as s:
                m_row = s.get(Message, UUID(exp_msg_id))
                assert m_row is not None
                m_row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
                s.commit()

            ws_hub.events.clear()
            reap_res = asyncio.run(reap_expired_messages(app.state, db.session_factory))
            assert reap_res["messages_expired"] == 1
            assert reap_res["channels_affected"] == 1
            assert reap_res["blobs_unlinked"] == 1

            # Expired message and attachment are hard-deleted; blob unlinked; keep message intact.
            assert not blob_path.exists()
            with SyncSession(bind=db.engine) as s:
                assert s.get(Message, UUID(exp_msg_id)) is None
                assert s.get(Attachment, UUID(att_id)) is None
                assert s.get(Message, UUID(keep_msg_id)) is not None

            assert any(
                evt == "messages_expired"
                and payload["channel_id"] == str(ch_id)
                and payload["message_ids"] == [exp_msg_id]
                for _cid, _mids, evt, payload in ws_hub.events
            )
    finally:
        db.dispose()

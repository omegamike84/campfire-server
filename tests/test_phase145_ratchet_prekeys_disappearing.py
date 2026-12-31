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
from campfire_server.federation.crypto import make_federated_dm_id, sign_s2s_request
from campfire_server.main import create_app, reap_expired_messages
from campfire_server.pqc import (
    MLKEM768_PUB_LEN,
    MSG_EDIT_SIG_DOMAIN,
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
    build_message_edit_aad,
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
    assert script.get_heads() == ["0032_phase22_privacy_and_constellation"]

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

            # Signed prekey id / opk id > INT32 max rejected 422.
            overflow_spk = _make_spk_payload(
                alice["device_id"],
                alice["ik"].private_key,
                signed_prekey_id=2_147_483_648,
            )
            assert (
                client.post(
                    "/api/v1/keys/prekeys",
                    json=overflow_spk,
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            overflow_opk = _make_spk_payload(
                alice["device_id"],
                alice["ik"].private_key,
                signed_prekey_id=1,
                opk_ids=[1],
            )
            overflow_opk["one_time_prekeys"][0]["opk_id"] = 2_147_483_648
            assert (
                client.post(
                    "/api/v1/keys/prekeys",
                    json=overflow_opk,
                    headers=alice["headers"],
                ).status_code
                == 422
            )

            # All-zero X25519 public key rejected 422 (SPK and OPK).
            zero_spk = _make_spk_payload(alice["device_id"], alice["ik"].private_key)
            zero_spk["spk_x25519_pub_b64"] = _b64(b"\x00" * X25519_PUB_LEN)
            assert (
                client.post(
                    "/api/v1/keys/prekeys",
                    json=zero_spk,
                    headers=alice["headers"],
                ).status_code
                == 422
            )
            zero_opk = _make_spk_payload(
                alice["device_id"],
                alice["ik"].private_key,
                signed_prekey_id=1,
                opk_ids=[1],
            )
            zero_opk["one_time_prekeys"][0]["opk_x25519_pub_b64"] = _b64(b"\x00" * X25519_PUB_LEN)
            assert (
                client.post(
                    "/api/v1/keys/prekeys",
                    json=zero_opk,
                    headers=alice["headers"],
                ).status_code
                == 422
            )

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

            # Guest and bot callers are rejected (403) on claim_user_prekeys.
            guest_user = _register(client, db, "guest1", role="guest")
            bot_user = _register(client, db, "bot1", role="member")
            with SyncSession(bind=db.engine) as s:
                bu = s.get(User, UUID(bot_user["user_id"]))
                assert bu is not None
                bu.is_bot = True
                s.commit()
            assert (
                client.get(
                    f"/api/v1/keys/prekeys/{alice['user_id']}",
                    headers=guest_user["headers"],
                ).status_code
                == 403
            )
            assert (
                client.get(
                    f"/api/v1/keys/prekeys/{alice['user_id']}",
                    headers=bot_user["headers"],
                ).status_code
                == 403
            )

            # S2S prekey lookup requires requester query param.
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
            s2s_base_path = "/api/v1/federation/users/alice@hearth.example/prekeys"
            s2s_missing_req_headers = asyncio.run(
                sign_s2s_request(
                    origin_domain="ember.example",
                    target_domain="hearth.example",
                    server_sig_fp_hex=peer_fp,
                    server_sig_priv=peer_kp.private_key,
                    method="GET",
                    path_with_query=s2s_base_path,
                    raw_body=b"",
                )
            )
            r_s2s_missing = client.get(s2s_base_path, headers=s2s_missing_req_headers)
            assert r_s2s_missing.status_code in (400, 403), r_s2s_missing.text

            # S2S prekey lookup with requester consumes OPK #30.
            s2s_path = f"{s2s_base_path}?requester=remote@ember.example"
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

            # Channel GET & LIST return disappearing_ttl_seconds.
            ch_get = client.get(f"/api/v1/channels/{ch_id}", headers=alice["headers"])
            assert ch_get.status_code == 200
            assert ch_get.json()["disappearing_ttl_seconds"] == 300
            ch_list = client.get("/api/v1/channels", headers=alice["headers"])
            assert ch_list.status_code == 200
            ch_entry = next(c for c in ch_list.json() if c["id"] == str(ch_id))
            assert ch_entry["disappearing_ttl_seconds"] == 300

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

            # DM LIST returns disappearing_ttl_seconds.
            dm_list = client.get("/api/v1/dms", headers=alice["headers"])
            assert dm_list.status_code == 200
            dm_entry = next(d for d in dm_list.json() if d["dm_id"] == dm_id)
            assert dm_entry["disappearing_ttl_seconds"] == 600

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

            # Message with ratchet_header ~5.5 KiB (pqxdh_init) accepted; > 8192 B rejected 422.
            pqxdh_msg_id = str(uuid4())
            p_nonce = os.urandom(12)
            p_ct = os.urandom(32)
            r_pqxdh = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                json={
                    "id": pqxdh_msg_id,
                    "sender_device_id": alice["device_id"],
                    "epoch": 1,
                    "nonce": _b64(p_nonce),
                    "ciphertext": _b64(p_ct),
                    "sender_sig": _sign_message(alice, str(ch_id), pqxdh_msg_id, 1, p_ct, p_nonce),
                    "chain_index": 0,
                    "ratchet_header": {"pqxdh_init": {"pad": "x" * 5500}},
                },
                headers=alice["headers"],
            )
            assert r_pqxdh.status_code == 201, r_pqxdh.text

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
                    "ratchet_header": {"pad": "x" * 8200},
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

            # Backdate exp_msg_id so it is expired-but-unreaped.
            with SyncSession(bind=db.engine) as s:
                m_row = s.get(Message, UUID(exp_msg_id))
                assert m_row is not None
                m_row.expires_at = datetime.now(UTC) - timedelta(seconds=5)
                s.commit()

            # Editing an expired-but-unreaped message is rejected (404).
            edit_nonce = os.urandom(12)
            edit_ct = os.urandom(32)
            edit_aad = build_message_edit_aad(str(ch_id), exp_msg_id, alice["user_id"], 1)
            edit_sig = sig_sign(
                alice["ik"].private_key,
                edit_aad + b"|" + edit_nonce + edit_ct,
                domain_prefix=MSG_EDIT_SIG_DOMAIN,
            )
            r_edit_exp = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{exp_msg_id}",
                json={
                    "sender_device_id": alice["device_id"],
                    "epoch": 1,
                    "nonce": _b64(edit_nonce),
                    "ciphertext": _b64(edit_ct),
                    "sender_sig": _b64(edit_sig),
                },
                headers=alice["headers"],
            )
            assert r_edit_exp.status_code == 404, r_edit_exp.text

            ws_hub.events.clear()
            reap_res = asyncio.run(reap_expired_messages(app.state, db.session_factory))
            assert reap_res["messages_expired"] == 1
            assert reap_res["channels_affected"] == 1
            assert reap_res["blobs_unlinked"] == 1

            # Expired message with missing blob on disk does not inflate blobs_unlinked.
            ghost_msg_id = uuid4()
            ghost_att_id = uuid4()
            with SyncSession(bind=db.engine) as s:
                s.add(
                    Message(
                        id=ghost_msg_id,
                        channel_id=ch_id,
                        author_id=UUID(alice["user_id"]),
                        sender_device_id=UUID(alice["device_id"]),
                        epoch=1,
                        message_type="default",
                        nonce=os.urandom(12),
                        ciphertext=os.urandom(32),
                        sender_sig=os.urandom(64),
                        expires_at=datetime.now(UTC) - timedelta(seconds=5),
                    )
                )
                s.flush()
                s.add(
                    Attachment(
                        id=ghost_att_id,
                        message_id=ghost_msg_id,
                        channel_id=ch_id,
                        uploader_id=UUID(alice["user_id"]),
                        storage_uuid_path=f"{ghost_att_id}.enc",
                        ciphertext_byte_size=123,
                    )
                )
                s.commit()
            reap_res_2 = asyncio.run(reap_expired_messages(app.state, db.session_factory))
            assert reap_res_2["messages_expired"] == 1
            assert reap_res_2["blobs_unlinked"] == 0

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


def test_federated_dm_deliver_persists_ratchet_and_ttl(tmp_path: Path) -> None:
    import json as _json

    db = _SqliteTestDb(tmp_path / "fed_dm.sqlite")
    ws_hub = _RecordingWsHub()
    app = create_app(
        _make_settings(tmp_path),
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_hub,  # type: ignore[arg-type]
    )
    try:
        with TestClient(app) as client:
            alice = _register(client, db, "alice", role="owner")

            # Seed peered origin server + accepted friendship with remote@ember.example.
            peer_kp = sig_keygen()
            peer_fp = sig_fingerprint_sha384(peer_kp.public_key).hex().lower()
            remote_uid = uuid4()
            remote_dev_id = uuid4()
            remote_ik = sig_keygen()
            remote_dk = kem_keygen()
            remote_self_sig = sig_sign(
                remote_ik.private_key,
                build_device_self_sig_message(
                    str(remote_dev_id), remote_ik.public_key, remote_dk.public_key
                ),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            remote_fp = sig_fingerprint_sha384(remote_ik.public_key).hex().lower()
            dm_id = make_federated_dm_id("remote@ember.example", "alice@hearth.example")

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
                s.add(
                    Friendship(
                        id=uuid4(),
                        user_id=UUID(alice["user_id"]),
                        peer_user_id=None,
                        peer_handle="remote@ember.example",
                        peer_domain="ember.example",
                        status="accepted",
                    )
                )
                s.commit()

            def _send_fed(body: dict[str, Any]) -> Any:
                raw = _json.dumps(body).encode("utf-8")
                path = "/api/v1/federation/dm/deliver"
                hdrs = asyncio.run(
                    sign_s2s_request(
                        origin_domain="ember.example",
                        target_domain="hearth.example",
                        server_sig_fp_hex=peer_fp,
                        server_sig_priv=peer_kp.private_key,
                        method="POST",
                        path_with_query=path,
                        raw_body=raw,
                    )
                )
                hdrs["Content-Type"] = "application/json"
                return client.post(path, content=raw, headers=hdrs)

            def _base_payload(msg_id: str) -> tuple[dict[str, Any], bytes, bytes]:
                nonce = os.urandom(12)
                ct = os.urandom(32)
                aad = build_message_aad(str(dm_id), msg_id, str(remote_uid), 1, None)
                sig = sig_sign(
                    remote_ik.private_key,
                    aad + b"|" + nonce + ct,
                    domain_prefix=MSG_SIG_DOMAIN,
                )
                return (
                    {
                        "kind": "message",
                        "dm_id": str(dm_id),
                        "id": msg_id,
                        "from_user_id": str(remote_uid),
                        "from_username": "remote",
                        "from_domain": "ember.example",
                        "from_display_name": "Remote",
                        "to_username": "alice",
                        "sender_device_id": str(remote_dev_id),
                        "epoch": 1,
                        "message_type": "default",
                        "nonce": _b64(nonce),
                        "ciphertext": _b64(ct),
                        "sender_sig": _b64(sig),
                        "devices": [
                            {
                                "device_id": str(remote_dev_id),
                                "ik_sig_pub": _b64(remote_ik.public_key),
                                "dk_kem_pub": _b64(remote_dk.public_key),
                                "device_self_sig": _b64(remote_self_sig),
                                "fingerprint_sha384": remote_fp,
                            }
                        ],
                    },
                    nonce,
                    ct,
                )

            # Invalid chain_index & ratchet_header rejected.
            bad_ci, _, _ = _base_payload(str(uuid4()))
            bad_ci["chain_index"] = -1
            assert _send_fed(bad_ci).status_code == 400

            bad_ci_bool, _, _ = _base_payload(str(uuid4()))
            bad_ci_bool["chain_index"] = True
            assert _send_fed(bad_ci_bool).status_code == 400

            bad_rh_type, _, _ = _base_payload(str(uuid4()))
            bad_rh_type["ratchet_header"] = "not-a-dict"
            assert _send_fed(bad_rh_type).status_code == 400

            pqxdh_rh, _, _ = _base_payload(str(uuid4()))
            pqxdh_rh["ratchet_header"] = {"pqxdh_init": {"pad": "x" * 5500}}
            assert _send_fed(pqxdh_rh).status_code == 200

            bad_rh_size, _, _ = _base_payload(str(uuid4()))
            bad_rh_size["ratchet_header"] = {"pad": "x" * 8200}
            assert _send_fed(bad_rh_size).status_code == 422

            # First valid message creates the federated DM thread.
            first_id = str(uuid4())
            first_body, _, _ = _base_payload(first_id)
            r_first = _send_fed(first_body)
            assert r_first.status_code == 200, r_first.text

            # Enable disappearing TTL = 600s on the local DM thread.
            r_ttl = client.put(
                f"/api/v1/dms/{dm_id}/retention",
                json={"disappearing_ttl_seconds": 600},
                headers=alice["headers"],
            )
            assert r_ttl.status_code == 200, r_ttl.text

            # Incoming federated DM carries chain_index & ratchet_header; TTL applied locally.
            msg_id = str(uuid4())
            ratchet_hdr = {"sender_chain_id": "fed-sc-1", "iter": 5}
            fed_body, _, _ = _base_payload(msg_id)
            fed_body["chain_index"] = 5
            fed_body["ratchet_header"] = ratchet_hdr
            ws_hub.user_events.clear()
            r_ok = _send_fed(fed_body)
            assert r_ok.status_code == 200, r_ok.text

            with SyncSession(bind=db.engine) as s:
                stored = s.get(Message, UUID(msg_id))
                assert stored is not None
                assert stored.chain_index == 5
                assert stored.ratchet_header_json is not None
                assert _json.loads(stored.ratchet_header_json) == ratchet_hdr
                assert stored.expires_at is not None
                created = stored.created_at
                expires = stored.expires_at
                if created.tzinfo is None:
                    created = created.replace(tzinfo=UTC)
                if expires.tzinfo is None:
                    expires = expires.replace(tzinfo=UTC)
                assert round((expires - created).total_seconds()) == 600

            assert any(
                uid == UUID(alice["user_id"])
                and evt == "message_created"
                and payload.get("id") == msg_id
                and payload.get("chain_index") == 5
                and payload.get("ratchet_header") == ratchet_hdr
                and payload.get("expires_at") is not None
                for uid, evt, payload in ws_hub.user_events
            )
    finally:
        db.dispose()

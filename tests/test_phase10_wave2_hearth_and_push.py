"""Phase 10 Wave 2 tests: Hearth gathering rituals, E2EE Sparks, and zero-metadata push."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    Channel,
    ChannelMember,
    ChannelReadState,
    Friendship,
    HearthSpark,
    PushSubscription,
    User,
    UserNotificationPreferences,
)
from campfire_server.main import create_app, run_maintenance_sweep
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    SPARK_NOTE_AAD_PREFIX,
    SPARK_SIG_DOMAIN,
    aead_decrypt,
    aead_encrypt,
    build_spark_note_aad,
    derive_object_key,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import LiveKitService, RoomStateManager
from campfire_server.routers.hearth import CampfireLitTracker, evaluate_campfire_lit_trigger
from campfire_server.security import webpush
from campfire_server.security.ssrf import SsrfValidationError
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.security.totp import compute_totp
from campfire_server.ws_hub import AppWsHub

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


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


def _setup_sqlite_engine() -> Engine:
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )

    @event.listens_for(engine, "connect")
    def _fk_on(dbapi_conn, _rec):
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    return engine


def _register_user(
    client: TestClient,
    *,
    username: str,
    invite_code: str | None = None,
    display_name: str | None = None,
    engine: Engine | None = None,
    role: str = "member",
) -> dict[str, Any]:
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    device_id = str(uuid4())
    auth_salt = secrets.token_bytes(ARGON2_SALT_LEN)
    auth_secret = secrets.token_bytes(ARGON2_HASH_LEN)
    recovery_salt = secrets.token_bytes(ARGON2_SALT_LEN)
    recovery_secret = secrets.token_bytes(ARGON2_HASH_LEN)
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(device_id, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    payload: dict[str, Any] = {
        "username": username,
        "display_name": display_name or username.title(),
        "auth_salt": _b64(auth_salt),
        "auth_secret_b64": _b64(auth_secret),
        "recovery_salt": _b64(recovery_salt),
        "recovery_auth_secret_b64": _b64(recovery_secret),
        "device_id": device_id,
        "device_label_ciphertext": _b64(b"enc-device-label"),
        "ik_sig_pub": _b64(sig_kp.public_key),
        "dk_kem_pub": _b64(kem_kp.public_key),
        "device_self_sig": _b64(self_sig),
        "key_backup": {
            "kdf_params_json": DEFAULT_KDF_PARAMS,
            "password_wrapped_vault": _b64(b"pw-vault-" + secrets.token_bytes(32)),
            "recovery_wrapped_vault": _b64(b"rec-vault-" + secrets.token_bytes(32)),
        },
    }
    if invite_code is not None:
        payload["invite_code"] = invite_code
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    if role != "member" and engine is not None:
        with SyncSession(engine) as s:
            u = s.get(User, UUID(body["user"]["id"]))
            assert u is not None
            u.role = role
            s.commit()
    return {
        "user_id": body["user"]["id"],
        "username": username,
        "access_token": body["access_token"],
        "device_id": device_id,
        "sig_kp": sig_kp,
        "kem_kp": kem_kp,
        "auth_secret": auth_secret,
    }


def _enroll_mfa(client: TestClient, access_token: str) -> str:
    enroll = client.post("/api/v1/auth/mfa/enroll", headers=_bearer(access_token))
    assert enroll.status_code == 200, enroll.text
    data = enroll.json()
    secret = data["secret_b32"]
    confirm = client.post(
        "/api/v1/auth/mfa/confirm",
        headers=_bearer(access_token),
        json={
            "pending_enrollment_token": data["pending_enrollment_token"],
            "totp_code": compute_totp(secret, int(time.time()) // 30),
        },
    )
    assert confirm.status_code == 200, confirm.text
    return secret


class _FakeWebSocket:
    def __init__(self) -> None:
        self.sent: list[dict[str, Any]] = []
        self.closed_code: int | None = None

    async def send_text(self, text: str) -> None:
        self.sent.append(json.loads(text))

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed_code = code


class _FakePushTransport(httpx.AsyncBaseTransport):
    def __init__(self, status_by_url: dict[str, int] | None = None) -> None:
        self.requests: list[httpx.Request] = []
        self.status_by_url = status_by_url or {}

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        self.requests.append(request)
        status_code = self.status_by_url.get(str(request.url), 201)
        return httpx.Response(status_code=status_code)


def _make_ua_push_keys() -> tuple[ec.EllipticCurvePrivateKey, str, str]:
    ua_priv = ec.generate_private_key(ec.SECP256R1())
    ua_pub = ua_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    auth_secret = secrets.token_bytes(16)
    return ua_priv, _b64url(ua_pub), _b64url(auth_secret)


def _build_env(tmp_path: Path, monkeypatch: pytest.MonkeyPatch):
    from campfire_server.routers import hearth as hearth_router

    monkeypatch.setattr(
        webpush,
        "validate_push_endpoint",
        lambda url, **_kw: (url.strip(), ("93.184.216.34",)),
    )
    monkeypatch.setattr(
        hearth_router,
        "validate_push_endpoint",
        lambda url, **_kw: (url.strip(), ("93.184.216.34",)),
    )
    engine = _setup_sqlite_engine()
    session_factory = _make_session_factory(engine)
    ws_hub = AppWsHub()
    room_state = RoomStateManager()
    cfg = Settings(
        dev_mode=True,
        secret_key=secrets.token_hex(32),
        home_domain="hearth.example",
        community_name="Secret Hearth Name",
        livekit_api_key="testkey",
        livekit_api_secret="testsecret-0123456789abcdef0123456789",
        livekit_public_url="wss://hearth.example/livekit",
        uploads_dir=tmp_path / "uploads",
        require_invite=False,
    )
    app = create_app(
        cfg,
        session_factory=session_factory,
        livekit_service=LiveKitService(cfg),
        ws_hub=ws_hub,
        room_state=room_state,
    )
    push_transport = _FakePushTransport()
    app.state.push_http_transport = push_transport
    return engine, session_factory, app, ws_hub, room_state, push_transport


# ---------------------------------------------------------------------------
# 1. Alembic migration 0021 upgrade / downgrade
# ---------------------------------------------------------------------------


def test_alembic_0021_upgrade_downgrade(tmp_path: Path) -> None:
    db_path = tmp_path / "mig.sqlite3"
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_path}")

    script = ScriptDirectory.from_config(alembic_cfg)
    assert script.get_heads() == ["0032_phase22_privacy_and_constellation"]

    command.upgrade(alembic_cfg, "head")
    eng = create_engine(f"sqlite:///{db_path}")
    insp = inspect(eng)
    tables = set(insp.get_table_names())
    assert {"hearth_sparks", "push_subscriptions", "user_notification_preferences"} <= tables
    spark_idx = {idx["name"] for idx in insp.get_indexes("hearth_sparks")}
    assert {"ix_hearth_sparks_expires_at", "ix_hearth_sparks_channel_id"} <= spark_idx
    sub_idx = {idx["name"] for idx in insp.get_indexes("push_subscriptions")}
    assert {"ix_push_subscriptions_user_id", "ix_push_subscriptions_user_id_device_id"} <= sub_idx

    command.downgrade(alembic_cfg, "0020_phase10_wave1_seq_unread")
    insp_after = inspect(eng)
    tables_after = set(insp_after.get_table_names())
    assert "hearth_sparks" not in tables_after
    assert "push_subscriptions" not in tables_after
    assert "user_notification_preferences" not in tables_after
    eng.dispose()


# ---------------------------------------------------------------------------
# 2. Crypto helpers, RFC 8291, RFC 8292, SSRF, Quiet Hours
# ---------------------------------------------------------------------------


def test_spark_note_aad_contract() -> None:
    cid = str(uuid4()).upper()
    sid = str(uuid4()).upper()
    uid = str(uuid4()).upper()
    aad = build_spark_note_aad(cid, sid, uid, 3)
    assert aad == (
        SPARK_NOTE_AAD_PREFIX
        + f"{cid.lower()}|{sid.lower()}|{uid.lower()}|3".encode("ascii")
    )
    with pytest.raises(ValueError):
        build_spark_note_aad(cid, sid, uid, 0)
    with pytest.raises(ValueError):
        build_spark_note_aad(f"{cid}|x", sid, uid, 1)
    with pytest.raises(ValueError):
        build_spark_note_aad("", sid, uid, 1)


def test_webpush_rfc8291_roundtrip_and_vapid_rfc8292() -> None:
    ua_priv, p256dh_b64, auth_b64 = _make_ua_push_keys()
    payload = json.dumps(
        {"v": 1, "t": "wakeup", "ts": 1700000000, "n": "0123456789abcdef"},
        separators=(",", ":"),
    ).encode("utf-8")
    body = webpush.encrypt_webpush_aes128gcm(payload, p256dh_b64, auth_b64)
    assert body[16:20] == (4096).to_bytes(4, "big")
    assert body[20] == 65
    assert body[21] == 0x04
    decrypted = webpush.decrypt_webpush_aes128gcm(body, ua_priv, auth_b64)
    assert decrypted == payload

    with pytest.raises(webpush.WebPushError):
        webpush.encrypt_webpush_aes128gcm(payload, _b64url(b"\x04" + b"\x01" * 10), auth_b64)
    with pytest.raises(webpush.WebPushError):
        webpush.encrypt_webpush_aes128gcm(payload, p256dh_b64, _b64url(b"short"))

    # VAPID ES256 verification (IEEE P1363 64-byte r||s)
    vapid_priv = ec.generate_private_key(ec.SECP256R1())
    vapid_pub_b64 = webpush.encode_vapid_public_key_b64url(vapid_priv)
    headers = webpush.build_vapid_headers(
        "https://fcm.googleapis.com:443/fcm/send/abc",
        vapid_priv,
        vapid_pub_b64,
        "mailto:admin@hearth.example",
        ttl=300,
        now_unix=1700000000,
    )
    auth_hdr = headers["Authorization"]
    assert auth_hdr.startswith("vapid t=")
    token_part, key_part = auth_hdr[len("vapid t=") :].split(", k=")
    assert key_part == vapid_pub_b64
    hdr_b64, claims_b64, sig_b64 = token_part.split(".")
    jwt_hdr = json.loads(base64.urlsafe_b64decode(hdr_b64 + "=="))
    jwt_claims = json.loads(base64.urlsafe_b64decode(claims_b64 + "=="))
    assert jwt_hdr == {"typ": "JWT", "alg": "ES256"}
    assert jwt_claims == {
        "aud": "https://fcm.googleapis.com",
        "exp": 1700003600,
        "sub": "mailto:admin@hearth.example",
    }
    raw_sig = base64.urlsafe_b64decode(sig_b64 + "==")
    assert len(raw_sig) == 64
    r = int.from_bytes(raw_sig[:32], "big")
    s = int.from_bytes(raw_sig[32:], "big")
    der_sig = utils.encode_dss_signature(r, s)
    vapid_priv.public_key().verify(
        der_sig,
        f"{hdr_b64}.{claims_b64}".encode("ascii"),
        ec.ECDSA(hashes.SHA256()),
    )


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://push.example.com/sub",
        "https://localhost/sub",
        "https://127.0.0.1/sub",
        "https://10.0.0.5/sub",
        "https://100.64.0.1/sub",
        "https://169.254.169.254/latest/meta-data",
        "https://0x7f000001/sub",
        "https://2130706433/sub",
        "https://user:pass@push.example.com/sub",
        "https://push.example.com/sub#frag",
        "https://[fe80::1%eth0]/sub",
        "https://push.example.com/" + ("a" * 1020),
    ],
)
def test_validate_push_endpoint_ssrf_rejections(bad_url: str) -> None:
    with pytest.raises(SsrfValidationError):
        webpush.validate_push_endpoint(bad_url, allowlist=(), resolve_dns=False)


def test_quiet_hours_including_midnight_wrap() -> None:
    # 23:00 (1380) -> 07:00 (420) UTC
    prefs = UserNotificationPreferences(
        user_id=uuid4(),
        quiet_hours_enabled=True,
        quiet_hours_start_min=1380,
        quiet_hours_end_min=420,
    )
    assert webpush.is_in_quiet_hours(prefs, datetime(2026, 1, 1, 23, 0, tzinfo=UTC)) is True
    assert webpush.is_in_quiet_hours(prefs, datetime(2026, 1, 1, 2, 30, tzinfo=UTC)) is True
    assert webpush.is_in_quiet_hours(prefs, datetime(2026, 1, 1, 7, 0, tzinfo=UTC)) is False
    assert webpush.is_in_quiet_hours(prefs, datetime(2026, 1, 1, 12, 0, tzinfo=UTC)) is False

    # Normal daytime window 09:00 (540) -> 17:00 (1020)
    prefs.quiet_hours_start_min = 540
    prefs.quiet_hours_end_min = 1020
    assert webpush.is_in_quiet_hours(prefs, datetime(2026, 1, 1, 10, 0, tzinfo=UTC)) is True
    assert webpush.is_in_quiet_hours(prefs, datetime(2026, 1, 1, 8, 59, tzinfo=UTC)) is False

    prefs.quiet_hours_enabled = False
    assert webpush.is_in_quiet_hours(prefs, datetime(2026, 1, 1, 10, 0, tzinfo=UTC)) is False


# ---------------------------------------------------------------------------
# 3. API Integration: Capabilities, Sparks, Zero-Plaintext, Push, Campfire Lit
# ---------------------------------------------------------------------------


def test_capabilities_advertised(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    engine, _, app, _, _, _ = _build_env(tmp_path, monkeypatch)
    with TestClient(app) as client:
        info = client.get("/api/v1/info")
        assert info.status_code == 200
        caps = set(info.json()["capabilities"])
        assert "hearth_rituals" in caps
        assert "webpush_wakeup" in caps
    engine.dispose()


def test_sparks_e2ee_zero_plaintext_and_isolation(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, session_factory, app, ws_hub, _, push_transport = _build_env(tmp_path, monkeypatch)
    with TestClient(app) as client:
        alice = _register_user(client, username="alice")
        bob = _register_user(client, username="bob")
        carol = _register_user(client, username="carol")
        dave = _register_user(client, username="dave")

        # Create public and private campfire channels directly.
        pub_ch_id = uuid4()
        priv_ch_id = uuid4()
        with SyncSession(engine) as s:
            s.add_all(
                [
                    Channel(
                        id=pub_ch_id,
                        name="Main Fire",
                        type="campfire",
                        is_private=False,
                        max_occupants=8,
                        current_key_epoch=1,
                    ),
                    Channel(
                        id=priv_ch_id,
                        name="Secret Grove",
                        type="campfire",
                        is_private=True,
                        max_occupants=8,
                        current_key_epoch=1,
                    ),
                    ChannelMember(channel_id=priv_ch_id, user_id=UUID(alice["user_id"])),
                    ChannelMember(channel_id=priv_ch_id, user_id=UUID(bob["user_id"])),
                    # Dave blocks Alice (Alice's sparks must never show up for Dave).
                    Friendship(
                        user_id=UUID(dave["user_id"]),
                        peer_user_id=UUID(alice["user_id"]),
                        peer_handle="alice@hearth.example",
                        peer_domain="hearth.example",
                        status="blocked",
                    ),
                ]
            )
            s.commit()

        # Reject plaintext extras (zero-plaintext invariant).
        bad_extra = client.post(
            "/api/v1/sparks",
            headers=_bearer(alice["access_token"]),
            json={"eta_minutes": 15, "note": "secret plaintext"},
        )
        assert bad_extra.status_code == 422

        # Reject partial note bundle.
        bad_partial = client.post(
            "/api/v1/sparks",
            headers=_bearer(alice["access_token"]),
            json={"channel_id": str(priv_ch_id), "eta_minutes": 15, "epoch": 1},
        )
        assert bad_partial.status_code == 422

        # Build valid E2EE Spark note for private channel.
        spark_id = str(uuid4())
        cek = secrets.token_bytes(32)
        nonce = secrets.token_bytes(AES256GCM_NONCE_LEN)
        secret_note = "Bringing marshmallows to the secret grove!"
        plaintext = json.dumps({"v": 1, "note": secret_note}, separators=(",", ":")).encode("utf-8")
        aad = build_spark_note_aad(str(priv_ch_id), spark_id, alice["user_id"], 1)
        k_obj = derive_object_key(cek, nonce, spark_id)
        ct = aead_encrypt(k_obj, nonce, plaintext, aad)
        sig = sig_sign(
            alice["sig_kp"].private_key,
            aad + b"|" + nonce + ct,
            domain_prefix=SPARK_SIG_DOMAIN,
        )

        # Configure Bob with WebPush (offline, enabled), Carol with no opt-in, and WS sockets.
        bob_ua_priv, bob_p256dh, bob_auth = _make_ua_push_keys()
        assert (
            client.put(
                "/api/v1/push/preferences",
                headers=_bearer(bob["access_token"]),
                json={"push_enabled": True, "notify_sparks": True},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/push/subscriptions",
                headers=_bearer(bob["access_token"]),
                json={
                    "kind": "webpush",
                    "endpoint_url": "https://push.relay.example/bob-sub-1",
                    "p256dh_b64": bob_p256dh,
                    "auth_b64": bob_auth,
                },
            ).status_code
            == 201
        )

        carol_ws = _FakeWebSocket()
        dave_ws = _FakeWebSocket()
        ws_hub.register(carol_ws, carol["user_id"], carol["device_id"], "jti-c")
        ws_hub.register(dave_ws, dave["user_id"], dave["device_id"], "jti-d")

        # Post E2EE Spark to private channel.
        created = client.post(
            "/api/v1/sparks",
            headers=_bearer(alice["access_token"]),
            json={
                "id": spark_id,
                "channel_id": str(priv_ch_id),
                "eta_minutes": 10,
                "ttl_minutes": 30,
                "epoch": 1,
                "sender_device_id": alice["device_id"],
                "note_nonce": _b64(nonce),
                "note_ciphertext": _b64(ct),
                "sender_sig": _b64(sig),
            },
        )
        assert created.status_code == 201, created.text

        # Verify zero plaintext in DB row.
        with SyncSession(engine) as s:
            row = s.get(HearthSpark, UUID(spark_id))
            assert row is not None
            assert b"marshmallows" not in (row.note_ciphertext or b"")
            assert aead_decrypt(k_obj, row.note_nonce, row.note_ciphertext, aad) == plaintext

        # Bob sees private Spark; Carol (non-member) & Dave (blocked) do not.
        bob_status = client.get("/api/v1/hearth/status", headers=_bearer(bob["access_token"]))
        assert bob_status.status_code == 200
        assert [sp["id"] for sp in bob_status.json()["sparks"]] == [spark_id]
        carol_status = client.get("/api/v1/hearth/status", headers=_bearer(carol["access_token"]))
        assert carol_status.json()["sparks"] == []
        dave_status = client.get("/api/v1/hearth/status", headers=_bearer(dave["access_token"]))
        assert dave_status.json()["sparks"] == []

        # Carol & Dave did NOT get spark_lit WS event.
        assert carol_ws.sent == []
        assert dave_ws.sent == []

        # Bob received strictly opaque RFC 8291 wakeup tickle (zero metadata).
        assert len(push_transport.requests) == 1
        req = push_transport.requests[0]
        assert req.headers["content-encoding"] == "aes128gcm"
        assert req.headers["authorization"].startswith("vapid t=")
        assert "marshmallows" not in req.content.decode("latin1")
        assert alice["user_id"] not in req.content.decode("latin1")
        assert str(priv_ch_id) not in req.content.decode("latin1")
        assert "Secret Hearth Name" not in req.content.decode("latin1")
        decrypted_push = json.loads(
            webpush.decrypt_webpush_aes128gcm(req.content, bob_ua_priv, bob_auth).decode("utf-8")
        )
        assert set(decrypted_push.keys()) == {"v", "t", "ts", "n"}
        assert decrypted_push["v"] == 1
        assert decrypted_push["t"] == "wakeup"
        assert len(decrypted_push["n"]) == 16

        # Replacing Alice's Spark drops old one and extinguishes cleanly.
        replaced = client.post(
            "/api/v1/sparks",
            headers=_bearer(alice["access_token"]),
            json={"channel_id": str(pub_ch_id), "eta_minutes": 5},
        )
        assert replaced.status_code == 201
        with SyncSession(engine) as s:
            assert s.query(HearthSpark).count() == 1
        ext = client.delete("/api/v1/sparks/me", headers=_bearer(alice["access_token"]))
        assert ext.status_code == 204
        with SyncSession(engine) as s:
            assert s.query(HearthSpark).count() == 0

        # Expired spark cleanup in maintenance sweep.
        with SyncSession(engine) as s:
            s.add(
                HearthSpark(
                    id=uuid4(),
                    user_id=UUID(bob["user_id"]),
                    channel_id=None,
                    eta_minutes=5,
                    created_at=datetime.now(UTC) - timedelta(hours=2),
                    expires_at=datetime.now(UTC) - timedelta(minutes=5),
                )
            )
            s.commit()
        sweep = asyncio.run(run_maintenance_sweep(session_factory, tmp_path / "uploads", None))
        assert sweep["expired_sparks_deleted"] == 1

    engine.dispose()


def test_push_preferences_caps_unifiedpush_and_410_pruning(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, session_factory, app, ws_hub, _, push_transport = _build_env(tmp_path, monkeypatch)
    with TestClient(app) as client:
        alice = _register_user(client, username="alice")
        bob = _register_user(client, username="bob")
        carol = _register_user(client, username="carol")
        ch_id = uuid4()
        with SyncSession(engine) as s:
            s.add(
                Channel(
                    id=ch_id,
                    name="General",
                    type="campfire",
                    is_private=False,
                    max_occupants=8,
                    current_key_epoch=1,
                )
            )
            s.commit()

        # Default preferences are strictly opt-in (push_enabled=False).
        default_prefs = client.get(
            "/api/v1/push/preferences", headers=_bearer(bob["access_token"])
        )
        assert default_prefs.status_code == 200
        assert default_prefs.json()["push_enabled"] is False

        # Register 8 UnifiedPush subscriptions; 9th fails with 409.
        for i in range(8):
            r = client.post(
                "/api/v1/push/subscriptions",
                headers=_bearer(bob["access_token"]),
                json={
                    "kind": "unifiedpush",
                    "endpoint_url": f"https://up.example/endpoint-{i}",
                },
            )
            assert r.status_code == 201, r.text
        r9 = client.post(
            "/api/v1/push/subscriptions",
            headers=_bearer(bob["access_token"]),
            json={
                "kind": "unifiedpush",
                "endpoint_url": "https://up.example/endpoint-overflow",
            },
        )
        assert r9.status_code == 409

        # Updating an existing endpoint at max capacity still succeeds.
        r_upd = client.post(
            "/api/v1/push/subscriptions",
            headers=_bearer(bob["access_token"]),
            json={
                "kind": "unifiedpush",
                "endpoint_url": "https://up.example/endpoint-0",
            },
        )
        assert r_upd.status_code == 201

        # Keep only one UnifiedPush endpoint returning 410 Gone, and Carol with muted channel.
        subs = client.get(
            "/api/v1/push/subscriptions", headers=_bearer(bob["access_token"])
        ).json()
        for sub in subs[1:]:
            assert (
                client.delete(
                    f"/api/v1/push/subscriptions/{sub['id']}",
                    headers=_bearer(bob["access_token"]),
                ).status_code
                == 204
            )
        gone_url = "https://up.example/endpoint-0"
        push_transport.status_by_url[gone_url] = 410

        # Carol opts in with UnifiedPush, but mutes ch_id.
        client.put(
            "/api/v1/push/preferences",
            headers=_bearer(carol["access_token"]),
            json={"push_enabled": True, "notify_sparks": True},
        )
        client.post(
            "/api/v1/push/subscriptions",
            headers=_bearer(carol["access_token"]),
            json={"kind": "unifiedpush", "endpoint_url": "https://up.example/carol-0"},
        )
        with SyncSession(engine) as s:
            s.add(
                ChannelReadState(
                    user_id=UUID(carol["user_id"]),
                    channel_id=ch_id,
                    unread_count=0,
                    last_read_seq=0,
                    muted=True,
                )
            )
            s.commit()

        # Bob stays opt-out first -> ZERO push requests sent.
        asyncio.run(
            webpush.dispatch_push_wakeups(
                app.state,
                session_factory,
                target_user_ids=[UUID(bob["user_id"]), UUID(carol["user_id"])],
                channel_id=ch_id,
                trigger_kind="spark",
                actor_user_id=UUID(alice["user_id"]),
            )
        )
        assert push_transport.requests == []

        # Enable Bob's push -> plain UnifiedPush sends ONLY {"v":1,"t":"wakeup"}, 410 prunes row.
        client.put(
            "/api/v1/push/preferences",
            headers=_bearer(bob["access_token"]),
            json={"push_enabled": True, "notify_sparks": True},
        )
        asyncio.run(
            webpush.dispatch_push_wakeups(
                app.state,
                session_factory,
                target_user_ids=[UUID(bob["user_id"]), UUID(carol["user_id"])],
                channel_id=ch_id,
                trigger_kind="spark",
                actor_user_id=UUID(alice["user_id"]),
            )
        )
        assert len(push_transport.requests) == 1
        up_req = push_transport.requests[0]
        assert str(up_req.url) == gone_url
        assert up_req.content == b'{"v":1,"t":"wakeup"}'
        assert "authorization" not in up_req.headers
        assert (
            client.get(
                "/api/v1/push/subscriptions", headers=_bearer(bob["access_token"])
            ).json()
            == []
        )

    engine.dispose()


def test_campfire_lit_cooldown_reset_and_bot_guest_403(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, session_factory, app, ws_hub, _, push_transport = _build_env(tmp_path, monkeypatch)
    with TestClient(app) as client:
        owner = _register_user(client, username="owner", engine=engine, role="owner")
        bob = _register_user(client, username="bob")
        carol = _register_user(client, username="carol")
        ch_id = uuid4()
        with SyncSession(engine) as s:
            s.add(
                Channel(
                    id=ch_id,
                    name="Town Hearth",
                    type="campfire",
                    is_private=False,
                    max_occupants=8,
                    current_key_epoch=1,
                )
            )
            s.commit()

        # Carol wants push when >= 3 occupants.
        client.put(
            "/api/v1/push/preferences",
            headers=_bearer(carol["access_token"]),
            json={
                "push_enabled": True,
                "notify_campfire_lit": True,
                "campfire_lit_threshold": 3,
            },
        )
        client.post(
            "/api/v1/push/subscriptions",
            headers=_bearer(carol["access_token"]),
            json={"kind": "unifiedpush", "endpoint_url": "https://up.example/carol-lit"},
        )
        owner_ws = _FakeWebSocket()
        ws_hub.register(owner_ws, owner["user_id"], owner["device_id"], "jti-o")

        # Cooldown tracker unit check + reset on empty.
        tracker = CampfireLitTracker(cooldown_seconds=900.0)
        assert asyncio.run(tracker.record_and_should_fire(ch_id, 1, now_monotonic=10.0)) is False
        assert asyncio.run(tracker.record_and_should_fire(ch_id, 2, now_monotonic=20.0)) is True
        assert asyncio.run(tracker.record_and_should_fire(ch_id, 3, now_monotonic=30.0)) is False
        assert asyncio.run(tracker.record_and_should_fire(ch_id, 0, now_monotonic=40.0)) is False
        assert asyncio.run(tracker.record_and_should_fire(ch_id, 2, now_monotonic=50.0)) is True

        async def _eval_and_drain(**kwargs: Any) -> bool:
            fired = await evaluate_campfire_lit_trigger(app.state, session_factory, **kwargs)
            tasks = list(getattr(app.state, "_push_tasks", ()))
            if tasks:
                await asyncio.gather(*tasks, return_exceptions=True)
            return fired

        # Trigger at 2 occupants fires WS campfire_lit, does NOT wake Carol (threshold 3).
        fired_2 = asyncio.run(
            _eval_and_drain(
                channel_id=ch_id,
                occupant_count=2,
                actor_user_id=UUID(bob["user_id"]),
            )
        )
        assert fired_2 is True
        assert push_transport.requests == []

        # Second trigger within cooldown does NOT double-fire.
        fired_dup = asyncio.run(
            _eval_and_drain(
                channel_id=ch_id,
                occupant_count=3,
                actor_user_id=UUID(bob["user_id"]),
            )
        )
        assert fired_dup is False

        # Reset when room empties, then 3 occupants wakes Carol.
        asyncio.run(
            _eval_and_drain(
                channel_id=ch_id,
                occupant_count=0,
            )
        )
        fired_3 = asyncio.run(
            _eval_and_drain(
                channel_id=ch_id,
                occupant_count=3,
                actor_user_id=UUID(bob["user_id"]),
            )
        )
        assert fired_3 is True
        assert len(push_transport.requests) == 1
        assert push_transport.requests[0].content == b'{"v":1,"t":"wakeup"}'

        # Bot & guest 403 checks.
        owner_mfa = _enroll_mfa(client, owner["access_token"])
        assert owner_mfa
        bot_resp = client.post(
            "/api/v1/admin/bots",
            headers=_bearer(owner["access_token"]),
            json={"username": "helperbot", "display_name": "Helper Bot"},
        )
        assert bot_resp.status_code == 201, bot_resp.text
        bot_token = bot_resp.json()["token"]
        bot_device_id = bot_resp.json()["device_id"]
        bot_sig_kp = sig_keygen()
        bot_kem_kp = kem_keygen()
        bot_self_sig = sig_sign(
            bot_sig_kp.private_key,
            build_device_self_sig_message(
                bot_device_id, bot_sig_kp.public_key, bot_kem_kp.public_key
            ),
            domain_prefix=DEVICE_SELF_SIG_DOMAIN,
        )
        reg_bot_key = client.post(
            "/api/v1/keys/devices",
            headers=_bearer(bot_token),
            json={
                "device_id": bot_device_id,
                "device_label_ciphertext": _b64(b"bot-device"),
                "ik_sig_pub": _b64(bot_sig_kp.public_key),
                "dk_kem_pub": _b64(bot_kem_kp.public_key),
                "device_self_sig": _b64(bot_self_sig),
            },
        )
        assert reg_bot_key.status_code == 201, reg_bot_key.text
        for method, path, body in (
            ("POST", "/api/v1/sparks", {"eta_minutes": 10}),
            ("DELETE", "/api/v1/sparks/me", None),
            ("GET", "/api/v1/push/vapid-public-key", None),
            ("GET", "/api/v1/push/preferences", None),
            ("PUT", "/api/v1/push/preferences", {"push_enabled": True}),
            ("GET", "/api/v1/push/subscriptions", None),
            (
                "POST",
                "/api/v1/push/subscriptions",
                {"kind": "unifiedpush", "endpoint_url": "https://up.example/bot"},
            ),
            ("DELETE", f"/api/v1/push/subscriptions/{uuid4()}", None),
        ):
            r = client.request(method, path, headers=_bearer(bot_token), json=body)
            assert r.status_code == 403, f"{method} {path} returned {r.status_code}: {r.text}"

        # Guest 403 checks.
        guest = _register_user(client, username="guestuser", engine=engine, role="guest")
        for method, path, body in (
            ("POST", "/api/v1/sparks", {"eta_minutes": 10}),
            ("DELETE", "/api/v1/sparks/me", None),
            ("GET", "/api/v1/push/vapid-public-key", None),
            ("GET", "/api/v1/push/preferences", None),
            ("PUT", "/api/v1/push/preferences", {"push_enabled": True}),
            ("GET", "/api/v1/push/subscriptions", None),
            (
                "POST",
                "/api/v1/push/subscriptions",
                {"kind": "unifiedpush", "endpoint_url": "https://up.example/guest"},
            ),
            ("DELETE", f"/api/v1/push/subscriptions/{uuid4()}", None),
        ):
            r = client.request(method, path, headers=_bearer(guest["access_token"]), json=body)
            assert r.status_code == 403, (
                f"guest {method} {path} returned {r.status_code}: {r.text}"
            )

        # Presence checks: online & dnd suppress push; idle receives dm_call wakeup.
        client.put(
            "/api/v1/push/preferences",
            headers=_bearer(carol["access_token"]),
            json={"push_enabled": True, "notify_dm_calls": True},
        )
        carol_ws = _FakeWebSocket()
        ws_hub.register(carol_ws, carol["user_id"], carol["device_id"], "jti-carol-p")
        push_transport.requests.clear()
        for suppressed_status in ("online", "dnd"):
            ws_hub.set_presence(carol["user_id"], suppressed_status)
            asyncio.run(
                webpush.dispatch_push_wakeups(
                    app.state,
                    session_factory,
                    target_user_ids=[UUID(carol["user_id"])],
                    trigger_kind="dm_call",
                    actor_user_id=UUID(bob["user_id"]),
                )
            )
            assert push_transport.requests == []
        ws_hub.set_presence(carol["user_id"], "idle")
        asyncio.run(
            webpush.dispatch_push_wakeups(
                app.state,
                session_factory,
                target_user_ids=[UUID(carol["user_id"])],
                trigger_kind="dm_call",
                actor_user_id=UUID(bob["user_id"]),
            )
        )
        assert len(push_transport.requests) == 1

    engine.dispose()


def test_lifecycle_cleanup_on_device_revoke_ban_and_delete_me(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    engine, _, app, _, _, _ = _build_env(tmp_path, monkeypatch)
    with TestClient(app) as client:
        owner = _register_user(client, username="owner", engine=engine, role="owner")
        alice = _register_user(client, username="alice")
        bob = _register_user(client, username="bob")
        owner_mfa = _enroll_mfa(client, owner["access_token"])
        assert owner_mfa

        # Alice creates a spark, prefs, and a device-scoped push subscription.
        assert (
            client.post(
                "/api/v1/sparks",
                headers=_bearer(alice["access_token"]),
                json={"eta_minutes": 10},
            ).status_code
            == 201
        )
        assert (
            client.put(
                "/api/v1/push/preferences",
                headers=_bearer(alice["access_token"]),
                json={"push_enabled": True},
            ).status_code
            == 200
        )
        assert (
            client.post(
                "/api/v1/push/subscriptions",
                headers=_bearer(alice["access_token"]),
                json={
                    "kind": "unifiedpush",
                    "endpoint_url": "https://up.example/alice-dev",
                    "device_id": alice["device_id"],
                },
            ).status_code
            == 201
        )
        # Alice revokes her device -> push subscription for that device is deleted.
        rev = client.post(
            f"/api/v1/keys/devices/{alice['device_id']}/revoke",
            headers=_bearer(alice["access_token"]),
        )
        assert rev.status_code == 200, rev.text
        with SyncSession(engine) as s:
            assert (
                s.execute(
                    select(PushSubscription).where(
                        PushSubscription.user_id == UUID(alice["user_id"])
                    )
                ).all()
                == []
            )

        # Bob creates spark + prefs + sub, then gets banned -> spark & sub deleted.
        client.post(
            "/api/v1/sparks",
            headers=_bearer(bob["access_token"]),
            json={"eta_minutes": 15},
        )
        client.post(
            "/api/v1/push/subscriptions",
            headers=_bearer(bob["access_token"]),
            json={"kind": "unifiedpush", "endpoint_url": "https://up.example/bob-ban"},
        )
        ban = client.post(
            f"/api/v1/admin/users/{bob['user_id']}/ban",
            headers=_bearer(owner["access_token"]),
            json={"reason": "test ban"},
        )
        assert ban.status_code == 200, ban.text
        with SyncSession(engine) as s:
            assert (
                s.execute(
                    select(HearthSpark).where(HearthSpark.user_id == UUID(bob["user_id"]))
                ).all()
                == []
            )
            assert (
                s.execute(
                    select(PushSubscription).where(
                        PushSubscription.user_id == UUID(bob["user_id"])
                    )
                ).all()
                == []
            )

        # Carol deletes her own account -> spark, prefs, and sub deleted.
        carol = _register_user(client, username="carol")
        client.post(
            "/api/v1/sparks",
            headers=_bearer(carol["access_token"]),
            json={"eta_minutes": 20},
        )
        client.put(
            "/api/v1/push/preferences",
            headers=_bearer(carol["access_token"]),
            json={"push_enabled": True},
        )
        client.post(
            "/api/v1/push/subscriptions",
            headers=_bearer(carol["access_token"]),
            json={"kind": "unifiedpush", "endpoint_url": "https://up.example/carol-del"},
        )
        del_resp = client.request(
            "DELETE",
            "/api/v1/auth/me",
            headers=_bearer(carol["access_token"]),
            json={
                "auth_secret_b64": _b64(carol["auth_secret"]),
                "confirm_username": "carol",
            },
        )
        assert del_resp.status_code == 200, del_resp.text
        with SyncSession(engine) as s:
            assert (
                s.execute(
                    select(HearthSpark).where(HearthSpark.user_id == UUID(carol["user_id"]))
                ).all()
                == []
            )
            assert (
                s.execute(
                    select(PushSubscription).where(
                        PushSubscription.user_id == UUID(carol["user_id"])
                    )
                ).all()
                == []
            )
            assert (
                s.get(UserNotificationPreferences, UUID(carol["user_id"])) is None
            )

    engine.dispose()

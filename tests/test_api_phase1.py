"""Phase 1 integration, security, zero-plaintext, and crypto tests for campfire-server."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import jwt
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.ext.asyncio import async_sessionmaker, create_async_engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import NullPool, StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    Channel,
    ChannelMember,
    Invite,
    ModerationLog,
    PasswordResetToken,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
    UserKeyBackup,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    RECOVERY_RESET_SIG_DOMAIN_V2,
    aead_decrypt,
    aead_encrypt,
    build_cek_envelope_aad,
    build_recovery_reset_message_v2,
    derive_password_keys,
    derive_recovery_keys,
    derive_server_subkey,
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
    derive_jwt_signing_key,
    hash_invite_code,
    hash_opaque_token,
    invite_code_prefix,
)

TEST_LK_KEY = "campfire-pytest-lk-key"
TEST_LK_SECRET = "campfire-pytest-livekit-secret-not-placeholder-32ch"


class _AsyncSessionAdapter:
    """Minimal dependency-free async wrapper over a sync SQLAlchemy Session (for SQLite tests)."""

    def __init__(self, sync_session: SyncSession) -> None:
        self._s = sync_session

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


class _SqliteTestDb:
    """In-memory SQLite DB with foreign keys enabled exposing an async-compatible factory."""

    def __init__(self) -> None:
        self.engine: Engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        @event.listens_for(self.engine, "connect")
        def _enable_sqlite_fks(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        Base.metadata.create_all(self.engine)

    @asynccontextmanager
    async def session_factory(self) -> AsyncIterator[_AsyncSessionAdapter]:
        raw = SyncSession(bind=self.engine, expire_on_commit=False)
        try:
            yield _AsyncSessionAdapter(raw)
        finally:
            raw.close()

    def sync_session(self) -> SyncSession:
        return SyncSession(bind=self.engine, expire_on_commit=False)

    def dispose(self) -> None:
        self.engine.dispose()


class _PostgresTestDb:
    """PostgreSQL-backed test DB using real SQLAlchemy async sessions and table truncation."""

    def __init__(self, database_url: str) -> None:
        self.engine: Engine = create_engine(database_url, pool_pre_ping=True)
        self.async_engine = create_async_engine(
            database_url,
            poolclass=NullPool,
            pool_pre_ping=True,
        )
        self.session_factory = async_sessionmaker(
            bind=self.async_engine,
            expire_on_commit=False,
        )
        self._truncate_all()

    def _truncate_all(self) -> None:
        table_names = [f'"{tbl.name}"' for tbl in Base.metadata.sorted_tables]
        if table_names:
            with self.engine.begin() as conn:
                conn.execute(
                    text(f"TRUNCATE TABLE {', '.join(table_names)} RESTART IDENTITY CASCADE")  # noqa: S608
                )

    def sync_session(self) -> SyncSession:
        return SyncSession(bind=self.engine, expire_on_commit=False)

    def dispose(self) -> None:
        self.async_engine.sync_engine.dispose()
        self.engine.dispose()


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _make_settings(**overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "community_name": "Campfire Phase 1 Test",
        "home_domain": "test.campfire.local",
        "require_invite": True,
        "secret_key": secrets.token_hex(32),
        "server_key_path": None,
        "dev_mode": False,
        "livekit_internal_url": None,
        "livekit_public_url": "wss://campfire.local/livekit",
        "livekit_api_key": TEST_LK_KEY,
        "livekit_api_secret": TEST_LK_SECRET,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _make_client_identity() -> dict[str, Any]:
    device_id = uuid4()
    ik = sig_keygen()
    dk = kem_keygen()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    return {
        "device_id": device_id,
        "ik": ik,
        "dk": dk,
        "self_sig": self_sig,
    }


def _build_register_payload(
    *,
    username: str,
    display_name: str,
    password: str,
    recovery_key: str,
    invite_code: str | None,
    identity: dict[str, Any] | None = None,
    vault_plaintext: bytes = b'{"secret":"vault-data"}',
) -> tuple[dict[str, Any], dict[str, Any]]:
    ident = identity or _make_client_identity()
    auth_salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(password.encode("utf-8"), auth_salt)
    rec_keys = derive_recovery_keys(recovery_key.encode("utf-8"), rec_salt)

    pw_nonce = os.urandom(12)
    pw_wrapped = pw_nonce + aead_encrypt(pw_keys.vault_key, pw_nonce, vault_plaintext)
    rec_nonce = os.urandom(12)
    rec_wrapped = rec_nonce + aead_encrypt(rec_keys.recovery_vault_key, rec_nonce, vault_plaintext)

    label_nonce = os.urandom(12)
    label_ct = label_nonce + aead_encrypt(pw_keys.vault_key, label_nonce, b"Linux Desktop")

    payload = {
        "invite_code": invite_code,
        "username": username,
        "display_name": display_name,
        "auth_salt": _b64(auth_salt),
        "auth_secret_b64": _b64(pw_keys.auth_secret),
        "recovery_salt": _b64(rec_salt),
        "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
        "device_id": str(ident["device_id"]),
        "device_label_ciphertext": _b64(label_ct),
        "ik_sig_pub": _b64(ident["ik"].public_key),
        "dk_kem_pub": _b64(ident["dk"].public_key),
        "device_self_sig": _b64(ident["self_sig"]),
        "key_backup": {
            "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
            "password_wrapped_vault": _b64(pw_wrapped),
            "recovery_wrapped_vault": _b64(rec_wrapped),
        },
    }
    meta = {
        "identity": ident,
        "auth_salt": auth_salt,
        "pw_keys": pw_keys,
        "rec_salt": rec_salt,
        "rec_keys": rec_keys,
        "pw_wrapped": pw_wrapped,
        "rec_wrapped": rec_wrapped,
    }
    return payload, meta


def _seed_invite(db: _SqliteTestDb, *, role: str = "owner", max_uses: int = 1) -> str:
    code = secrets.token_urlsafe(24)
    with db.sync_session() as s:
        s.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                grants_role=role,
                max_uses=max_uses,
                use_count=0,
                revoked=False,
                expires_at=datetime.now(UTC) + timedelta(hours=24),
            )
        )
        s.commit()
    return code


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def test_env() -> Any:
    """Provide an isolated app + DB (uses PostgreSQL if CAMPFIRE_TEST_DATABASE_URL is set)."""
    pg_url = os.environ.get("CAMPFIRE_TEST_DATABASE_URL")
    db: _SqliteTestDb | _PostgresTestDb = _PostgresTestDb(pg_url) if pg_url else _SqliteTestDb()
    cfg = _make_settings()
    app = create_app(cfg, session_factory=db.session_factory)
    with TestClient(app) as client:
        yield client, app, cfg, db
    db.dispose()


def test_bootstrap_seeds_server_settings_and_default_channels(test_env: Any) -> None:
    _client, app, _cfg, db = test_env
    with db.sync_session() as s:
        ss = s.get(ServerSettings, 1)
        assert ss is not None
        assert ss.server_sig_public_key == app.state.server_identity.public_key

        channels = s.execute(select(Channel).order_by(Channel.position.asc())).scalars().all()
        assert [(c.name, c.type, c.federation_access) for c in channels] == [
            ("general", "text", "local_only"),
            ("Lounge", "video", "local_only"),
            ("Retro Woodland Camp", "campfire", "local_only"),
        ]
        assert channels[1].max_occupants == 16
        assert channels[1].scene_id is None
        assert channels[2].scene_id == "retro_forest_camp_2d_v1"
        assert channels[2].max_occupants == 16


def test_auth_lifecycle_dummy_salt_rotation_replay_and_logout(test_env: Any) -> None:
    client, _app, cfg, db = test_env

    # 1. Unknown username returns deterministic dummy salt matching protocol formula.
    r1 = client.post("/api/v1/auth/login-challenge", json={"username": "NoSuchUser"})
    r2 = client.post("/api/v1/auth/login-challenge", json={"username": "nosuchuser"})
    assert r1.status_code == 200 and r2.status_code == 200
    assert r1.json()["auth_salt"] == r2.json()["auth_salt"]
    expected_dummy = hmac.new(
        derive_server_subkey(cfg.secret_key_bytes, "dummy_auth_salt"),
        b"nosuchuser",
        hashlib.sha384,
    ).digest()[:16]
    assert base64.b64decode(r1.json()["auth_salt"]) == expected_dummy

    # 2. Forged device_self_sig rejected on registration.
    invite = _seed_invite(db, role="owner", max_uses=1)
    bad_payload, _ = _build_register_payload(
        username="OwnerAlice",
        display_name="Alice",
        password="correct horse battery staple",
        recovery_key="recovery phrase alpha beta gamma",
        invite_code=invite,
    )
    bad_sig = bytearray(base64.b64decode(bad_payload["device_self_sig"]))
    bad_sig[0] ^= 0xFF
    bad_payload["device_self_sig"] = _b64(bytes(bad_sig))
    bad_resp = client.post("/api/v1/auth/register", json=bad_payload)
    assert bad_resp.status_code == 400

    # 3. Valid registration consumes single-use owner invite.
    reg_payload, meta = _build_register_payload(
        username="OwnerAlice",
        display_name="Alice",
        password="correct horse battery staple",
        recovery_key="recovery phrase alpha beta gamma",
        invite_code=invite,
    )
    reg = client.post("/api/v1/auth/register", json=reg_payload)
    assert reg.status_code == 201, reg.text
    reg_body = reg.json()
    assert reg_body["user"]["username"] == "owneralice"
    assert reg_body["user"]["role"] == "owner"
    assert reg_body["user"]["home_domain"] == "test.campfire.local"
    assert reg_body["device_id"] == str(meta["identity"]["device_id"])

    # Verify access token is HS384 with required claims.
    claims = jwt.decode(
        reg_body["access_token"],
        derive_jwt_signing_key(cfg.secret_key_bytes),
        algorithms=["HS384"],
    )
    assert claims["sub"] == reg_body["user"]["id"]
    assert claims["did"] == str(meta["identity"]["device_id"])
    assert claims["role"] == "owner"

    # Reusing exhausted single-use invite is rejected.
    reuse_payload, _ = _build_register_payload(
        username="bob",
        display_name="Bob",
        password="another-password-123",
        recovery_key="another recovery phrase 123",
        invite_code=invite,
    )
    assert client.post("/api/v1/auth/register", json=reuse_payload).status_code == 403

    # 4. Login-challenge for known user returns real auth_salt.
    ch = client.post("/api/v1/auth/login-challenge", json={"username": "OWNERALICE"})
    assert ch.status_code == 200
    assert base64.b64decode(ch.json()["auth_salt"]) == meta["auth_salt"]

    # 5. Wrong password rejected; correct password succeeds.
    wrong = client.post(
        "/api/v1/auth/login",
        json={
            "username": "owneralice",
            "auth_secret_b64": _b64(os.urandom(32)),
            "device_id": str(meta["identity"]["device_id"]),
        },
    )
    assert wrong.status_code == 401

    login_resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": "owneralice",
            "auth_secret_b64": _b64(meta["pw_keys"].auth_secret),
            "device_id": str(meta["identity"]["device_id"]),
        },
    )
    assert login_resp.status_code == 200
    tokens1 = login_resp.json()

    me = client.get("/api/v1/auth/me", headers=_bearer(tokens1["access_token"]))
    assert me.status_code == 200
    assert me.json()["user"]["username"] == "owneralice"

    # 6. Refresh token rotation & family replay detection.
    ref1 = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens1["refresh_token"]})
    assert ref1.status_code == 200
    tokens2 = ref1.json()
    assert tokens2["refresh_token"] != tokens1["refresh_token"]

    # Replay the ALREADY-ROTATED token -> revokes ENTIRE token family!
    replay = client.post("/api/v1/auth/refresh", json={"refresh_token": tokens1["refresh_token"]})
    assert replay.status_code == 401

    # Now even the newer valid token in that same family MUST fail!
    after_replay = client.post(
        "/api/v1/auth/refresh", json={"refresh_token": tokens2["refresh_token"]}
    )
    assert after_replay.status_code == 401

    # 7. Fresh login + logout revokes the session cleanly.
    login2 = client.post(
        "/api/v1/auth/login",
        json={
            "username": "owneralice",
            "auth_secret_b64": _b64(meta["pw_keys"].auth_secret),
            "device_id": str(meta["identity"]["device_id"]),
        },
    )
    assert login2.status_code == 200
    t_logout = login2.json()
    lo = client.post(
        "/api/v1/auth/logout",
        headers=_bearer(t_logout["access_token"]),
        json={"refresh_token": t_logout["refresh_token"]},
    )
    assert lo.status_code == 204
    assert (
        client.post(
            "/api/v1/auth/refresh", json={"refresh_token": t_logout["refresh_token"]}
        ).status_code
        == 401
    )


def test_zero_smtp_recovery_key_self_reset(test_env: Any) -> None:
    client, _app, _cfg, db = test_env
    invite = _seed_invite(db, role="member", max_uses=1)
    reg_payload, meta = _build_register_payload(
        username="carol",
        display_name="Carol",
        password="old-password-1234",
        recovery_key="twenty four recovery words here",
        invite_code=invite,
    )
    reg = client.post("/api/v1/auth/register", json=reg_payload)
    assert reg.status_code == 201
    old_refresh = reg.json()["refresh_token"]

    # Wrong recovery secret is rejected.
    bad_ch = client.post(
        "/api/v1/auth/recovery/challenge",
        json={"username": "carol", "recovery_auth_secret_b64": _b64(os.urandom(32))},
    )
    assert bad_ch.status_code == 401

    # Valid recovery challenge returns nonce + recovery_wrapped_vault.
    ch = client.post(
        "/api/v1/auth/recovery/challenge",
        json={
            "username": "carol",
            "recovery_auth_secret_b64": _b64(meta["rec_keys"].recovery_auth_secret),
        },
    )
    assert ch.status_code == 200
    ch_body = ch.json()
    assert ch_body["vault_version"] == 1
    assert base64.b64decode(ch_body["recovery_wrapped_vault"]) == meta["rec_wrapped"]

    # Prepare new password keys & sign reset message with IK_sig.
    new_salt = os.urandom(16)
    new_pw_keys = derive_password_keys(b"brand-new-password-9999", new_salt)
    new_pw_nonce = os.urandom(12)
    new_pw_wrapped = new_pw_nonce + aead_encrypt(
        new_pw_keys.vault_key, new_pw_nonce, b'{"secret":"rewrapped"}'
    )
    reset_msg = build_recovery_reset_message_v2(
        ch_body["challenge_id"],
        ch_body["challenge_nonce_b64"],
        _b64(new_salt),
        _b64(new_pw_keys.auth_secret),
        new_pw_wrapped,
        dict(DEFAULT_KDF_PARAMS),
    )
    valid_sig = sig_sign(
        meta["identity"]["ik"].private_key,
        reset_msg,
        domain_prefix=RECOVERY_RESET_SIG_DOMAIN_V2,
    )

    # Forged signature MUST be rejected.
    forged_sig = bytearray(valid_sig)
    forged_sig[-1] ^= 0x01
    forged_resp = client.post(
        "/api/v1/auth/recovery/complete",
        json={
            "challenge_id": ch_body["challenge_id"],
            "device_id": str(meta["identity"]["device_id"]),
            "new_auth_salt_b64": _b64(new_salt),
            "new_auth_secret_b64": _b64(new_pw_keys.auth_secret),
            "new_password_wrapped_vault": _b64(new_pw_wrapped),
            "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
            "signature_b64": _b64(bytes(forged_sig)),
        },
    )
    assert forged_resp.status_code == 401

    # Valid completion succeeds, bumps vault_version, revokes ALL sessions.
    ok_resp = client.post(
        "/api/v1/auth/recovery/complete",
        json={
            "challenge_id": ch_body["challenge_id"],
            "device_id": str(meta["identity"]["device_id"]),
            "new_auth_salt_b64": _b64(new_salt),
            "new_auth_secret_b64": _b64(new_pw_keys.auth_secret),
            "new_password_wrapped_vault": _b64(new_pw_wrapped),
            "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
            "signature_b64": _b64(valid_sig),
        },
    )
    assert ok_resp.status_code == 200
    assert ok_resp.json()["vault_version"] == 2
    assert ok_resp.json()["sessions_revoked"] is True

    # Replaying the same challenge MUST fail.
    replay_resp = client.post(
        "/api/v1/auth/recovery/complete",
        json={
            "challenge_id": ch_body["challenge_id"],
            "device_id": str(meta["identity"]["device_id"]),
            "new_auth_salt_b64": _b64(new_salt),
            "new_auth_secret_b64": _b64(new_pw_keys.auth_secret),
            "new_password_wrapped_vault": _b64(new_pw_wrapped),
            "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
            "signature_b64": _b64(valid_sig),
        },
    )
    assert replay_resp.status_code == 401

    # Old refresh token MUST be revoked.
    assert (
        client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh}).status_code == 401
    )

    # Old password fails; new password succeeds and preserves recovery_wrapped_vault!
    assert (
        client.post(
            "/api/v1/auth/login",
            json={
                "username": "carol",
                "auth_secret_b64": _b64(meta["pw_keys"].auth_secret),
                "device_id": str(meta["identity"]["device_id"]),
            },
        ).status_code
        == 401
    )
    new_login = client.post(
        "/api/v1/auth/login",
        json={
            "username": "carol",
            "auth_secret_b64": _b64(new_pw_keys.auth_secret),
            "device_id": str(meta["identity"]["device_id"]),
        },
    )
    assert new_login.status_code == 200
    kb = new_login.json()["key_backup"]
    assert kb["vault_version"] == 2
    assert base64.b64decode(kb["recovery_wrapped_vault"]) == meta["rec_wrapped"]
    assert base64.b64decode(kb["password_wrapped_vault"]) == new_pw_wrapped

    # Audit log recorded password_recovery_reset.
    with db.sync_session() as s:
        logs = (
            s.execute(
                select(ModerationLog).where(ModerationLog.action == "password_recovery_reset")
            )
            .scalars()
            .all()
        )
        assert len(logs) == 1


def test_keys_channels_envelopes_messages_and_zero_plaintext_audit(test_env: Any) -> None:
    client, _app, _cfg, db = test_env

    # Register Owner (Alice) and Member (Bob).
    owner_inv = _seed_invite(db, role="owner", max_uses=1)
    alice_payload, alice_meta = _build_register_payload(
        username="alice",
        display_name="Alice",
        password="SUPER_SECRET_USER_PASSWORD_555",
        recovery_key="SUPER_SECRET_RECOVERY_PHRASE_777",
        invite_code=owner_inv,
        vault_plaintext=b"SUPER_SECRET_VAULT_KEY_123456",
    )
    alice_res = client.post("/api/v1/auth/register", json=alice_payload)
    assert alice_res.status_code == 201
    alice_tok = alice_res.json()["access_token"]
    alice_id = alice_res.json()["user"]["id"]
    alice_dev = alice_meta["identity"]["device_id"]

    # Owner creates a member invite via API; Bob registers.
    inv_resp = client.post(
        "/api/v1/invites",
        headers=_bearer(alice_tok),
        json={"grants_role": "member", "max_uses": 1, "expires_in_hours": 24},
    )
    assert inv_resp.status_code == 201
    member_inv = inv_resp.json()["code"]

    bob_payload, bob_meta = _build_register_payload(
        username="bob",
        display_name="Bob",
        password="bob-secret-password",
        recovery_key="bob-recovery-phrase",
        invite_code=member_inv,
    )
    bob_res = client.post("/api/v1/auth/register", json=bob_payload)
    assert bob_res.status_code == 201
    bob_tok = bob_res.json()["access_token"]
    bob_id = bob_res.json()["user"]["id"]
    bob_dev = bob_meta["identity"]["device_id"]

    # RBAC: member cannot list/create invites or create channels.
    assert client.get("/api/v1/invites", headers=_bearer(bob_tok)).status_code == 403
    assert (
        client.post(
            "/api/v1/channels",
            headers=_bearer(bob_tok),
            json={"name": "secret", "type": "text"},
        ).status_code
        == 403
    )

    # Owner creates a private channel including Bob.
    ch_resp = client.post(
        "/api/v1/channels",
        headers=_bearer(alice_tok),
        json={
            "name": "council",
            "type": "text",
            "is_private": True,
            "member_ids": [bob_id],
            "creator_device_id": str(alice_dev),
        },
    )
    assert ch_resp.status_code == 201
    ch_id = ch_resp.json()["id"]
    assert ch_resp.json()["federation_access"] == "local_only"
    assert ch_resp.json()["current_key_epoch"] == 1

    # Owner also creates an invite-only private channel WITHOUT Bob.
    ch_hidden = client.post(
        "/api/v1/channels",
        headers=_bearer(alice_tok),
        json={"name": "owner-only", "type": "text", "is_private": True},
    )
    assert ch_hidden.status_code == 201
    hidden_id = ch_hidden.json()["id"]
    assert (
        client.get(f"/api/v1/channels/{hidden_id}/keys", headers=_bearer(bob_tok)).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/channels/{hidden_id}/messages", headers=_bearer(bob_tok)).status_code
        == 403
    )

    # Fetch member PQ device keys for CEK wrapping.
    ch_keys = client.get(f"/api/v1/channels/{ch_id}/keys", headers=_bearer(alice_tok))
    assert ch_keys.status_code == 200
    assert {k["device_id"] for k in ch_keys.json()} == {str(alice_dev), str(bob_dev)}

    # Non-monotonic epoch rejected; monotonic advance 1 -> 2 succeeds.
    assert (
        client.post(
            f"/api/v1/channels/{ch_id}/epochs",
            headers=_bearer(alice_tok),
            json={"epoch": 5, "sender_device_id": str(alice_dev), "rotation_reason": "manual"},
        ).status_code
        == 409
    )
    ep2 = client.post(
        f"/api/v1/channels/{ch_id}/epochs",
        headers=_bearer(alice_tok),
        json={"epoch": 2, "sender_device_id": str(alice_dev), "rotation_reason": "manual"},
    )
    assert ep2.status_code == 201

    # Hybrid-KEM wrap a real 32-byte CEK for Bob's device under epoch 2 and sign it.
    cek = os.urandom(32)
    kem_ct, kem_ss = kem_encapsulate(bob_meta["identity"]["dk"].public_key)
    env_aad = build_cek_envelope_aad(ch_id, 2, str(alice_dev), str(bob_dev))
    wrap_nonce = os.urandom(12)
    wrapped_cek = wrap_nonce + aead_encrypt(kem_ss, wrap_nonce, cek, env_aad)
    env_sig = sig_sign(
        alice_meta["identity"]["ik"].private_key,
        env_aad + b"|" + kem_ct + wrapped_cek,
        domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
    )

    # Forged envelope signature MUST be rejected.
    bad_env_sig = bytearray(env_sig)
    bad_env_sig[10] ^= 0x01
    assert (
        client.post(
            f"/api/v1/channels/{ch_id}/envelopes",
            headers=_bearer(alice_tok),
            json={
                "epoch": 2,
                "sender_device_id": str(alice_dev),
                "envelopes": [
                    {
                        "recipient_device_id": str(bob_dev),
                        "kem_ciphertext": _b64(kem_ct),
                        "wrapped_cek": _b64(wrapped_cek),
                        "sender_sig": _b64(bytes(bad_env_sig)),
                    }
                ],
            },
        ).status_code
        == 400
    )

    # Valid envelope upload succeeds; Bob fetches & decapsulates exact CEK!
    up_env = client.post(
        f"/api/v1/channels/{ch_id}/envelopes",
        headers=_bearer(alice_tok),
        json={
            "epoch": 2,
            "sender_device_id": str(alice_dev),
            "envelopes": [
                {
                    "recipient_device_id": str(bob_dev),
                    "kem_ciphertext": _b64(kem_ct),
                    "wrapped_cek": _b64(wrapped_cek),
                    "sender_sig": _b64(env_sig),
                }
            ],
        },
    )
    assert up_env.status_code == 201
    assert up_env.json()["stored_count"] == 1

    bob_envs = client.get(
        f"/api/v1/channels/{ch_id}/envelopes/me?epoch=2",
        headers=_bearer(bob_tok),
    )
    assert bob_envs.status_code == 200
    assert len(bob_envs.json()) == 1
    got_env = bob_envs.json()[0]
    got_ct = base64.b64decode(got_env["kem_ciphertext"])
    got_wrapped = base64.b64decode(got_env["wrapped_cek"])
    unwrapped_ss = kem_decapsulate(
        bob_meta["identity"]["dk"].private_key,
        got_ct,
        bob_meta["identity"]["dk"].public_key,
    )
    assert aead_decrypt(unwrapped_ss, got_wrapped[:12], got_wrapped[12:], env_aad) == cek

    # Plaintext body field on POST /messages MUST be rejected (extra="forbid").
    m0_id = uuid4()
    enc0 = encrypt_message(
        cek=cek,
        channel_id=ch_id,
        obj_uuid=str(m0_id),
        author_id=alice_id,
        epoch=2,
        plaintext=b'{"v":1,"kind":"text","body":"SUPER_SECRET_CAMPFIRE_MSG_987654"}',
    )
    sig0 = sig_sign(
        alice_meta["identity"]["ik"].private_key,
        enc0.aad + b"|" + enc0.nonce + enc0.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    assert (
        client.post(
            f"/api/v1/channels/{ch_id}/messages",
            headers=_bearer(alice_tok),
            json={
                "id": str(m0_id),
                "sender_device_id": str(alice_dev),
                "epoch": 2,
                "nonce": _b64(enc0.nonce),
                "ciphertext": _b64(enc0.ciphertext),
                "sender_sig": _b64(sig0),
                "body": "plaintext forbidden!",
            },
        ).status_code
        == 422
    )

    # Forged message signature rejected.
    bad_msg_sig = bytearray(sig0)
    bad_msg_sig[0] ^= 0x01
    assert (
        client.post(
            f"/api/v1/channels/{ch_id}/messages",
            headers=_bearer(alice_tok),
            json={
                "id": str(m0_id),
                "sender_device_id": str(alice_dev),
                "epoch": 2,
                "nonce": _b64(enc0.nonce),
                "ciphertext": _b64(enc0.ciphertext),
                "sender_sig": _b64(bytes(bad_msg_sig)),
            },
        ).status_code
        == 400
    )

    # Post 3 encrypted messages and verify cursor pagination.
    posted_ids: list[str] = []
    for idx in range(3):
        mid = uuid4()
        secret_text = f"SUPER_SECRET_CAMPFIRE_MSG_987654_{idx}".encode()
        enc = encrypt_message(
            cek=cek,
            channel_id=ch_id,
            obj_uuid=str(mid),
            author_id=alice_id,
            epoch=2,
            plaintext=secret_text,
        )
        msig = sig_sign(
            alice_meta["identity"]["ik"].private_key,
            enc.aad + b"|" + enc.nonce + enc.ciphertext,
            domain_prefix=MSG_SIG_DOMAIN,
        )
        resp = client.post(
            f"/api/v1/channels/{ch_id}/messages",
            headers=_bearer(alice_tok),
            json={
                "id": str(mid),
                "sender_device_id": str(alice_dev),
                "epoch": 2,
                "nonce": _b64(enc.nonce),
                "ciphertext": _b64(enc.ciphertext),
                "sender_sig": _b64(msig),
            },
        )
        assert resp.status_code == 201
        posted_ids.append(str(mid))

    page1 = client.get(f"/api/v1/channels/{ch_id}/messages?limit=2", headers=_bearer(bob_tok))
    assert page1.status_code == 200
    p1_ids = [m["id"] for m in page1.json()]
    assert len(p1_ids) == 2

    page2 = client.get(
        f"/api/v1/channels/{ch_id}/messages?limit=2&before={p1_ids[-1]}",
        headers=_bearer(bob_tok),
    )
    assert page2.status_code == 200
    p2_ids = [m["id"] for m in page2.json()]
    assert len(p2_ids) == 1
    assert set(p1_ids + p2_ids) == set(posted_ids)

    # AUTOMATED ZERO-PLAINTEXT DATABASE AUDIT:
    # Dump EVERY column of EVERY row of EVERY table and verify zero secret leakage.
    sentinels = [
        b"SUPER_SECRET_CAMPFIRE_MSG_987654",
        b"SUPER_SECRET_VAULT_KEY_123456",
        b"SUPER_SECRET_USER_PASSWORD_555",
        b"SUPER_SECRET_RECOVERY_PHRASE_777",
    ]
    inspector = inspect(db.engine)
    table_names = inspector.get_table_names()
    assert len(table_names) >= 15
    with db.engine.connect() as conn:
        for tbl in table_names:
            rows = conn.execute(text(f'SELECT * FROM "{tbl}"')).fetchall()  # noqa: S608
            for row in rows:
                for col_val in row:
                    if isinstance(col_val, (bytes, bytearray, memoryview)):
                        raw = bytes(col_val)
                    elif col_val is None:
                        continue
                    else:
                        raw = str(col_val).encode("utf-8", errors="ignore")
                    for sentinel in sentinels:
                        assert sentinel not in raw, (
                            f"Zero-plaintext violation: found {sentinel!r} in table {tbl!r}"
                        )

    # Device revocation immediately invalidates Bob's device JWT.
    rev = client.delete(f"/api/v1/keys/devices/{bob_dev}", headers=_bearer(bob_tok))
    assert rev.status_code == 204
    assert client.get("/api/v1/auth/me", headers=_bearer(bob_tok)).status_code == 401


def test_avatar_preset_validation_and_ownership(test_env: Any) -> None:
    client, _app, _cfg, db = test_env

    alice_inv = _seed_invite(db, role="member", max_uses=2)
    alice_payload, _ = _build_register_payload(
        username="avataralice",
        display_name="Alice",
        password="alice-password",
        recovery_key="alice-recovery",
        invite_code=alice_inv,
    )
    alice_tok = client.post("/api/v1/auth/register", json=alice_payload).json()["access_token"]

    bob_payload, _ = _build_register_payload(
        username="avatarbob",
        display_name="Bob",
        password="bob-password",
        recovery_key="bob-recovery",
        invite_code=alice_inv,
    )
    bob_tok = client.post("/api/v1/auth/register", json=bob_payload).json()["access_token"]

    valid_recipe = {
        "schema_version": 1,
        "rig": "humanoid_v1",
        "archetype": "ranger",
        "slots": {"hat": "fantasy/hood_01", "cloak": "fantasy/cloak_green"},
        "tints": {"primary": "#2f6b3a", "accent": "#D4A359"},
    }
    created = client.post(
        "/api/v1/avatars/presets",
        headers=_bearer(alice_tok),
        json={
            "name": "Ranger",
            "theme_tag": "fantasy",
            "recipe_json": valid_recipe,
            "is_default": True,
        },
    )
    assert created.status_code == 201
    preset_id = created.json()["id"]
    assert created.json()["recipe_json"]["tints"]["primary"] == "#2F6B3A"

    # Profile default_avatar_preset_id updated.
    me = client.get("/api/v1/auth/me", headers=_bearer(alice_tok))
    assert me.json()["user"]["default_avatar_preset_id"] == preset_id

    # Invalid tint hex rejected.
    bad_tint = dict(valid_recipe, tints={"primary": "not-a-hex"})
    assert (
        client.post(
            "/api/v1/avatars/presets",
            headers=_bearer(alice_tok),
            json={"name": "Bad", "recipe_json": bad_tint},
        ).status_code
        == 422
    )

    # Path traversal in slot asset id rejected.
    bad_slot = dict(valid_recipe, slots={"hat": "../etc/passwd"})
    assert (
        client.post(
            "/api/v1/avatars/presets",
            headers=_bearer(alice_tok),
            json={"name": "Evil", "recipe_json": bad_slot},
        ).status_code
        == 422
    )

    # Extra unknown field in recipe_json rejected.
    bad_extra = dict(valid_recipe, script="alert(1)")
    assert (
        client.post(
            "/api/v1/avatars/presets",
            headers=_bearer(alice_tok),
            json={"name": "XSS", "recipe_json": bad_extra},
        ).status_code
        == 422
    )

    # Bob cannot overwrite Alice's preset.
    assert (
        client.put(
            f"/api/v1/avatars/presets/{preset_id}",
            headers=_bearer(bob_tok),
            json={"name": "Stolen", "recipe_json": valid_recipe},
        ).status_code
        == 403
    )


def test_auth_rate_limit_returns_429(test_env: Any) -> None:
    client, app, _cfg, _db = test_env
    app.state.rate_limiter.reset()
    codes = [
        client.post("/api/v1/auth/login-challenge", json={"username": "spammer"}).status_code
        for _ in range(32)
    ]
    assert 429 in codes


def test_admin_reset_consumes_token_and_rotates_identity(test_env: Any) -> None:
    client, _app, _cfg, db = test_env
    inv = _seed_invite(db, role="member", max_uses=1)
    reg_payload, meta = _build_register_payload(
        username="dave",
        display_name="Dave",
        password="dave-old-password",
        recovery_key="dave-old-recovery",
        invite_code=inv,
    )
    reg = client.post("/api/v1/auth/register", json=reg_payload)
    assert reg.status_code == 201
    old_tok = reg.json()["access_token"]
    old_dev = meta["identity"]["device_id"]
    user_id = UUID(reg.json()["user"]["id"])

    raw_reset_token = secrets.token_urlsafe(32)
    with db.sync_session() as s:
        s.add(
            PasswordResetToken(
                id=uuid4(),
                user_id=user_id,
                source="admin",
                token_hash=hash_opaque_token(raw_reset_token),
                expires_at=datetime.now(UTC) + timedelta(hours=1),
            )
        )
        s.commit()

    new_payload, new_meta = _build_register_payload(
        username="dave",
        display_name="Dave",
        password="dave-new-password",
        recovery_key="dave-new-recovery",
        invite_code=None,
    )
    reset_resp = client.post(
        "/api/v1/auth/admin-reset",
        json={
            "reset_token": raw_reset_token,
            "auth_salt": new_payload["auth_salt"],
            "auth_secret_b64": new_payload["auth_secret_b64"],
            "recovery_salt": new_payload["recovery_salt"],
            "recovery_auth_secret_b64": new_payload["recovery_auth_secret_b64"],
            "device_id": new_payload["device_id"],
            "device_label_ciphertext": new_payload["device_label_ciphertext"],
            "ik_sig_pub": new_payload["ik_sig_pub"],
            "dk_kem_pub": new_payload["dk_kem_pub"],
            "device_self_sig": new_payload["device_self_sig"],
            "key_backup": new_payload["key_backup"],
        },
    )
    assert reset_resp.status_code == 200
    assert reset_resp.json()["key_backup"]["vault_version"] == 2
    assert reset_resp.json()["device_id"] == str(new_meta["identity"]["device_id"])

    # Old device token is immediately rejected.
    assert client.get("/api/v1/auth/me", headers=_bearer(old_tok)).status_code == 401

    # Old device key is revoked; audit log recorded admin_password_reset.
    with db.sync_session() as s:
        old_key = s.execute(
            select(UserIdentityKey).where(UserIdentityKey.device_id == old_dev)
        ).scalar_one()
        assert old_key.revoked_at is not None
        assert (
            s.execute(select(ModerationLog).where(ModerationLog.action == "admin_password_reset"))
            .scalars()
            .first()
            is not None
        )
        # Re-check user sessions: only the new session is active.
        active_sessions = (
            s.execute(
                select(Session).where(Session.user_id == user_id, Session.revoked_at.is_(None))
            )
            .scalars()
            .all()
        )
        assert len(active_sessions) == 1
        assert active_sessions[0].device_id == new_meta["identity"]["device_id"]
        assert s.get(UserKeyBackup, user_id).vault_version == 2
        assert s.get(ChannelMember, (uuid4(), user_id)) is None
        assert s.get(User, user_id).username == "dave"

"""Targeted regression tests for Phase 1 security audit fixes (H1-H4, M2-M4, L3, L6-L8)."""

from __future__ import annotations

import asyncio
import base64
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool
from starlette.websockets import WebSocketDisconnect

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    Invite,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    RECOVERY_RESET_SIG_DOMAIN_V2,
    aead_encrypt,
    build_cek_envelope_aad,
    build_recovery_reset_message_v2,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    hash_plain_password,
    kem_encapsulate,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomManifestRegistry, RoomStateManager
from campfire_server.rooms.livekit_service import LiveKitServiceProtocol
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    create_access_token,
    hash_invite_code,
    invite_code_prefix,
)
from campfire_server.ws_hub import AppWsHub


class _AsyncSessionAdapter:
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
    def __init__(self) -> None:
        self.engine: Engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        @event.listens_for(self.engine, "connect")
        def _enable_fks(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        Base.metadata.create_all(self.engine)

    @asynccontextmanager
    async def session_factory(self):
        raw = SyncSession(self.engine, expire_on_commit=False)
        adapter = _AsyncSessionAdapter(raw)
        try:
            yield adapter
        finally:
            await adapter.close()

    def dispose(self) -> None:
        self.engine.dispose()


class _FakeLiveKit(LiveKitServiceProtocol):
    @property
    def is_rpc_configured(self) -> bool:
        return True

    def mint_join_token(self, **kwargs: Any) -> str:
        del kwargs
        return "fake-lk-token"

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        del room_name, max_participants

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        del room_name, identity, attributes

    async def remove_participant(self, room_name: str, identity: str) -> None:
        del room_name, identity

    async def mute_published_track(
        self, room_name: str, identity: str, track_sid: str | None, muted: bool
    ) -> list[str]:
        del room_name, identity, muted
        return [track_sid or "TR_1"]


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _bearer(tok: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {tok}"}


def _build_env(
    *,
    require_invite: bool = False,
    rate_limiter: SlidingWindowRateLimiter | None = None,
):
    db = _SqliteTestDb()
    settings = Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        require_invite=require_invite,
        livekit_public_url="wss://campfire.test/livekit",
        livekit_api_key="lkkey",
        livekit_api_secret="lksecret-campfire-test-32bytes-minimum",
        log_level="WARNING",
    )
    app = create_app(
        settings,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKit(),
        room_manifests=RoomManifestRegistry(),
        room_state=RoomStateManager(),
        ws_hub=AppWsHub(),
    )
    app.state.rate_limiter = rate_limiter or SlidingWindowRateLimiter()
    return db, settings, app


def _make_reg_payload(
    *,
    username: str,
    device_id: UUID | None = None,
    invite_code: str | None = None,
    server_password: str | None = None,
    password: str = "pw-test-12345",  # noqa: S107
    recovery_key: str = "rec-test-12345",
) -> tuple[dict[str, Any], dict[str, Any]]:
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    did = device_id or uuid4()
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(did, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    auth_salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(password.encode(), auth_salt)
    rec_keys = derive_recovery_keys(recovery_key.encode(), rec_salt)
    vault = os.urandom(32)
    pw_nonce = os.urandom(12)
    rec_nonce = os.urandom(12)
    lbl_nonce = os.urandom(12)
    payload: dict[str, Any] = {
        "username": username,
        "display_name": username.title(),
        "auth_salt": _b64(auth_salt),
        "auth_secret_b64": _b64(pw_keys.auth_secret),
        "recovery_salt": _b64(rec_salt),
        "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
        "device_id": str(did),
        "device_label_ciphertext": _b64(
            lbl_nonce + aead_encrypt(pw_keys.vault_key, lbl_nonce, b"dev", b"")
        ),
        "ik_sig_pub": _b64(sig_kp.public_key),
        "dk_kem_pub": _b64(kem_kp.public_key),
        "device_self_sig": _b64(self_sig),
        "key_backup": {
            "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
            "password_wrapped_vault": _b64(
                pw_nonce + aead_encrypt(pw_keys.vault_key, pw_nonce, vault, b"")
            ),
            "recovery_wrapped_vault": _b64(
                rec_nonce + aead_encrypt(rec_keys.recovery_vault_key, rec_nonce, vault, b"")
            ),
        },
    }
    if invite_code is not None:
        payload["invite_code"] = invite_code
    if server_password is not None:
        payload["server_password"] = server_password
    meta = {
        "device_id": did,
        "sig_kp": sig_kp,
        "kem_kp": kem_kp,
        "pw_keys": pw_keys,
        "rec_keys": rec_keys,
        "vault": vault,
    }
    return payload, meta


def _register(client: TestClient, username: str, **kwargs: Any) -> dict[str, Any]:
    payload, meta = _make_reg_payload(username=username, **kwargs)
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "user_id": UUID(data["user"]["id"]),
        "device_id": UUID(data["device_id"]),
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
        "headers": _bearer(data["access_token"]),
        **meta,
    }


def _set_role(db: _SqliteTestDb, user_id: UUID, role: str) -> None:
    with SyncSession(db.engine) as s:
        u = s.get(User, user_id)
        assert u is not None
        u.role = role
        s.commit()


def _seed_channel(
    db: _SqliteTestDb,
    name: str,
    *,
    is_private: bool = False,
    member_ids: list[UUID] | None = None,
    with_epoch_1: bool = True,
) -> UUID:
    cid = uuid4()
    with SyncSession(db.engine) as s:
        s.add(
            Channel(
                id=cid,
                name=name,
                type="campfire",
                position=0,
                is_private=is_private,
                current_key_epoch=1,
                scene_id="forest_camp_v1",
                max_occupants=16,
            )
        )
        s.flush()
        if with_epoch_1:
            s.add(
                ChannelKeyEpoch(
                    channel_id=cid,
                    epoch=1,
                    created_by_device_id=uuid4(),
                    rotation_reason="initial",
                )
            )
        for uid in member_ids or []:
            s.add(ChannelMember(channel_id=cid, user_id=uid))
        s.commit()
    return cid


def _collect_until_type(ws: Any, expected: str, *, max_frames: int = 12) -> dict[str, Any]:
    for _ in range(max_frames):
        msg = ws.receive_json()
        if msg.get("type") == expected:
            return msg
    raise AssertionError(f"Did not receive WS event {expected!r}")


def _make_msg_payload(
    channel_id: UUID,
    user: dict[str, Any],
    *,
    epoch: int = 1,
    reply_to_id: UUID | None = None,
    message_type: str = "default",
) -> dict[str, Any]:
    mid = uuid4()
    enc = encrypt_message(
        cek=os.urandom(32),
        channel_id=str(channel_id),
        obj_uuid=str(mid),
        author_id=str(user["user_id"]),
        epoch=epoch,
        plaintext=b"opaque-ciphertext",
        reply_to_id=str(reply_to_id) if reply_to_id is not None else None,
    )
    sig = sig_sign(
        user["sig_kp"].private_key,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": str(mid),
        "sender_device_id": str(user["device_id"]),
        "epoch": epoch,
        "reply_to_id": str(reply_to_id) if reply_to_id is not None else None,
        "message_type": message_type,
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }


def _make_envelope_item(
    channel_id: UUID,
    epoch: int,
    sender: dict[str, Any],
    recipient: dict[str, Any],
) -> dict[str, str]:
    kem_ct, ss = kem_encapsulate(recipient["kem_kp"].public_key)
    aad = build_cek_envelope_aad(
        str(channel_id), epoch, str(sender["device_id"]), str(recipient["device_id"])
    )
    nonce = os.urandom(12)
    wrapped = nonce + aead_encrypt(ss, nonce, os.urandom(32), aad)
    sig = sig_sign(
        sender["sig_kp"].private_key,
        aad + b"|" + kem_ct + wrapped,
        domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
    )
    return {
        "recipient_device_id": str(recipient["device_id"]),
        "kem_ciphertext": _b64(kem_ct),
        "wrapped_cek": _b64(wrapped),
        "sender_sig": _b64(sig),
    }


# ---------------------------------------------------------------------------
# H1: Epoch rotation & envelope upload RBAC + sender_device_id match
# ---------------------------------------------------------------------------


def test_h1_epoch_and_envelope_rbac_and_sender_device_check() -> None:
    db, _settings, app = _build_env()
    try:
        ch_id = _seed_channel(db, "main")
        with TestClient(app) as client:
            owner = _register(client, "owner")
            member = _register(client, "member")
            _set_role(db, owner["user_id"], "owner")

            # Regular member MUST get 403 on epochs & envelopes.
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/epochs",
                    headers=member["headers"],
                    json={"epoch": 2, "sender_device_id": str(member["device_id"])},
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=member["headers"],
                    json={
                        "epoch": 1,
                        "sender_device_id": str(member["device_id"]),
                        "envelopes": [_make_envelope_item(ch_id, 1, member, owner)],
                    },
                ).status_code
                == 403
            )

            # Owner registering second device, then attempting to upload envelopes claiming
            # the OTHER device_id MUST be rejected 403.
            dev2 = uuid4()
            sig2 = sig_keygen()
            kem2 = kem_keygen()
            self_sig2 = sig_sign(
                sig2.private_key,
                build_device_self_sig_message(dev2, sig2.public_key, kem2.public_key),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            assert (
                client.post(
                    "/api/v1/keys/devices",
                    headers=owner["headers"],
                    json={
                        "device_id": str(dev2),
                        "device_label_ciphertext": _b64(b"device-2-label-ct"),
                        "ik_sig_pub": _b64(sig2.public_key),
                        "dk_kem_pub": _b64(kem2.public_key),
                        "device_self_sig": _b64(self_sig2),
                    },
                ).status_code
                == 201
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=owner["headers"],
                    json={
                        "epoch": 1,
                        "sender_device_id": str(dev2),
                        "envelopes": [_make_envelope_item(ch_id, 1, owner, member)],
                    },
                ).status_code
                == 403
            )

            # Owner with matching device_id succeeds.
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/epochs",
                    headers=owner["headers"],
                    json={"epoch": 2, "sender_device_id": str(owner["device_id"])},
                ).status_code
                == 201
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=owner["headers"],
                    json={
                        "epoch": 2,
                        "sender_device_id": str(owner["device_id"]),
                        "envelopes": [_make_envelope_item(ch_id, 2, owner, member)],
                    },
                ).status_code
                == 201
            )
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# H2: Global uniqueness on UserIdentityKey.device_id
# ---------------------------------------------------------------------------


def test_h2_global_device_id_uniqueness_returns_409() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register(client, "alice")
            shared_did = alice["device_id"]

            # Registering a new user with Alice's device_id -> 409
            bob_payload, _ = _make_reg_payload(username="bob", device_id=shared_did)
            assert client.post("/api/v1/auth/register", json=bob_payload).status_code == 409

            # Valid Bob registering Alice's device_id via /keys/devices -> 409
            bob = _register(client, "bob")
            sig_b = sig_keygen()
            kem_b = kem_keygen()
            self_b = sig_sign(
                sig_b.private_key,
                build_device_self_sig_message(shared_did, sig_b.public_key, kem_b.public_key),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            assert (
                client.post(
                    "/api/v1/keys/devices",
                    headers=bob["headers"],
                    json={
                        "device_id": str(shared_did),
                        "device_label_ciphertext": _b64(b"stolen-did"),
                        "ik_sig_pub": _b64(sig_b.public_key),
                        "dk_kem_pub": _b64(kem_b.public_key),
                        "device_self_sig": _b64(self_b),
                    },
                ).status_code
                == 409
            )

            # Bob trying to login claiming Alice's device_id -> 409
            login_resp = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "bob",
                    "auth_secret_b64": _b64(bob["pw_keys"].auth_secret),
                    "device_id": str(shared_did),
                },
            )
            assert login_resp.status_code == 409
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# H3: Immediate JWT & WS revocation on non-ban kick, logout, recovery, and exp
# ---------------------------------------------------------------------------


def test_h3_immediate_jwt_and_ws_revocation_on_kick_logout_and_recovery() -> None:
    db, settings, app = _build_env()
    try:
        ch_id = _seed_channel(db, "camp")
        with TestClient(app) as client:
            owner = _register(client, "owner")
            alice = _register(client, "alice")
            bob = _register(client, "bob")
            _set_role(db, owner["user_id"], "owner")

            # 1. Non-ban kick invalidates alice's JWT immediately (join + WS).
            with client.websocket_connect("/api/v1/ws") as alice_ws:
                alice_ws.send_json({"type": "auth", "token": alice["access_token"]})
                assert alice_ws.receive_json()["type"] == "auth_ok"

                kick = client.post(
                    f"/api/v1/channels/{ch_id}/moderation/kick",
                    headers=owner["headers"],
                    json={"target_user_id": str(alice["user_id"]), "ban": False},
                )
                assert kick.status_code == 200
                with pytest.raises(WebSocketDisconnect) as exc_kick:
                    _collect_until_type(alice_ws, "never")
                assert exc_kick.value.code == 4403

            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/join", headers=alice["headers"]
                ).status_code
                == 401
            )
            with client.websocket_connect("/api/v1/ws") as alice_ws2:
                alice_ws2.send_json({"type": "auth", "token": alice["access_token"]})
                with pytest.raises(WebSocketDisconnect) as exc_ws2:
                    alice_ws2.receive_text()
                assert exc_ws2.value.code == 4401

            # 2. Logout invalidates bob's JWT immediately & closes open WS with 4401.
            with client.websocket_connect("/api/v1/ws") as bob_ws:
                bob_ws.send_json({"type": "auth", "token": bob["access_token"]})
                assert bob_ws.receive_json()["type"] == "auth_ok"
                assert client.post("/api/v1/auth/logout", headers=bob["headers"]).status_code == 204
                with pytest.raises(WebSocketDisconnect) as exc_lo:
                    _collect_until_type(bob_ws, "never")
                assert exc_lo.value.code == 4401

            assert client.get("/api/v1/auth/me", headers=bob["headers"]).status_code == 401

            # 3. Recovery reset invalidates JWTs & closes open WS with 4401.
            carol = _register(client, "carol")
            with client.websocket_connect("/api/v1/ws") as carol_ws:
                carol_ws.send_json({"type": "auth", "token": carol["access_token"]})
                assert carol_ws.receive_json()["type"] == "auth_ok"

                chal = client.post(
                    "/api/v1/auth/recovery/challenge",
                    json={
                        "username": "carol",
                        "recovery_auth_secret_b64": _b64(carol["rec_keys"].recovery_auth_secret),
                    },
                )
                assert chal.status_code == 200
                cd = chal.json()
                new_salt = os.urandom(16)
                new_pw = derive_password_keys(b"new-carol-password-123", new_salt)
                new_nonce = os.urandom(12)
                new_vault_blob = new_nonce + aead_encrypt(
                    new_pw.vault_key, new_nonce, carol["vault"], b""
                )
                msg = build_recovery_reset_message_v2(
                    cd["challenge_id"],
                    cd["challenge_nonce_b64"],
                    _b64(new_salt),
                    _b64(new_pw.auth_secret),
                    new_vault_blob,
                    dict(DEFAULT_KDF_PARAMS),
                )
                rsig = sig_sign(
                    carol["sig_kp"].private_key,
                    msg,
                    domain_prefix=RECOVERY_RESET_SIG_DOMAIN_V2,
                )
                comp = client.post(
                    "/api/v1/auth/recovery/complete",
                    json={
                        "challenge_id": cd["challenge_id"],
                        "device_id": str(carol["device_id"]),
                        "new_auth_salt_b64": _b64(new_salt),
                        "new_auth_secret_b64": _b64(new_pw.auth_secret),
                        "new_password_wrapped_vault": _b64(new_vault_blob),
                        "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                        "signature_b64": _b64(rsig),
                    },
                )
                assert comp.status_code == 200
                with pytest.raises(WebSocketDisconnect) as exc_rec:
                    _collect_until_type(carol_ws, "never")
                assert exc_rec.value.code == 4401

            assert client.get("/api/v1/auth/me", headers=carol["headers"]).status_code == 401

            # 4. Short-lived JWT closes open WS automatically with 4401 when exp passes.
            dave = _register(client, "dave")
            with SyncSession(db.engine) as s:
                sess = s.execute(
                    select(Session).where(Session.user_id == dave["user_id"])
                ).scalar_one()
                sess_id = sess.id
            short_tok, _ = create_access_token(
                secret_key_bytes=settings.secret_key_bytes,
                user_id=dave["user_id"],
                device_id=dave["device_id"],
                session_id=sess_id,
                role="member",
                ttl_seconds=1,
            )
            with client.websocket_connect("/api/v1/ws") as dave_ws:
                dave_ws.send_json({"type": "auth", "token": short_tok})
                assert dave_ws.receive_json()["type"] == "auth_ok"
                with pytest.raises(WebSocketDisconnect) as exc_exp:
                    _collect_until_type(dave_ws, "never", max_frames=20)
                assert exc_exp.value.code == 4401
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# H4: IP-only rate limit & LRU eviction
# ---------------------------------------------------------------------------


def test_h4_ip_only_login_rate_limit_and_lru_eviction() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            fake_secret = _b64(os.urandom(32))
            statuses = [
                client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": f"spray_{i}",
                        "auth_secret_b64": fake_secret,
                        "device_id": str(uuid4()),
                    },
                ).status_code
                for i in range(31)
            ]
            assert all(code == 401 for code in statuses[:30])
            assert statuses[30] == 429
    finally:
        db.dispose()

    # Verify LRU eviction keeps an active locked-out key intact over older idle keys.
    limiter = SlidingWindowRateLimiter(max_keys=3)
    limiter.check("idle_old", limit=5, window_seconds=60)
    limiter.check("locked", limit=1, window_seconds=60)
    limiter.check("idle_mid", limit=5, window_seconds=60)
    # Touch "locked" (raises 429 and refreshes MRU position).
    with pytest.raises(Exception) as exc_info:
        limiter.check("locked", limit=1, window_seconds=60)
    assert getattr(exc_info.value, "status_code", None) == 429
    # Inserting a new key should evict "idle_old" (LRU), NOT "locked".
    limiter.check("new_key", limit=5, window_seconds=60)
    with pytest.raises(Exception) as exc_info2:
        limiter.check("locked", limit=1, window_seconds=60)
    assert getattr(exc_info2.value, "status_code", None) == 429


# ---------------------------------------------------------------------------
# M2: No username enumeration in POST /auth/register
# ---------------------------------------------------------------------------


def test_m2_register_blocks_username_enumeration_without_invite() -> None:
    db, _settings, app = _build_env(require_invite=True)
    try:
        with SyncSession(db.engine) as s:
            s.add(
                Invite(
                    id=uuid4(),
                    code_hash=hash_invite_code("valid-inv-1"),
                    code_prefix=invite_code_prefix("valid-inv-1"),
                    grants_role="member",
                    max_uses=1,
                    use_count=0,
                )
            )
            s.commit()

        with TestClient(app) as client:
            _register(client, "takenuser", invite_code="valid-inv-1")

            p_existing, _ = _make_reg_payload(username="takenuser", invite_code="bad-code")
            p_missing, _ = _make_reg_payload(username="freshuser", invite_code="bad-code")
            r_existing = client.post("/api/v1/auth/register", json=p_existing)
            r_missing = client.post("/api/v1/auth/register", json=p_missing)
            assert r_existing.status_code == 403
            assert r_missing.status_code == 403
            assert r_existing.json() == r_missing.json()
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# M3: Fail closed on unregistered device_id
# ---------------------------------------------------------------------------


def test_m3_fail_closed_on_unregistered_or_deleted_device_id() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register(client, "alice")

            # Login with unknown device_id and no key bundle -> 422
            bad_login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(uuid4()),
                },
            )
            assert bad_login.status_code == 422

            # Delete Alice's UserIdentityKey row -> existing JWT MUST fail 401 & WS 4401.
            with SyncSession(db.engine) as s:
                row = s.execute(
                    select(UserIdentityKey).where(
                        UserIdentityKey.device_id == alice["device_id"]
                    )
                ).scalar_one()
                s.delete(row)
                s.commit()

            assert client.get("/api/v1/auth/me", headers=alice["headers"]).status_code == 401
            assert (
                client.post(
                    "/api/v1/auth/refresh",
                    json={"refresh_token": alice["refresh_token"]},
                ).status_code
                == 401
            )
            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": alice["access_token"]})
                with pytest.raises(WebSocketDisconnect) as exc_ws:
                    ws.receive_text()
                assert exc_ws.value.code == 4401
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# M4: Global ban CEK rotation + private-channel kick removal
# ---------------------------------------------------------------------------


def test_m4_ban_emits_rotation_for_all_channels_and_private_kick_removes_member() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register(client, "owner")
            target_kick = _register(client, "kicked")
            target_ban = _register(client, "banned")
            _set_role(db, owner["user_id"], "owner")

            ch_pub_a = _seed_channel(db, "pub-a", is_private=False)
            ch_pub_b = _seed_channel(db, "pub-b", is_private=False)
            ch_priv = _seed_channel(
                db,
                "priv-c",
                is_private=True,
                member_ids=[owner["user_id"], target_kick["user_id"], target_ban["user_id"]],
            )

            # Non-ban kick in private channel removes ChannelMember row.
            r_kick = client.post(
                f"/api/v1/channels/{ch_priv}/moderation/kick",
                headers=owner["headers"],
                json={"target_user_id": str(target_kick["user_id"]), "ban": False},
            )
            assert r_kick.status_code == 200
            with SyncSession(db.engine) as s:
                assert s.get(ChannelMember, (ch_priv, target_kick["user_id"])) is None

            # Ban on ch_pub_a emits cek_rotation_required for ch_pub_a, ch_pub_b, AND ch_priv.
            with client.websocket_connect("/api/v1/ws") as owner_ws:
                owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert owner_ws.receive_json()["type"] == "auth_ok"

                r_ban = client.post(
                    f"/api/v1/channels/{ch_pub_a}/moderation/kick",
                    headers=owner["headers"],
                    json={"target_user_id": str(target_ban["user_id"]), "ban": True},
                )
                assert r_ban.status_code == 200

                expected_rotated = {str(ch_pub_a), str(ch_pub_b), str(ch_priv)}
                rotated_channels: set[str] = set()
                for _ in range(30):
                    evt = owner_ws.receive_json()
                    if evt.get("type") == "cek_rotation_required":
                        rotated_channels.add(evt["payload"]["channel_id"])
                        if expected_rotated.issubset(rotated_channels):
                            break
                assert expected_rotated.issubset(rotated_channels)

            with SyncSession(db.engine) as s:
                assert s.get(ChannelMember, (ch_priv, target_ban["user_id"])) is None
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# L3: Variable-length server_password verification
# ---------------------------------------------------------------------------


def test_l3_server_password_non_32_bytes_works() -> None:
    db, _settings, app = _build_env()
    try:
        with SyncSession(db.engine) as s:
            s.add(
                ServerSettings(
                    id=1,
                    community_name="Camp",
                    require_invite=False,
                    server_password_hash=hash_plain_password("my-camp-pass-123"),
                    server_sig_public_key=b"\x01" * 1984,
                )
            )
            s.commit()

        with TestClient(app) as client:
            bad_p, _ = _make_reg_payload(username="wrongpw", server_password="wrong")
            assert client.post("/api/v1/auth/register", json=bad_p).status_code == 403

            good_p, _ = _make_reg_payload(username="goodpw", server_password="my-camp-pass-123")
            assert client.post("/api/v1/auth/register", json=good_p).status_code == 201
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# L6: post_message hardening
# ---------------------------------------------------------------------------


def test_l6_post_message_hardening() -> None:
    db, _settings, app = _build_env()
    try:
        ch_a = _seed_channel(db, "alpha", with_epoch_1=True)
        ch_b = _seed_channel(db, "beta", with_epoch_1=True)
        ch_no_epoch = _seed_channel(db, "no-epoch", with_epoch_1=False)
        with TestClient(app) as client:
            owner = _register(client, "owner")
            member = _register(client, "member")
            _set_role(db, owner["user_id"], "owner")

            # member cannot send message_type="system"
            assert (
                client.post(
                    f"/api/v1/channels/{ch_a}/messages",
                    headers=member["headers"],
                    json=_make_msg_payload(ch_a, member, message_type="system"),
                ).status_code
                == 403
            )
            # owner can send message_type="system"
            sys_resp = client.post(
                f"/api/v1/channels/{ch_a}/messages",
                headers=owner["headers"],
                json=_make_msg_payload(ch_a, owner, message_type="system"),
            )
            assert sys_resp.status_code == 201
            msg_in_a = UUID(sys_resp.json()["id"])

            # Invalid epoch (> current_key_epoch) rejected 400
            assert (
                client.post(
                    f"/api/v1/channels/{ch_a}/messages",
                    headers=member["headers"],
                    json=_make_msg_payload(ch_a, member, epoch=9),
                ).status_code
                == 400
            )
            # Uncreated epoch row rejected 400
            assert (
                client.post(
                    f"/api/v1/channels/{ch_no_epoch}/messages",
                    headers=member["headers"],
                    json=_make_msg_payload(ch_no_epoch, member, epoch=1),
                ).status_code
                == 400
            )
            # Cross-channel reply_to_id rejected 400
            assert (
                client.post(
                    f"/api/v1/channels/{ch_b}/messages",
                    headers=member["headers"],
                    json=_make_msg_payload(ch_b, member, reply_to_id=msg_in_a),
                ).status_code
                == 400
            )
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# L7 & L8: Avatar recipe hardening & expired toast clearing
# ---------------------------------------------------------------------------


def test_l7_avatar_hardening_and_l8_toast_expiry() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register(client, "alice")

            for bad_asset in ("/etc/passwd", "hats\\evil"):
                assert (
                    client.post(
                        "/api/v1/avatars/presets",
                        headers=alice["headers"],
                        json={
                            "name": "bad",
                            "recipe_json": {
                                "schema_version": 1,
                                "rig": "humanoid_v1",
                                "archetype": "camper",
                                "slots": {"hat": bad_asset},
                                "tints": {},
                            },
                        },
                    ).status_code
                    == 422
                )

            for i in range(32):
                r = client.post(
                    "/api/v1/avatars/presets",
                    headers=alice["headers"],
                    json={
                        "name": f"preset-{i}",
                        "recipe_json": {
                            "schema_version": 1,
                            "rig": "humanoid_v1",
                            "archetype": "camper",
                            "slots": {},
                            "tints": {},
                        },
                    },
                )
                assert r.status_code == 201
            r_33 = client.post(
                "/api/v1/avatars/presets",
                headers=alice["headers"],
                json={
                    "name": "overflow",
                    "recipe_json": {
                        "schema_version": 1,
                        "rig": "humanoid_v1",
                        "archetype": "camper",
                        "slots": {},
                        "tints": {},
                    },
                },
            )
            assert r_33.status_code == 409
    finally:
        db.dispose()

    # L8: Expired toast cleared lazily in snapshot().
    async def _check_toast() -> None:
        mgr = RoomStateManager()
        cid = uuid4()
        uid = uuid4()
        await mgr.mark_joined(cid, uid, max_occupants=16)
        past = datetime.now(UTC) - timedelta(seconds=5)
        await mgr.set_toast(cid, uid, True, expires_at=past)
        snap = await mgr.snapshot(cid, 16)
        assert snap["toast_user_id"] is None
        assert snap["toast"] is None
        assert snap["occupants"][0]["toast_active"] is False

    asyncio.run(_check_toast())

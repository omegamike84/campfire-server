"""Phase 2 Track 2A tests: RFC 6238 TOTP MFA, backup codes, claim-account, email & reset."""

from __future__ import annotations

import base64
import os
import secrets
import time
from contextlib import asynccontextmanager
from typing import Any
from unittest.mock import AsyncMock, patch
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
    ModerationLog,
    PasswordResetToken,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
    UserMfaBackupCode,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    aead_encrypt,
    derive_password_keys,
    derive_recovery_keys,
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
)
from campfire_server.security.totp import (
    build_otpauth_uri,
    compute_email_lookup_hmac,
    compute_totp,
    create_pending_enrollment_token,
    decrypt_email,
    decrypt_totp_secret,
    generate_backup_codes,
    generate_totp_secret,
    hash_backup_code,
    normalize_backup_code,
    parse_pending_enrollment_token,
    verify_backup_code_hash,
    verify_totp,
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

    def sync_session(self) -> SyncSession:
        return SyncSession(self.engine)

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


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _build_env(**settings_overrides: Any):
    db = _SqliteTestDb()
    defaults: dict[str, Any] = {
        "secret_key": secrets.token_hex(32),
        "dev_mode": False,
        "require_invite": False,
        "community_name": "Campfire MFA Test",
        "home_domain": "mfa.test",
        "livekit_public_url": "wss://mfa.test/livekit",
        "livekit_api_key": "lkkey",
        "livekit_api_secret": "lksecret-campfire-test-32bytes-minimum",
        "log_level": "WARNING",
    }
    defaults.update(settings_overrides)
    settings = Settings(**defaults)
    app = create_app(
        settings,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKit(),
        room_manifests=RoomManifestRegistry(),
        room_state=RoomStateManager(),
        ws_hub=AppWsHub(),
    )
    app.state.rate_limiter = SlidingWindowRateLimiter()
    return db, settings, app


def _make_device_bundle() -> dict[str, Any]:
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    did = uuid4()
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(did, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    return {
        "device_id": str(did),
        "device_label_ciphertext": _b64(os.urandom(32)),
        "ik_sig_pub": _b64(sig_kp.public_key),
        "dk_kem_pub": _b64(kem_kp.public_key),
        "device_self_sig": _b64(self_sig),
        "_sig_kp": sig_kp,
        "_kem_kp": kem_kp,
        "_did": did,
    }


def _make_reg_payload(
    username: str,
    password: str = "pw-test-12345",  # noqa: S107
    recovery_key: str = "rec-test-12345",
) -> tuple[dict[str, Any], dict[str, Any]]:
    dev = _make_device_bundle()
    auth_salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(password.encode(), auth_salt)
    rec_keys = derive_recovery_keys(recovery_key.encode(), rec_salt)
    vault = os.urandom(32)
    pw_nonce = os.urandom(12)
    rec_nonce = os.urandom(12)
    payload = {
        "username": username,
        "display_name": username.title(),
        "auth_salt": _b64(auth_salt),
        "auth_secret_b64": _b64(pw_keys.auth_secret),
        "recovery_salt": _b64(rec_salt),
        "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
        "device_id": dev["device_id"],
        "device_label_ciphertext": dev["device_label_ciphertext"],
        "ik_sig_pub": dev["ik_sig_pub"],
        "dk_kem_pub": dev["dk_kem_pub"],
        "device_self_sig": dev["device_self_sig"],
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
    return payload, {
        "device_id": dev["_did"],
        "pw_keys": pw_keys,
        "rec_keys": rec_keys,
    }


def _register(client: TestClient, username: str) -> dict[str, Any]:
    payload, meta = _make_reg_payload(username)
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return {
        "user_id": UUID(body["user"]["id"]),
        "access_token": body["access_token"],
        "refresh_token": body["refresh_token"],
        "headers": _bearer(body["access_token"]),
        **meta,
    }


def _set_role(db: _SqliteTestDb, user_id: UUID, role: str) -> None:
    with db.sync_session() as s:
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
) -> UUID:
    cid = uuid4()
    with db.sync_session() as s:
        s.add(
            Channel(
                id=cid,
                name=name,
                type="text",
                position=0,
                is_private=is_private,
                current_key_epoch=1,
                max_occupants=16,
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
        for uid in member_ids or []:
            s.add(ChannelMember(channel_id=cid, user_id=uid))
        s.commit()
    return cid


def _collect_until(ws: Any, expected: str, *, max_frames: int = 20) -> dict[str, Any]:
    for _ in range(max_frames):
        frame = ws.receive_json()
        if frame.get("type") == expected:
            return frame
    raise AssertionError(f"Did not receive {expected!r}")


# ---------------------------------------------------------------------------
# 1. Pure-Python RFC 6238 TOTP & helper unit tests
# ---------------------------------------------------------------------------


def test_rfc6238_sha1_vectors_and_replay_rejection() -> None:
    # RFC 6238 Appendix B secret: b"12345678901234567890"
    secret_b32 = base64.b32encode(b"12345678901234567890").decode("ascii")
    vectors = [
        (59, "287082"),
        (1111111109, "081804"),
        (1111111111, "050471"),
        (1234567890, "005924"),
        (2000000000, "279037"),
        (20000000000, "353130"),
    ]
    for ts, expected_6 in vectors:
        assert compute_totp(secret_b32, ts // 30) == expected_6
        ok, step = verify_totp(secret_b32, expected_6, now=float(ts), window=0)
        assert ok is True
        assert step == ts // 30
        # Replay within same step strictly rejected.
        ok_replay, step_replay = verify_totp(
            secret_b32, expected_6, now=float(ts), window=1, last_used_step=step
        )
        assert ok_replay is False
        assert step_replay is None

    # Window tolerance ±1 accepted when step > last_used_step.
    ts = 2000000000
    prev_code = compute_totp(secret_b32, (ts // 30) - 1)
    ok_prev, prev_step = verify_totp(secret_b32, prev_code, now=float(ts), window=1)
    assert ok_prev is True
    assert prev_step == (ts // 30) - 1
    # But rejected if last_used_step >= prev_step.
    ok_old, _ = verify_totp(
        secret_b32, prev_code, now=float(ts), window=1, last_used_step=ts // 30
    )
    assert ok_old is False

    # Reject non-6-digit codes.
    assert verify_totp(secret_b32, "12345", now=float(ts)) == (False, None)
    assert verify_totp(secret_b32, "abcdef", now=float(ts)) == (False, None)

    uri = build_otpauth_uri(secret_b32, "alice@test", "Campfire & Friends")
    assert uri.startswith("otpauth://totp/Campfire%20%26%20Friends:alice%40test?")
    assert f"secret={secret_b32}" in uri
    assert "issuer=Campfire%20%26%20Friends" in uri


def test_pending_token_isolation_backup_codes_and_email_crypto() -> None:
    master = secrets.token_bytes(32)
    u1, u2 = uuid4(), uuid4()
    s1, s2 = generate_totp_secret(), generate_totp_secret()
    assert len(s1) == 32 and "=" not in s1

    t1 = create_pending_enrollment_token(master, u1, s1, ttl_seconds=60, now=1000)
    t2 = create_pending_enrollment_token(master, u1, s2, ttl_seconds=60, now=1000)
    assert parse_pending_enrollment_token(master, u1, t1, now=1010) == s1
    assert parse_pending_enrollment_token(master, u1, t2, now=1010) == s2
    with pytest.raises(ValueError, match="Invalid pending MFA"):
        parse_pending_enrollment_token(master, u2, t1, now=1010)
    with pytest.raises(ValueError, match="expired"):
        parse_pending_enrollment_token(master, u1, t1, now=1061)

    codes = generate_backup_codes()
    assert len(codes) == 10
    assert len(set(codes)) == 10
    sample = codes[0]
    assert len(sample) == 9 and sample[4] == "-"
    digest = hash_backup_code(master, u1, sample)
    assert verify_backup_code_hash(master, u1, sample.lower().replace("-", " "), digest) is True
    assert normalize_backup_code(f"  {sample.lower()} ") == sample.replace("-", "")
    assert verify_backup_code_hash(master, u2, sample, digest) is False

    h1 = compute_email_lookup_hmac(master, "  Alice@Example.ORG ")
    h2 = compute_email_lookup_hmac(master, "alice@example.org")
    assert h1 == h2 and len(h1) == 48


# ---------------------------------------------------------------------------
# 2. Full MFA API lifecycle, replay rejection, backup codes & rate limit
# ---------------------------------------------------------------------------


def test_mfa_enroll_confirm_login_backup_recovery_disable_and_ratelimit() -> None:
    db, settings, app = _build_env()
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info")
            assert info.status_code == 200
            assert "mfa_totp" in info.json()["capabilities"]
            assert "smtp_reset" not in info.json()["capabilities"]

            alice = _register(client, "alice")
            # Enroll does NOT set mfa_enabled=True yet.
            enroll = client.post("/api/v1/auth/mfa/enroll", headers=alice["headers"])
            assert enroll.status_code == 200
            ed = enroll.json()
            assert "secret_b32" in ed and "otpauth_uri" in ed and "pending_enrollment_token" in ed
            status_before = client.get("/api/v1/auth/mfa/status", headers=alice["headers"]).json()
            assert status_before["mfa_enabled"] is False
            assert status_before["backup_codes_remaining"] == 0

            # Confirm with current step code.
            now_step = int(time.time() // 30)
            code_0 = compute_totp(ed["secret_b32"], now_step)
            confirm = client.post(
                "/api/v1/auth/mfa/confirm",
                headers=alice["headers"],
                json={
                    "pending_enrollment_token": ed["pending_enrollment_token"],
                    "totp_code": code_0,
                },
            )
            assert confirm.status_code == 200, confirm.text
            codes = confirm.json()["backup_codes"]
            assert len(codes) == 10

            # Zero plaintext TOTP secret or backup codes in DB.
            with db.sync_session() as s:
                u = s.get(User, alice["user_id"])
                assert u is not None and u.mfa_enabled is True
                assert u.totp_secret_enc is not None
                assert ed["secret_b32"].encode() not in u.totp_secret_enc
                assert decrypt_totp_secret(settings.secret_key_bytes, u.id, u.totp_secret_enc) == (
                    ed["secret_b32"]
                )
                bc_rows = (
                    s.execute(
                        select(UserMfaBackupCode).where(
                            UserMfaBackupCode.user_id == alice["user_id"]
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(bc_rows) == 10
                stored_hashes = {r.code_hash for r in bc_rows}
                assert all(c not in stored_hashes for c in codes)

            # Login without MFA code -> 401 mfa_required.
            no_code = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(alice["device_id"]),
                },
            )
            assert no_code.status_code == 401
            assert no_code.json() == {"detail": "mfa_required", "mfa_required": True}

            # Replaying the exact step used during confirm MUST fail.
            replay = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(alice["device_id"]),
                    "totp_code": code_0,
                },
            )
            assert replay.status_code == 401

            # Advance last_used_step back by 1 in DB to simulate next 30s tick.
            with db.sync_session() as s:
                u = s.get(User, alice["user_id"])
                assert u is not None
                u.mfa_last_used_step = now_step - 1
                s.commit()

            # Valid TOTP login succeeds.
            totp_login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(alice["device_id"]),
                    "totp_code": code_0,
                },
            )
            assert totp_login.status_code == 200, totp_login.text

            # Backup code login succeeds once, then fails on reuse.
            bc_0 = codes[0]
            bc_login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(alice["device_id"]),
                    "backup_code": bc_0.lower().replace("-", " "),
                },
            )
            assert bc_login.status_code == 200
            bc_reuse = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(alice["device_id"]),
                    "backup_code": bc_0,
                },
            )
            assert bc_reuse.status_code == 401

            st = client.get("/api/v1/auth/mfa/status", headers=alice["headers"]).json()
            assert st["backup_codes_remaining"] == 9

            # Recovery challenge enforces MFA (reset limiter after prior 5 MFA checks above).
            app.state.rate_limiter.reset()
            rec_no_mfa = client.post(
                "/api/v1/auth/recovery/challenge",
                json={
                    "username": "alice",
                    "recovery_auth_secret_b64": _b64(alice["rec_keys"].recovery_auth_secret),
                },
            )
            assert rec_no_mfa.status_code == 401
            assert rec_no_mfa.json() == {"detail": "mfa_required", "mfa_required": True}
            rec_ok = client.post(
                "/api/v1/auth/recovery/challenge",
                json={
                    "username": "alice",
                    "recovery_auth_secret_b64": _b64(alice["rec_keys"].recovery_auth_secret),
                    "backup_code": codes[1],
                },
            )
            assert rec_ok.status_code == 200

            # Regenerate backup codes invalidates old unused codes.
            with db.sync_session() as s:
                u = s.get(User, alice["user_id"])
                assert u is not None
                u.mfa_last_used_step = now_step - 2
                s.commit()
            app.state.rate_limiter.reset()
            regen = client.post(
                "/api/v1/auth/mfa/backup-codes/regenerate",
                headers=alice["headers"],
                json={"totp_code": code_0},
            )
            assert regen.status_code == 200
            new_codes = regen.json()["backup_codes"]
            assert len(new_codes) == 10
            assert new_codes != codes

            old_bc = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(alice["device_id"]),
                    "backup_code": codes[2],
                },
            )
            assert old_bc.status_code == 401

            # Per-user MFA verification rate limit (5 attempts / 300s -> 429).
            app.state.rate_limiter.reset()
            rate_statuses = [
                client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": "alice",
                        "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                        "device_id": str(alice["device_id"]),
                        "totp_code": "000000",
                    },
                ).status_code
                for _ in range(6)
            ]
            assert all(c == 401 for c in rate_statuses[:5])
            assert rate_statuses[5] == 429

            # Disable MFA with auth_secret + backup code clears secret & codes.
            app.state.rate_limiter.reset()
            dis = client.post(
                "/api/v1/auth/mfa/disable",
                headers=alice["headers"],
                json={
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "backup_code": new_codes[0],
                },
            )
            assert dis.status_code == 200
            assert dis.json() == {"mfa_enabled": False}
            st_after = client.get("/api/v1/auth/mfa/status", headers=alice["headers"]).json()
            assert st_after["mfa_enabled"] is False
            assert st_after["backup_codes_remaining"] == 0
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 3. require_mfa_for_staff & admin reset-mfa
# ---------------------------------------------------------------------------


def test_require_mfa_for_staff_and_admin_reset_mfa() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register(client, "owner")
            mod = _register(client, "mod")
            member = _register(client, "member")
            _set_role(db, owner["user_id"], "owner")
            _set_role(db, mod["user_id"], "moderator")

            # Enable require_mfa_for_staff.
            with db.sync_session() as s:
                ss = s.get(ServerSettings, 1)
                assert ss is not None
                ss.require_mfa_for_staff = True
                s.commit()

            # Unenrolled owner can login (with flag), cannot hit /admin/*, CAN enroll MFA.
            login_o = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "owner",
                    "auth_secret_b64": _b64(owner["pw_keys"].auth_secret),
                    "device_id": str(owner["device_id"]),
                },
            )
            assert login_o.status_code == 200
            assert login_o.json()["mfa_enrollment_required"] is True
            o_headers = _bearer(login_o.json()["access_token"])

            blocked = client.get("/api/v1/admin/users", headers=o_headers)
            assert blocked.status_code == 403
            assert blocked.json()["detail"] == "mfa_enrollment_required"

            # Enroll & confirm MFA for owner.
            en = client.post("/api/v1/auth/mfa/enroll", headers=o_headers).json()
            step = int(time.time() // 30)
            cf = client.post(
                "/api/v1/auth/mfa/confirm",
                headers=o_headers,
                json={
                    "pending_enrollment_token": en["pending_enrollment_token"],
                    "totp_code": compute_totp(en["secret_b32"], step),
                },
            )
            assert cf.status_code == 200
            assert client.get("/api/v1/admin/users", headers=o_headers).status_code == 200

            # Staff cannot disable MFA while require_mfa_for_staff is True.
            dis_blocked = client.post(
                "/api/v1/auth/mfa/disable",
                headers=o_headers,
                json={
                    "auth_secret_b64": _b64(owner["pw_keys"].auth_secret),
                    "backup_code": cf.json()["backup_codes"][0],
                },
            )
            assert dis_blocked.status_code == 403

            # Enroll member in MFA, then test admin reset-mfa.
            em = client.post("/api/v1/auth/mfa/enroll", headers=member["headers"]).json()
            cm = client.post(
                "/api/v1/auth/mfa/confirm",
                headers=member["headers"],
                json={
                    "pending_enrollment_token": em["pending_enrollment_token"],
                    "totp_code": compute_totp(em["secret_b32"], step),
                },
            )
            assert cm.status_code == 200

            # Moderator cannot reset MFA.
            assert (
                client.post(
                    f"/api/v1/admin/users/{member['user_id']}/reset-mfa",
                    headers=mod["headers"],
                ).status_code
                == 403
            )
            # Owner cannot self-reset via admin endpoint.
            assert (
                client.post(
                    f"/api/v1/admin/users/{owner['user_id']}/reset-mfa",
                    headers=o_headers,
                ).status_code
                == 400
            )

            # Owner resets member MFA with revoke_sessions=True -> disconnects WS 4401.
            with client.websocket_connect("/api/v1/ws") as mws:
                mws.send_json({"type": "auth", "token": member["access_token"]})
                assert mws.receive_json()["type"] == "auth_ok"
                rst = client.post(
                    f"/api/v1/admin/users/{member['user_id']}/reset-mfa",
                    headers=o_headers,
                    json={"reason": "Lost authenticator", "revoke_sessions": True},
                )
                assert rst.status_code == 200
                assert rst.json()["mfa_enabled"] is False
                assert rst.json()["sessions_revoked"] >= 1
                with pytest.raises(WebSocketDisconnect) as exc_ws:
                    _collect_until(mws, "never")
                assert exc_ws.value.code == 4401

            with db.sync_session() as s:
                mu = s.get(User, member["user_id"])
                assert mu is not None
                assert mu.mfa_enabled is False
                assert mu.totp_secret_enc is None
                assert mu.mfa_last_used_step is None
                logs = (
                    s.execute(
                        select(ModerationLog).where(
                            ModerationLog.action == "mfa_reset",
                            ModerationLog.target_user_id == member["user_id"],
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 4. Claim account, encrypted email, SMTP reset & admin reset-token
# ---------------------------------------------------------------------------


def test_claim_account_email_encryption_and_smtp_reset() -> None:
    db, settings, app = _build_env(
        smtp_host="smtp.campfire.test",
        smtp_port=587,
        smtp_user="mailer@campfire.test",
        smtp_password="smtp-test-password",
        smtp_from="noreply@campfire.test",
    )
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info")
            assert info.status_code == 200
            assert "smtp_reset" in info.json()["capabilities"]

            owner = _register(client, "owner")
            _set_role(db, owner["user_id"], "owner")

            # Provision a pending_claim account.
            prov = client.post(
                "/api/v1/admin/users/provision",
                headers=owner["headers"],
                json={"username": "newcamper", "display_name": "New Camper", "role": "member"},
            )
            assert prov.status_code == 201, prov.text
            claim_token = prov.json()["claim_token"]
            provisioned_uid = UUID(prov.json()["user"]["id"])

            # Claim account with full PQ key bundle.
            dev = _make_device_bundle()
            a_salt, r_salt = os.urandom(16), os.urandom(16)
            pw_keys = derive_password_keys(b"claimed-pw-12345", a_salt)
            rec_keys = derive_recovery_keys(b"claimed-rec-12345", r_salt)
            claim_body = {
                "claim_token": claim_token,
                "auth_salt": _b64(a_salt),
                "auth_secret_b64": _b64(pw_keys.auth_secret),
                "recovery_salt": _b64(r_salt),
                "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
                "device_id": dev["device_id"],
                "device_label_ciphertext": dev["device_label_ciphertext"],
                "ik_sig_pub": dev["ik_sig_pub"],
                "dk_kem_pub": dev["dk_kem_pub"],
                "device_self_sig": dev["device_self_sig"],
                "key_backup": {
                    "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                    "password_wrapped_vault": _b64(os.urandom(40)),
                    "recovery_wrapped_vault": _b64(os.urandom(40)),
                },
            }
            claimed = client.post("/api/v1/auth/claim-account", json=claim_body)
            assert claimed.status_code == 200, claimed.text
            assert claimed.json()["user"]["id"] == str(provisioned_uid)
            camper_headers = _bearer(claimed.json()["access_token"])

            # Reusing the claim token MUST fail 401.
            assert client.post("/api/v1/auth/claim-account", json=claim_body).status_code == 401

            # Set email (requires auth_secret).
            bad_pw = client.put(
                "/api/v1/auth/email",
                headers=camper_headers,
                json={
                    "email": "camper@example.org",
                    "auth_secret_b64": _b64(os.urandom(32)),
                },
            )
            assert bad_pw.status_code == 401

            set_em = client.put(
                "/api/v1/auth/email",
                headers=camper_headers,
                json={
                    "email": "  Camper@Example.ORG ",
                    "auth_secret_b64": _b64(pw_keys.auth_secret),
                },
            )
            assert set_em.status_code == 200

            # Duplicate email returns generic 400 (anti-enumeration).
            dup_em = client.put(
                "/api/v1/auth/email",
                headers=owner["headers"],
                json={
                    "email": "camper@example.org",
                    "auth_secret_b64": _b64(owner["pw_keys"].auth_secret),
                },
            )
            assert dup_em.status_code == 400
            assert "already" not in dup_em.json()["detail"].lower()

            # Verify zero plaintext email in DB.
            with db.sync_session() as s:
                cu = s.get(User, provisioned_uid)
                assert cu is not None
                assert cu.email_ciphertext is not None
                assert b"camper@example.org" not in cu.email_ciphertext.lower()
                assert (
                    decrypt_email(settings.secret_key_bytes, cu.id, cu.email_ciphertext)
                    == "camper@example.org"
                )
                assert cu.email_lookup_hmac == compute_email_lookup_hmac(
                    settings.secret_key_bytes, "camper@example.org"
                )

            # SMTP reset request: anti-enumeration for unknown email, sends for known email.
            mock_send = AsyncMock()
            with patch("campfire_server.routers.auth.send_reset_email", mock_send):
                r_unknown = client.post(
                    "/api/v1/auth/smtp-reset/request",
                    json={"email": "nobody@example.org"},
                )
                assert r_unknown.status_code == 200
                assert r_unknown.json() == {"status": "if_configured_email_sent"}
                assert mock_send.await_count == 0

                r_known = client.post(
                    "/api/v1/auth/smtp-reset/request",
                    json={"email": "camper@example.org"},
                )
                assert r_known.status_code == 200
                assert r_known.json() == {"status": "if_configured_email_sent"}
                assert mock_send.await_count == 1
                sent_args = mock_send.await_args.args
                assert sent_args[1] == "camper@example.org"
                assert len(sent_args[2]) >= 32

            # Delete email requires auth_secret_b64 and clears ciphertext & lookup HMAC.
            assert (
                client.request(
                    "DELETE",
                    "/api/v1/auth/email",
                    headers=camper_headers,
                    json={"auth_secret_b64": _b64(os.urandom(32))},
                ).status_code
                == 401
            )
            assert (
                client.request(
                    "DELETE",
                    "/api/v1/auth/email",
                    headers=camper_headers,
                    json={"auth_secret_b64": _b64(pw_keys.auth_secret)},
                ).status_code
                == 204
            )
            with db.sync_session() as s:
                cu = s.get(User, provisioned_uid)
                assert cu is not None
                assert cu.email_ciphertext is None
                assert cu.email_lookup_hmac is None
    finally:
        db.dispose()


def test_admin_reset_token_and_token_reset_complete_revokes_devices_and_enforces_mfa() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register(client, "owner")
            admin = _register(client, "admin")
            alice = _register(client, "alice")
            _set_role(db, owner["user_id"], "owner")
            _set_role(db, admin["user_id"], "admin")

            ch_pub = _seed_channel(db, "public-room", is_private=False)
            ch_priv = _seed_channel(
                db, "secret-room", is_private=True, member_ids=[owner["user_id"], alice["user_id"]]
            )

            # Admin cannot issue reset token for owner.
            assert (
                client.post(
                    f"/api/v1/admin/users/{owner['user_id']}/reset-token",
                    headers=admin["headers"],
                ).status_code
                == 403
            )

            # Enroll MFA on alice.
            en = client.post("/api/v1/auth/mfa/enroll", headers=alice["headers"]).json()
            step = int(time.time() // 30)
            cf = client.post(
                "/api/v1/auth/mfa/confirm",
                headers=alice["headers"],
                json={
                    "pending_enrollment_token": en["pending_enrollment_token"],
                    "totp_code": compute_totp(en["secret_b32"], step),
                },
            )
            assert cf.status_code == 200
            backup_code = cf.json()["backup_codes"][0]

            # Owner issues reset token for alice.
            issued = client.post(
                f"/api/v1/admin/users/{alice['user_id']}/reset-token",
                headers=owner["headers"],
                json={"reason": "Lost password & recovery key"},
            )
            assert issued.status_code == 201
            reset_token = issued.json()["reset_token"]

            # token-reset/complete without MFA code MUST return 401 mfa_required.
            fresh_dev = _make_device_bundle()
            new_a_salt, new_r_salt = os.urandom(16), os.urandom(16)
            new_pw = derive_password_keys(b"new-alice-pw-12345", new_a_salt)
            new_rec = derive_recovery_keys(b"new-alice-rec-12345", new_r_salt)
            reset_payload = {
                "reset_token": reset_token,
                "auth_salt": _b64(new_a_salt),
                "auth_secret_b64": _b64(new_pw.auth_secret),
                "recovery_salt": _b64(new_r_salt),
                "recovery_auth_secret_b64": _b64(new_rec.recovery_auth_secret),
                "device_id": fresh_dev["device_id"],
                "device_label_ciphertext": fresh_dev["device_label_ciphertext"],
                "ik_sig_pub": fresh_dev["ik_sig_pub"],
                "dk_kem_pub": fresh_dev["dk_kem_pub"],
                "device_self_sig": fresh_dev["device_self_sig"],
                "key_backup": {
                    "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                    "password_wrapped_vault": _b64(os.urandom(40)),
                    "recovery_wrapped_vault": _b64(os.urandom(40)),
                },
            }
            missing_mfa = client.post("/api/v1/auth/token-reset/complete", json=reset_payload)
            assert missing_mfa.status_code == 401
            assert missing_mfa.json() == {"detail": "mfa_required", "mfa_required": True}

            # Complete reset with backup code while owner & alice have active WS connections.
            reset_payload["backup_code"] = backup_code
            with (
                client.websocket_connect("/api/v1/ws") as owner_ws,
                client.websocket_connect("/api/v1/ws") as alice_ws,
            ):
                owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert owner_ws.receive_json()["type"] == "auth_ok"
                alice_ws.send_json({"type": "auth", "token": alice["access_token"]})
                assert alice_ws.receive_json()["type"] == "auth_ok"

                done = client.post("/api/v1/auth/token-reset/complete", json=reset_payload)
                assert done.status_code == 200, done.text
                assert done.json()["device_id"] == fresh_dev["device_id"]

                # Alice's old WS is disconnected with 4401.
                with pytest.raises(WebSocketDisconnect) as exc_alice:
                    _collect_until(alice_ws, "never")
                assert exc_alice.value.code == 4401

                # Owner observes member_identity_changed and cek_rotation_required for both.
                seen_identity = False
                rotated_ch: set[str] = set()
                for _ in range(30):
                    evt = owner_ws.receive_json()
                    if evt.get("type") == "member_identity_changed":
                        assert evt["payload"]["user_id"] == str(alice["user_id"])
                        assert evt["payload"]["device_id"] == fresh_dev["device_id"]
                        seen_identity = True
                    elif evt.get("type") == "cek_rotation_required":
                        rotated_ch.add(evt["payload"]["channel_id"])
                    if seen_identity and {str(ch_pub), str(ch_priv)}.issubset(rotated_ch):
                        break
                assert seen_identity is True
                assert {str(ch_pub), str(ch_priv)}.issubset(rotated_ch)

            # Old device & session are revoked; replay of reset token fails 401.
            assert client.get("/api/v1/auth/me", headers=alice["headers"]).status_code == 401
            with db.sync_session() as s:
                old_key = s.execute(
                    select(UserIdentityKey).where(UserIdentityKey.device_id == alice["device_id"])
                ).scalar_one()
                assert old_key.revoked_at is not None
                old_sess = s.execute(
                    select(Session).where(Session.device_id == alice["device_id"])
                ).scalar_one()
                assert old_sess.revoked_at is not None
                tok_row = s.execute(
                    select(PasswordResetToken).where(PasswordResetToken.user_id == alice["user_id"])
                ).scalar_one()
                assert tok_row.used_at is not None

            assert (
                client.post("/api/v1/auth/token-reset/complete", json=reset_payload).status_code
                == 401
            )
    finally:
        db.dispose()

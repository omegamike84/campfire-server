"""Phase 5 Workstream 2 tests: account deletion, admin health, and migration 0010."""

from __future__ import annotations

import base64
import io
import json
import os
import secrets
from contextlib import asynccontextmanager, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Attachment,
    AvatarPreset,
    Base,
    Channel,
    ChannelMember,
    ChannelReadState,
    Invite,
    Message,
    ModerationLog,
    PasswordResetToken,
    ServerSettings,
    User,
    UserCampfireAvatar,
    UserIdentityKey,
    UserKeyBackup,
    UserMfaBackupCode,
)
from campfire_server.db import Session as SessionModel
from campfire_server.main import create_app
from campfire_server.pqc import (
    PQC_SUITE_VERSION,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_keygen,
)
from campfire_server.rooms import RoomStateManager
from campfire_server.security.server_secrets import decrypt_mod_log_note
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    hash_opaque_token,
    invite_code_prefix,
)
from campfire_server.security.totp import compute_totp
from campfire_server.ws_hub import AppWsHub

_SERVER_ROOT = Path(__file__).resolve().parent.parent
_TEST_LK_KEY = "campfire-phase5-lk-key-secret"
_TEST_LK_SECRET = "campfire-phase5-livekit-secret-not-placeholder-32ch"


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

    @asynccontextmanager
    async def begin_nested(self):
        nested = self._s.begin_nested()
        try:
            yield nested
            nested.commit()
        except Exception:
            nested.rollback()
            raise


class _SqliteTestDb:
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
    async def session_factory(self):
        raw = SyncSession(bind=self.engine, expire_on_commit=False)
        try:
            yield _AsyncSessionAdapter(raw)
        finally:
            raw.close()

    def sync_session(self) -> SyncSession:
        return SyncSession(bind=self.engine, expire_on_commit=False)

    def dispose(self) -> None:
        self.engine.dispose()


class _FakeLiveKitService:
    def __init__(self) -> None:
        self.removed_calls: list[tuple[str, str]] = []

    def mint_join_token(self, **kwargs: Any) -> str:
        return f"fake-jwt-{kwargs.get('room_name')}"

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed_calls.append((room_name, identity))

    async def mute_published_track(
        self, room_name: str, identity: str, track_sid: str, muted: bool
    ) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        return None


class _FakeWebSocket:
    def __init__(self) -> None:
        self.sent: list[str] = []
        self.closed_with: tuple[int, str] | None = None

    async def send_text(self, data: str) -> None:
        self.sent.append(data)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed_with = (code, reason)


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _make_device_bundle() -> tuple[UUID, dict[str, str]]:
    device_id = uuid4()
    ik = sig_keygen()
    dk = kem_keygen()
    msg = build_device_self_sig_message(device_id, ik.public_key, dk.public_key)
    from campfire_server.pqc import sig_sign

    self_sig = sig_sign(ik.private_key, msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    return device_id, {
        "device_id": str(device_id),
        "device_label_ciphertext": _b64(b"device-label-ct-bytes"),
        "ik_sig_pub": _b64(ik.public_key),
        "dk_kem_pub": _b64(dk.public_key),
        "device_self_sig": _b64(self_sig),
    }


def _seed_server_and_invite(db: _SqliteTestDb, role: str) -> str:
    code = f"inv-{secrets.token_urlsafe(12)}"
    with db.sync_session() as s:
        if s.get(ServerSettings, 1) is None:
            s.add(
                ServerSettings(
                    id=1,
                    community_name="Phase5 Test",
                    server_sig_public_key=b"\x01" * 1984,
                    require_invite=True,
                )
            )
        s.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                grants_role=role,
                max_uses=5,
                use_count=0,
            )
        )
        s.commit()
    return code


def _register_user(
    client: TestClient,
    db: _SqliteTestDb,
    *,
    username: str,
    password: str = "CorrectHorse!Battery9",  # noqa: S107
    role: str = "member",
) -> dict[str, Any]:
    invite_code = _seed_server_and_invite(db, role)
    auth_salt = os.urandom(16)
    recovery_salt = os.urandom(16)
    auth_keys = derive_password_keys(password.encode("utf-8"), auth_salt)
    rec_keys = derive_recovery_keys(b"correct horse battery staple " * 2, recovery_salt)
    device_id, device_bundle = _make_device_bundle()

    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite_code,
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(auth_keys.auth_secret),
            "recovery_salt": _b64(recovery_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            **device_bundle,
            "key_backup": {
                "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                "password_wrapped_vault": _b64(b"\xaa" * 64),
                "recovery_wrapped_vault": _b64(b"\xbb" * 64),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return {
        "user_id": UUID(body["user"]["id"]),
        "username": username,
        "device_id": device_id,
        "access_token": body["access_token"],
        "refresh_token": body["refresh_token"],
        "auth_secret_b64": _b64(auth_keys.auth_secret),
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _make_app_env(
    tmp_path: Path,
    *,
    livekit_internal_url: str | None = None,
    uploads_dir: Path | None = None,
) -> tuple[_SqliteTestDb, Any, _FakeLiveKitService, AppWsHub, RoomStateManager, Settings]:
    db = _SqliteTestDb()
    lk = _FakeLiveKitService()
    ws_hub = AppWsHub()
    room_state = RoomStateManager()
    cfg = Settings(
        dev_mode=False,
        secret_key=secrets.token_hex(32),
        livekit_api_key=_TEST_LK_KEY,
        livekit_api_secret=_TEST_LK_SECRET,
        livekit_internal_url=livekit_internal_url,
        uploads_dir=uploads_dir if uploads_dir is not None else (tmp_path / "uploads"),
    )
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=lk,
        ws_hub=ws_hub,
        room_state=room_state,
    )
    return db, app, lk, ws_hub, room_state, cfg


def _enroll_mfa(client: TestClient, headers: dict[str, str]) -> tuple[str, list[str]]:
    enroll = client.post("/api/v1/auth/mfa/enroll", headers=headers)
    assert enroll.status_code == 200, enroll.text
    secret_b32 = enroll.json()["secret_b32"]
    pending = enroll.json()["pending_enrollment_token"]
    import time

    step = int(time.time() // 30)
    code = compute_totp(secret_b32, step)
    confirm = client.post(
        "/api/v1/auth/mfa/confirm",
        headers=headers,
        json={"pending_enrollment_token": pending, "totp_code": code},
    )
    assert confirm.status_code == 200, confirm.text
    return secret_b32, confirm.json()["backup_codes"]


# ---------------------------------------------------------------------------
# 1. Alembic migration 0010_user_deleted_status
# ---------------------------------------------------------------------------


def test_alembic_0010_single_head_and_roundtrip(tmp_path: Path) -> None:
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert len(script.get_heads()) == 1
    rev = script.get_revision("0010_user_deleted_status")
    assert rev is not None
    assert rev.down_revision == "0009_avatar_integrity_indexes"

    pg_buf = io.StringIO()
    pg_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option("sqlalchemy.url", "postgresql+psycopg://u:p@localhost/db")
    with redirect_stdout(pg_buf):
        command.upgrade(pg_cfg, "0009_avatar_integrity_indexes:0010_user_deleted_status", sql=True)
    pg_sql = pg_buf.getvalue()
    assert "ck_users_status_valid" in pg_sql
    assert "'deleted'" in pg_sql
    assert "ck_users_password_hash_required_when_active" in pg_sql
    assert "ck_users_recovery_salt_required_when_active" in pg_sql
    assert "ck_users_recovery_auth_hash_required_when_active" in pg_sql

    # SQLite full upgrade 0001 -> 0010, insert deleted user with NULL creds, downgrade -> 0009.
    db_file = tmp_path / "mig0010.sqlite3"
    sq_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    sq_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    sq_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")
    command.upgrade(sq_cfg, "head")

    engine = create_engine(f"sqlite:///{db_file}")
    try:
        with engine.begin() as conn:
            uid = uuid4().hex
            conn.execute(
                text(
                    "INSERT INTO users (id, username, home_domain, auth_salt, password_hash, "
                    "recovery_salt, recovery_auth_hash, display_name, role, status, is_bot, "
                    "mfa_enabled, is_banned, created_at) VALUES "
                    "(:id, 'deleted-deadbeef0001', 'campfire.local', X'0102', NULL, NULL, NULL, "
                    "'Deleted User', 'member', 'deleted', 0, 0, 0, CURRENT_TIMESTAMP)"
                ),
                {"id": uid},
            )
            row = conn.execute(
                text("SELECT status, password_hash FROM users WHERE id = :id"),
                {"id": uid},
            ).first()
            assert row == ("deleted", None)
            conn.execute(text("DELETE FROM users WHERE id = :id"), {"id": uid})
    finally:
        engine.dispose()

    command.downgrade(sq_cfg, "0009_avatar_integrity_indexes")
    command.upgrade(sq_cfg, "0010_user_deleted_status")


# ---------------------------------------------------------------------------
# 2. DELETE /api/v1/auth/me
# ---------------------------------------------------------------------------


def test_delete_me_validation_errors_and_sole_owner_guard(tmp_path: Path) -> None:
    db, app, _lk, _ws, _rs, _cfg = _make_app_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="solo_owner", role="owner")
            member = _register_user(client, db, username="alice", role="member")

            # Extra field forbidden
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=member["headers"],
                json={
                    "auth_secret_b64": member["auth_secret_b64"],
                    "confirm_username": "alice",
                    "password": "should-be-forbidden",
                },
            )
            assert r.status_code == 422

            # Wrong confirm_username -> 400
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=member["headers"],
                json={
                    "auth_secret_b64": member["auth_secret_b64"],
                    "confirm_username": "not-alice",
                },
            )
            assert r.status_code == 400

            # Wrong auth_secret_b64 -> 401
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=member["headers"],
                json={
                    "auth_secret_b64": _b64(b"\x99" * 32),
                    "confirm_username": "ALICE",
                },
            )
            assert r.status_code == 401

            # Sole active owner -> 409
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=owner["headers"],
                json={
                    "auth_secret_b64": owner["auth_secret_b64"],
                    "confirm_username": "solo_owner",
                },
            )
            assert r.status_code == 409
            assert "owner" in r.json()["detail"].lower()
    finally:
        db.dispose()


def test_delete_me_mfa_enforced_totp_and_backup_code(tmp_path: Path) -> None:
    import time

    db, app, _lk, _ws, _rs, _cfg = _make_app_env(tmp_path)
    try:
        with TestClient(app) as client:
            # User 1: TOTP verification
            u1 = _register_user(client, db, username="mfa_totp_user", role="member")
            secret_b32, _backup1 = _enroll_mfa(client, u1["headers"])

            # Missing totp_code -> 401 mfa_required
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=u1["headers"],
                json={
                    "auth_secret_b64": u1["auth_secret_b64"],
                    "confirm_username": "mfa_totp_user",
                },
            )
            assert r.status_code == 401
            assert r.json().get("mfa_required") is True

            # Wrong totp_code -> 401
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=u1["headers"],
                json={
                    "auth_secret_b64": u1["auth_secret_b64"],
                    "confirm_username": "mfa_totp_user",
                    "totp_code": "000000",
                },
            )
            assert r.status_code == 401

            # Valid TOTP (step + 1 to avoid replay rejection with enrollment step)
            next_code = compute_totp(secret_b32, int(time.time() // 30) + 1)
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=u1["headers"],
                json={
                    "auth_secret_b64": u1["auth_secret_b64"],
                    "confirm_username": "MFA_TOTP_USER",
                    "totp_code": next_code,
                },
            )
            assert r.status_code == 200, r.text
            assert r.json()["ok"] is True

            # User 2: backup code verification
            u2 = _register_user(client, db, username="mfa_backup_user", role="member")
            _sec2, backup_codes = _enroll_mfa(client, u2["headers"])
            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=u2["headers"],
                json={
                    "auth_secret_b64": u2["auth_secret_b64"],
                    "confirm_username": "mfa_backup_user",
                    "totp_code": backup_codes[0],
                },
            )
            assert r.status_code == 200, r.text
            assert r.json()["ok"] is True
    finally:
        db.dispose()


@pytest.mark.asyncio
async def test_delete_me_full_wipe_messages_preserved_room_and_ws_cleanup(tmp_path: Path) -> None:
    db, app, lk, ws_hub, room_state, cfg = _make_app_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="admin_owner", role="owner")
            alice = _register_user(client, db, username="alice_delete", role="member")
            bob = _register_user(client, db, username="bob_observer", role="member")

            # Set recovery email for alice (should be wiped on delete).
            r_email = client.put(
                "/api/v1/auth/email",
                headers=alice["headers"],
                json={
                    "email": "alice@example.org",
                    "auth_secret_b64": alice["auth_secret_b64"],
                },
            )
            assert r_email.status_code == 200

            # Enroll MFA so backup codes exist too (use backup code on delete).
            _sec, backup_codes = _enroll_mfa(client, alice["headers"])

            # Seed channels (1 public campfire, 1 private text), memberships, message, reset token,
            # read state, avatar preset, channel avatar override.
            pub_ch_id = uuid4()
            priv_ch_id = uuid4()
            msg_id = uuid4()
            preset_id = uuid4()
            with db.sync_session() as s:
                s.add(
                    Channel(
                        id=pub_ch_id,
                        name="campfire-main",
                        type="campfire",
                        is_private=False,
                        current_key_epoch=1,
                        max_occupants=8,
                        scene_id="forest_camp_v1",
                    )
                )
                s.add(
                    Channel(
                        id=priv_ch_id,
                        name="secret-room",
                        type="text",
                        is_private=True,
                        current_key_epoch=2,
                        max_occupants=8,
                    )
                )
                s.add(ChannelMember(channel_id=priv_ch_id, user_id=alice["user_id"]))
                s.add(ChannelMember(channel_id=priv_ch_id, user_id=bob["user_id"]))
                s.add(
                    Message(
                        id=msg_id,
                        channel_id=pub_ch_id,
                        author_id=alice["user_id"],
                        sender_device_id=alice["device_id"],
                        epoch=1,
                        message_type="default",
                        nonce=b"\x01" * 12,
                        ciphertext=b"\x02" * 32,
                        sender_sig=b"\x03" * 3373,
                    )
                )
                s.add(
                    PasswordResetToken(
                        id=uuid4(),
                        user_id=alice["user_id"],
                        source="admin",
                        token_hash=hash_opaque_token("reset-token-for-alice"),
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                    )
                )
                s.add(
                    ChannelReadState(
                        user_id=alice["user_id"],
                        channel_id=pub_ch_id,
                        last_read_message_id=msg_id,
                        unread_count=0,
                    )
                )
                s.add(
                    AvatarPreset(
                        id=preset_id,
                        user_id=alice["user_id"],
                        name="Scout",
                        recipe_json={"head": "default"},
                        is_default=True,
                    )
                )
                s.add(
                    UserCampfireAvatar(
                        user_id=alice["user_id"],
                        channel_id=pub_ch_id,
                        preset_id=preset_id,
                    )
                )
                s.commit()

            # Simulate active room occupancy, seat, stream, surface binding, and toast for alice.
            await room_state.mark_joined(
                pub_ch_id,
                alice["user_id"],
                {"display_name": "Alice"},
                max_occupants=8,
            )
            await room_state.claim_seat(pub_ch_id, alice["user_id"], "log_1", {"log_1"})
            await room_state.start_stream(
                pub_ch_id,
                alice["user_id"],
                stream_type="screen",
                preset="720p30",
                max_bitrate_kbps=2500,
                has_audio=False,
                max_concurrent_streams=4,
                surface_id="screen_a",
            )
            await room_state.set_toast(pub_ch_id, alice["user_id"], True)

            alice_sock = _FakeWebSocket()
            bob_sock = _FakeWebSocket()
            ws_hub.register(alice_sock, alice["user_id"], alice["device_id"], "jti-alice")
            ws_hub.register(bob_sock, bob["user_id"], bob["device_id"], "jti-bob")

            # Delete alice's account!
            del_resp = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=alice["headers"],
                json={
                    "auth_secret_b64": alice["auth_secret_b64"],
                    "confirm_username": "alice_delete",
                    "totp_code": backup_codes[0],
                },
            )
            assert del_resp.status_code == 200, del_resp.text
            body = del_resp.json()
            assert body["ok"] is True
            assert body["deleted_user_id"] == str(alice["user_id"])
            assert {str(pub_ch_id), str(priv_ch_id)}.issubset(set(body["affected_channels"]))

            # Drain WS writer queue for bob.
            bob_conn = next(iter(ws_hub._connections[str(bob["user_id"])]))
            await ws_hub.close_connection(bob_conn, drain=True)
            bob_events = [json.loads(frame) for frame in bob_sock.sent]
            event_types = [ev["type"] for ev in bob_events]
            assert "stream_surface_unbound" in event_types
            assert "stream_stopped" in event_types
            assert "seat_updated" in event_types
            assert "toast_updated" in event_types
            assert "occupancy_update" in event_types
            rot_events = [ev for ev in bob_events if ev["type"] == "cek_rotation_required"]
            assert len(rot_events) == len(body["affected_channels"])
            rot_channel_ids = {ev["payload"]["channel_id"] for ev in rot_events}
            assert {str(pub_ch_id), str(priv_ch_id)}.issubset(rot_channel_ids)
            for ev in rot_events:
                assert ev["payload"]["excluded_user_id"] == str(alice["user_id"])
                assert ev["payload"]["reason"] == "member_deleted"

            # Alice's WebSocket disconnected & LiveKit remove_participant called.
            assert alice_sock.closed_with is not None
            assert alice_sock.closed_with[0] == 4401
            assert (f"channel:{pub_ch_id}", str(alice["user_id"]).lower()) in lk.removed_calls
            assert room_state.occupancy_count(pub_ch_id) == 0

            # Verify DB state.
            with db.sync_session() as s:
                user = s.get(User, alice["user_id"])
                assert user is not None
                assert user.status == "deleted"
                assert user.role == "member"
                assert user.display_name == "Deleted User"
                assert user.username == f"deleted-{alice['user_id'].hex[:12]}"
                assert user.password_hash is None
                assert user.recovery_salt is None
                assert user.recovery_auth_hash is None
                assert user.totp_secret_enc is None
                assert user.mfa_enabled is False
                assert user.mfa_last_used_step is None
                assert user.email_ciphertext is None
                assert user.email_lookup_hmac is None
                assert user.default_avatar_preset_id is None

                # Sessions & devices revoked
                sessions = (
                    s.execute(select(SessionModel).where(SessionModel.user_id == user.id))
                    .scalars()
                    .all()
                )
                assert sessions and all(sess.revoked_at is not None for sess in sessions)
                keys = (
                    s.execute(select(UserIdentityKey).where(UserIdentityKey.user_id == user.id))
                    .scalars()
                    .all()
                )
                assert keys and all(k.revoked_at is not None for k in keys)

                # Dependent secret/membership/avatar/token tables cleared
                assert (
                    s.execute(select(ChannelMember).where(ChannelMember.user_id == user.id)).all()
                    == []
                )
                assert (
                    s.execute(
                        select(UserMfaBackupCode).where(UserMfaBackupCode.user_id == user.id)
                    ).all()
                    == []
                )
                assert s.get(UserKeyBackup, user.id) is None
                assert (
                    s.execute(
                        select(PasswordResetToken).where(PasswordResetToken.user_id == user.id)
                    ).all()
                    == []
                )
                assert (
                    s.execute(
                        select(ChannelReadState).where(ChannelReadState.user_id == user.id)
                    ).all()
                    == []
                )
                assert (
                    s.execute(
                        select(UserCampfireAvatar).where(UserCampfireAvatar.user_id == user.id)
                    ).all()
                    == []
                )
                assert (
                    s.execute(select(AvatarPreset).where(AvatarPreset.user_id == user.id)).all()
                    == []
                )

                # Signed message preserved!
                preserved = s.get(Message, msg_id)
                assert preserved is not None
                assert preserved.author_id == user.id

                # Non-PII ModerationLog entry
                log_row = s.execute(
                    select(ModerationLog).where(
                        ModerationLog.action == "account_deleted",
                        ModerationLog.target_user_id == user.id,
                    )
                ).scalar_one()
                note_text, is_opaque = decrypt_mod_log_note(
                    cfg.secret_key_bytes, log_row.notes_encrypted
                )
                assert not is_opaque
                assert note_text is not None
                note_obj = json.loads(note_text)
                assert note_obj == {"user_id": str(user.id)}
                assert "alice_delete" not in note_text
                assert "alice@example.org" not in note_text

            # Subsequent /auth/me, /refresh, and /login all rejected cleanly!
            assert client.get("/api/v1/auth/me", headers=alice["headers"]).status_code == 401
            assert (
                client.post(
                    "/api/v1/auth/refresh", json={"refresh_token": alice["refresh_token"]}
                ).status_code
                == 401
            )
            for candidate_name in ("alice_delete", f"deleted-{alice['user_id'].hex[:12]}"):
                r_login = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": candidate_name,
                        "auth_secret_b64": alice["auth_secret_b64"],
                        "device_id": str(alice["device_id"]),
                    },
                )
                assert r_login.status_code in (401, 403)

            # Admin users list still renders cleanly with deleted user!
            r_users = client.get("/api/v1/admin/users", headers=owner["headers"])
            assert r_users.status_code == 200, r_users.text
            deleted_entry = next(
                u for u in r_users.json()["users"] if u["id"] == str(alice["user_id"])
            )
            assert deleted_entry["status"] == "deleted"
            assert deleted_entry["display_name"] == "Deleted User"

            # Cannot unban, change role, or reset MFA on a deleted account.
            r_unban = client.delete(
                f"/api/v1/admin/users/{alice['user_id']}/ban", headers=owner["headers"]
            )
            assert r_unban.status_code == 409
            r_role = client.patch(
                f"/api/v1/admin/users/{alice['user_id']}/role",
                headers=owner["headers"],
                json={"role": "moderator"},
            )
            assert r_role.status_code == 409
            r_mfa = client.post(
                f"/api/v1/admin/users/{alice['user_id']}/reset-mfa",
                headers=owner["headers"],
            )
            assert r_mfa.status_code == 409
    finally:
        db.dispose()


def test_delete_me_allows_owner_when_second_owner_exists(tmp_path: Path) -> None:
    db, app, _lk, _ws, _rs, _cfg = _make_app_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner1 = _register_user(client, db, username="owner_one", role="owner")
            _owner2 = _register_user(client, db, username="owner_two", role="owner")

            r = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=owner1["headers"],
                json={
                    "auth_secret_b64": owner1["auth_secret_b64"],
                    "confirm_username": "owner_one",
                },
            )
            assert r.status_code == 200, r.text
            assert r.json()["ok"] is True
            with db.sync_session() as s:
                deleted_owner = s.get(User, owner1["user_id"])
                assert deleted_owner is not None
                assert deleted_owner.status == "deleted"
                assert deleted_owner.role == "member"
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 3. GET /api/v1/admin/health
# ---------------------------------------------------------------------------


def test_admin_health_rbac_schema_and_missing_uploads_dir(tmp_path: Path) -> None:
    missing_uploads = tmp_path / "does-not-exist-yet"
    db, app, _lk, _ws, _rs, cfg = _make_app_env(
        tmp_path,
        livekit_internal_url=None,
        uploads_dir=missing_uploads,
    )
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="h_owner", role="owner")
            admin = _register_user(client, db, username="h_admin", role="admin")
            mod = _register_user(client, db, username="h_mod", role="moderator")
            member = _register_user(client, db, username="h_member", role="member")

            assert client.get("/api/v1/admin/health").status_code == 401
            assert client.get("/api/v1/admin/health", headers=member["headers"]).status_code == 403
            assert client.get("/api/v1/admin/health", headers=mod["headers"]).status_code == 403

            for actor in (owner, admin):
                resp = client.get("/api/v1/admin/health", headers=actor["headers"])
                assert resp.status_code == 200, resp.text
                data = resp.json()
                assert set(data.keys()) == {
                    "status",
                    "server_version",
                    "pqc_suite_version",
                    "uptime_seconds",
                    "database",
                    "livekit",
                    "realtime",
                    "storage",
                    "counts",
                }
                assert data["status"] == "healthy"
                assert data["pqc_suite_version"] == PQC_SUITE_VERSION
                assert isinstance(data["uptime_seconds"], int)
                assert data["uptime_seconds"] >= 0
                assert data["database"]["ok"] is True
                assert isinstance(data["database"]["latency_ms"], float)
                assert data["livekit"] == {
                    "ok": True,
                    "configured": False,
                    "detail": "not_configured",
                }
                assert data["realtime"] == {
                    "active_ws_connections": 0,
                    "active_rooms": 0,
                    "active_occupants": 0,
                    "active_streams": 0,
                }
                assert data["storage"]["uploads_bytes"] == 0
                assert data["storage"]["uploads_file_count"] == 0
                assert data["storage"]["disk_free_bytes"] >= 0
                assert data["storage"]["disk_total_bytes"] >= 0
                assert data["counts"]["users_active"] == 4
                assert data["counts"]["active_devices"] == 4

                # Zero secrets leaked!
                raw_json = resp.text
                assert cfg.secret_key.get_secret_value() not in raw_json
                assert _TEST_LK_KEY not in raw_json
                assert _TEST_LK_SECRET not in raw_json
                assert "h_owner" not in raw_json
    finally:
        db.dispose()


@pytest.mark.asyncio
async def test_admin_health_uploads_storage_livekit_states_and_realtime(tmp_path: Path) -> None:
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir()
    (uploads_dir / "a.enc").write_bytes(b"x" * 100)
    sub = uploads_dir / "nested"
    sub.mkdir()
    (sub / "b.enc").write_bytes(b"y" * 250)
    # Symlinks must be ignored.
    outside = tmp_path / "outside.bin"
    outside.write_bytes(b"z" * 999)
    os.symlink(outside, uploads_dir / "link.enc")

    internal_url = "http://livekit-internal-secret.local:7880"
    db, app, _lk, ws_hub, room_state, _cfg = _make_app_env(
        tmp_path,
        livekit_internal_url=internal_url,
        uploads_dir=uploads_dir,
    )
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="lk_owner", role="owner")
            ch_id = uuid4()
            with db.sync_session() as s:
                s.add(
                    Channel(
                        id=ch_id,
                        name="room",
                        type="campfire",
                        is_private=False,
                        current_key_epoch=1,
                        max_occupants=8,
                        scene_id="forest_camp_v1",
                    )
                )
                s.flush()
                s.add(
                    Attachment(
                        id=uuid4(),
                        channel_id=ch_id,
                        uploader_id=owner["user_id"],
                        storage_uuid_path="a.enc",
                        ciphertext_byte_size=100,
                    )
                )
                s.add(
                    Attachment(
                        id=uuid4(),
                        channel_id=ch_id,
                        uploader_id=owner["user_id"],
                        storage_uuid_path="b.enc",
                        ciphertext_byte_size=250,
                    )
                )
                s.commit()

            sock = _FakeWebSocket()
            ws_hub.register(sock, owner["user_id"], owner["device_id"], "jti-1")
            await room_state.mark_joined(ch_id, owner["user_id"], max_occupants=8)
            await room_state.start_stream(
                ch_id,
                owner["user_id"],
                stream_type="screen",
                preset="720p30",
                max_bitrate_kbps=2500,
                has_audio=False,
                max_concurrent_streams=4,
            )

            # Reachable LiveKit
            async def _ok_handler(_request: httpx.Request) -> httpx.Response:
                return httpx.Response(200, text="OK")

            app.state.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_ok_handler))
            try:
                r = client.get("/api/v1/admin/health", headers=owner["headers"])
                assert r.status_code == 200
                data = r.json()
                assert data["status"] == "healthy"
                assert data["livekit"] == {"ok": True, "configured": True, "detail": "reachable"}
                assert data["realtime"] == {
                    "active_ws_connections": 1,
                    "active_rooms": 1,
                    "active_occupants": 1,
                    "active_streams": 1,
                }
                assert data["storage"]["uploads_bytes"] == 350
                assert data["storage"]["uploads_file_count"] == 2
                with db.sync_session() as s:
                    expected_channels = len(s.execute(select(Channel.id)).all())
                assert data["counts"]["channels"] == expected_channels
                assert expected_channels >= 1
                assert internal_url not in r.text
            finally:
                await app.state.http_client.aclose()

            # Unreachable LiveKit -> degraded, sanitized detail, zero URL/exception leak
            async def _fail_handler(_request: httpx.Request) -> httpx.Response:
                raise httpx.ConnectError("secret internal host unreachable")

            app.state.http_client = httpx.AsyncClient(transport=httpx.MockTransport(_fail_handler))
            try:
                r = client.get("/api/v1/admin/health", headers=owner["headers"])
                assert r.status_code == 200
                data = r.json()
                assert data["status"] == "degraded"
                assert data["livekit"] == {
                    "ok": False,
                    "configured": True,
                    "detail": "unreachable",
                }
                assert internal_url not in r.text
                assert "secret internal host" not in r.text
            finally:
                await app.state.http_client.aclose()

            await ws_hub.disconnect_user(owner["user_id"])
    finally:
        db.dispose()


def test_admin_health_uploads_dir_symlink_ignored(tmp_path: Path) -> None:
    real_dir = tmp_path / "real-uploads"
    real_dir.mkdir()
    (real_dir / "secret.enc").write_bytes(b"s" * 512)
    symlink_uploads = tmp_path / "uploads-link"
    os.symlink(real_dir, symlink_uploads)

    db, app, _lk, _ws, _rs, _cfg = _make_app_env(
        tmp_path,
        livekit_internal_url=None,
        uploads_dir=symlink_uploads,
    )
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="sym_owner", role="owner")
            r = client.get("/api/v1/admin/health", headers=owner["headers"])
            assert r.status_code == 200, r.text
            storage = r.json()["storage"]
            assert storage["uploads_bytes"] == 0
            assert storage["uploads_file_count"] == 0
    finally:
        db.dispose()

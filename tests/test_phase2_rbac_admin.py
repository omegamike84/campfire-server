"""Phase 2 Track 1A tests: schema, RBAC hierarchy, channel CRUD, admin APIs & migrations."""

from __future__ import annotations

import base64
import io
import os
import secrets
from contextlib import asynccontextmanager, redirect_stdout
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    AccountClaimToken,
    Base,
    Invite,
    ModerationLog,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
)
from campfire_server.main import create_app
from campfire_server.pqc import derive_password_keys, derive_recovery_keys, kem_keygen, sig_keygen
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    hash_opaque_token,
    invite_code_prefix,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent
TEST_LK_KEY = "campfire-phase2-lk-key"
TEST_LK_SECRET = "campfire-phase2-livekit-secret-not-placeholder-32ch"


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
        return f"fake-lk-token-{kwargs['user_id']}"

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        return None

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed_calls.append((room_name, identity))

    async def mute_published_track(
        self,
        room_name: str,
        identity: str,
        track_sid: str | None,
        muted: bool,
    ) -> list[str]:
        return [track_sid] if track_sid else []

    def verify_webhook(self, body: bytes, auth_header: str) -> Any:
        raise NotImplementedError


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _seed_invite(db: _SqliteTestDb, *, role: str = "member", max_uses: int = 10) -> str:
    code = f"inv-{secrets.token_urlsafe(16)}"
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
            )
        )
        s.commit()
    return code


def _set_role(db: _SqliteTestDb, user_id: str | UUID, role: str) -> None:
    uid = UUID(str(user_id))
    with db.sync_session() as s:
        user = s.get(User, uid)
        assert user is not None
        user.role = role
        s.commit()


def _register_user(
    client: TestClient,
    db: _SqliteTestDb,
    *,
    username: str,
    role: str = "member",
    invite_code: str | None = None,
) -> dict[str, Any]:
    code = invite_code or _seed_invite(db, role=role)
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
    self_sig = _sign_device(ik.private_key, device_id, ik.public_key, dk.public_key)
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
    return {
        "user_id": uid,
        "username": username,
        "device_id": str(device_id),
        "access_token": body["access_token"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _sign_device(priv: bytes, device_id: UUID, ik_pub: bytes, dk_pub: bytes) -> bytes:
    from campfire_server.pqc import sig_sign

    msg = build_device_self_sig_message(device_id, ik_pub, dk_pub)
    return sig_sign(priv, msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)


def _collect_until_type(ws: Any, expected_type: str, max_frames: int = 12) -> dict[str, Any]:
    seen: list[str] = []
    for _ in range(max_frames):
        frame = ws.receive_json()
        seen.append(frame.get("type", "<none>"))
        if frame.get("type") == expected_type:
            return frame
    raise AssertionError(f"Did not receive {expected_type!r}; saw {seen}")


@pytest.fixture
def env() -> Any:
    db = _SqliteTestDb()
    lk = _FakeLiveKitService()
    cfg = Settings(
        dev_mode=False,
        secret_key=secrets.token_hex(32),
        community_name="Phase 2 Camp",
        home_domain="camp.example",
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url="wss://camp.example/livekit",
    )
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=lk)
    with TestClient(app) as client:
        yield client, app, cfg, db, lk
    db.dispose()


def test_rbac_hierarchy_and_role_escalation_rejections(env: Any) -> None:
    client, _app, _cfg, db, _lk = env
    owner = _register_user(client, db, username="owner", role="owner")
    admin1 = _register_user(client, db, username="admin1", role="admin")
    admin2 = _register_user(client, db, username="admin2", role="admin")
    mod1 = _register_user(client, db, username="mod1", role="moderator")
    mod2 = _register_user(client, db, username="mod2", role="moderator")
    alice = _register_user(client, db, username="alice", role="member")

    # Member cannot access admin/mod endpoints.
    assert client.get("/api/v1/admin/users", headers=alice["headers"]).status_code == 403
    assert client.get("/api/v1/admin/bans", headers=alice["headers"]).status_code == 403
    assert client.get("/api/v1/admin/audit-logs", headers=alice["headers"]).status_code == 403
    assert client.get("/api/v1/admin/settings", headers=alice["headers"]).status_code == 403
    assert (
        client.patch(
            f"/api/v1/admin/users/{alice['user_id']}/role",
            headers=alice["headers"],
            json={"role": "admin"},
        ).status_code
        == 403
    )

    # Moderator cannot modify roles, view settings, provision users, or act on peers/admins/owners.
    assert (
        client.patch(
            f"/api/v1/admin/users/{alice['user_id']}/role",
            headers=mod1["headers"],
            json={"role": "moderator"},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/admin/settings", headers=mod1["headers"]).status_code == 403
    assert (
        client.post(
            f"/api/v1/admin/users/{mod2['user_id']}/ban",
            headers=mod1["headers"],
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/admin/users/{admin1['user_id']}/ban",
            headers=mod1["headers"],
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/admin/users/{owner['user_id']}/ban",
            headers=mod1["headers"],
        ).status_code
        == 403
    )

    # Admin cannot ban/demote owner or another admin, cannot grant admin/owner, cannot self-change.
    assert (
        client.post(
            f"/api/v1/admin/users/{owner['user_id']}/ban",
            headers=admin1["headers"],
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/admin/users/{admin2['user_id']}/ban",
            headers=admin1["headers"],
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/admin/users/{owner['user_id']}/role",
            headers=admin1["headers"],
            json={"role": "member"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/admin/users/{admin2['user_id']}/role",
            headers=admin1["headers"],
            json={"role": "member"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/admin/users/{alice['user_id']}/role",
            headers=admin1["headers"],
            json={"role": "admin"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/admin/users/{alice['user_id']}/role",
            headers=admin1["headers"],
            json={"role": "owner"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/admin/users/{admin1['user_id']}/role",
            headers=admin1["headers"],
            json={"role": "member"},
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"/api/v1/admin/users/{admin1['user_id']}/ban",
            headers=admin1["headers"],
        ).status_code
        == 400
    )

    # Owner cannot assign owner role or demote/ban self.
    assert (
        client.patch(
            f"/api/v1/admin/users/{admin1['user_id']}/role",
            headers=owner["headers"],
            json={"role": "owner"},
        ).status_code
        == 403
    )
    assert (
        client.patch(
            f"/api/v1/admin/users/{owner['user_id']}/role",
            headers=owner["headers"],
            json={"role": "member"},
        ).status_code
        == 400
    )

    # Last-owner guard even when another owner attempts to demote the sole owner.
    owner2 = _register_user(client, db, username="owner2", role="member")
    _set_role(db, owner2["user_id"], "owner")
    # Two owners exist: owner2 may demote owner -> admin.
    ok_demote = client.patch(
        f"/api/v1/admin/users/{owner['user_id']}/role",
        headers=owner2["headers"],
        json={"role": "admin", "reason": "stepping down"},
    )
    assert ok_demote.status_code == 200
    assert ok_demote.json()["role"] == "admin"

    # Admin can toggle member <-> moderator.
    with client.websocket_connect("/api/v1/ws") as ws:
        ws.send_json({"type": "auth", "token": owner2["access_token"]})
        assert ws.receive_json()["type"] == "auth_ok"

        prom = client.patch(
            f"/api/v1/admin/users/{alice['user_id']}/role",
            headers=admin1["headers"],
            json={"role": "moderator", "reason": "SUPER_SECRET_ROLE_REASON_999"},
        )
        assert prom.status_code == 200
        assert prom.json()["role"] == "moderator"
        evt = _collect_until_type(ws, "member_updated")
        assert evt["payload"]["user_id"] == alice["user_id"]
        assert evt["payload"]["role"] == "moderator"

    # Audit log note is encrypted at rest and decrypted only via staff endpoint.
    with db.sync_session() as s:
        logs = s.execute(
            select(ModerationLog).where(ModerationLog.action == "role_changed")
        ).scalars().all()
        assert len(logs) == 2
        for row in logs:
            assert row.notes_encrypted is not None
            assert b"SUPER_SECRET_ROLE_REASON_999" not in row.notes_encrypted

    audit = client.get("/api/v1/admin/audit-logs?action=role_changed", headers=mod1["headers"])
    assert audit.status_code == 200
    texts = [item["notes"] for item in audit.json()["logs"]]
    assert any(t and "SUPER_SECRET_ROLE_REASON_999" in t for t in texts)


def test_channel_crud_private_members_and_cek_rotation(env: Any) -> None:
    client, _app, _cfg, db, _lk = env
    owner = _register_user(client, db, username="chowner", role="owner")
    mod = _register_user(client, db, username="chmod", role="moderator")
    bob = _register_user(client, db, username="chbob", role="member")
    carol = _register_user(client, db, username="chcarol", role="member")

    # Member cannot create channels.
    assert (
        client.post(
            "/api/v1/channels",
            headers=bob["headers"],
            json={"name": "nope", "type": "text"},
        ).status_code
        == 403
    )

    # Unknown campfire scene_id rejected.
    assert (
        client.post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={"name": "Bad Camp", "type": "campfire", "scene_id": "moon_base_v99"},
        ).status_code
        == 422
    )

    with (
        client.websocket_connect("/api/v1/ws") as owner_ws,
        client.websocket_connect("/api/v1/ws") as bob_ws,
    ):
        owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
        assert owner_ws.receive_json()["type"] == "auth_ok"
        bob_ws.send_json({"type": "auth", "token": bob["access_token"]})
        assert bob_ws.receive_json()["type"] == "auth_ok"

        # Create private channel with owner + mod + bob.
        create_resp = client.post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "secret-lounge",
                "type": "campfire",
                "is_private": True,
                "scene_id": "forest_camp_v1",
                "member_ids": [mod["user_id"], bob["user_id"]],
            },
        )
        assert create_resp.status_code == 201, create_resp.text
        ch = create_resp.json()
        ch_id = ch["id"]
        assert ch["scene_id"] == "forest_camp_v1"

        created_evt = _collect_until_type(owner_ws, "channel_created")
        assert created_evt["payload"]["channel"]["id"] == ch_id

        # Update channel metadata + reject invalid scene_id.
        assert (
            client.patch(
                f"/api/v1/channels/{ch_id}",
                headers=owner["headers"],
                json={"scene_id": "invalid_scene"},
            ).status_code
            == 422
        )
        patch_resp = client.patch(
            f"/api/v1/channels/{ch_id}",
            headers=owner["headers"],
            json={"name": "inner-circle", "max_occupants": 8},
        )
        assert patch_resp.status_code == 200
        assert patch_resp.json()["name"] == "inner-circle"
        assert patch_resp.json()["max_occupants"] == 8
        updated_evt = _collect_until_type(owner_ws, "channel_updated")
        assert updated_evt["payload"]["channel"]["name"] == "inner-circle"

        # Member list and add carol by moderator.
        members = client.get(f"/api/v1/channels/{ch_id}/members", headers=mod["headers"])
        assert members.status_code == 200
        assert {m["user_id"] for m in members.json()} == {
            owner["user_id"],
            mod["user_id"],
            bob["user_id"],
        }

        add_resp = client.post(
            f"/api/v1/channels/{ch_id}/members",
            headers=mod["headers"],
            json={"user_id": carol["user_id"]},
        )
        assert add_resp.status_code == 201
        assert add_resp.json()["user_id"] == carol["user_id"]

        # Duplicate add returns 409.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/members",
                headers=mod["headers"],
                json={"user_id": carol["user_id"]},
            ).status_code
            == 409
        )

        # Moderator cannot remove owner from private channel.
        assert (
            client.delete(
                f"/api/v1/channels/{ch_id}/members/{owner['user_id']}",
                headers=mod["headers"],
            ).status_code
            == 403
        )

        # Moderator removes carol -> triggers CEK_ROTATION_REQUIRED with excluded_user_id.
        rem_resp = client.delete(
            f"/api/v1/channels/{ch_id}/members/{carol['user_id']}",
            headers=mod["headers"],
        )
        assert rem_resp.status_code == 204
        rot_evt = _collect_until_type(owner_ws, "cek_rotation_required")
        assert rot_evt["payload"]["channel_id"] == ch_id
        assert rot_evt["payload"]["reason"] == "member_removed"
        assert rot_evt["payload"]["excluded_user_id"] == carol["user_id"]
        assert rot_evt["payload"]["next_epoch"] == rot_evt["payload"]["current_epoch"] + 1

        # Owner deletes channel -> broadcasts channel_deleted.
        del_resp = client.delete(f"/api/v1/channels/{ch_id}", headers=owner["headers"])
        assert del_resp.status_code == 204
        del_evt = _collect_until_type(owner_ws, "channel_deleted")
        assert del_evt["payload"]["channel_id"] == ch_id

    get_deleted = client.get(f"/api/v1/channels/{ch_id}/members", headers=owner["headers"])
    assert get_deleted.status_code == 404


def test_admin_ban_unban_search_audit_opaque_notes(env: Any) -> None:
    client, _app, _cfg, db, lk = env
    owner = _register_user(client, db, username="banowner", role="owner")
    trouble = _register_user(client, db, username="troublemaker", role="member")

    # Search & filter users.
    search = client.get("/api/v1/admin/users?q=trouble&role=member", headers=owner["headers"])
    assert search.status_code == 200
    assert search.json()["total"] == 1
    assert search.json()["users"][0]["username"] == "troublemaker"

    # Insert an opaque client-encrypted moderation log entry to verify graceful handling.
    with db.sync_session() as s:
        s.add(
            ModerationLog(
                id=uuid4(),
                action="kick",
                actor_id=UUID(owner["user_id"]),
                target_user_id=UUID(trouble["user_id"]),
                notes_encrypted=os.urandom(40),
            )
        )
        s.commit()

    with (
        client.websocket_connect("/api/v1/ws") as owner_ws,
        client.websocket_connect("/api/v1/ws") as target_ws,
    ):
        owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
        assert owner_ws.receive_json()["type"] == "auth_ok"
        target_ws.send_json({"type": "auth", "token": trouble["access_token"]})
        assert target_ws.receive_json()["type"] == "auth_ok"

        ban = client.post(
            f"/api/v1/admin/users/{trouble['user_id']}/ban",
            headers=owner["headers"],
            json={"reason": "SUPER_SECRET_BAN_NOTE_42"},
        )
        assert ban.status_code == 200, ban.text
        ban_body = ban.json()
        assert ban_body["is_banned"] is True
        assert ban_body["status"] == "banned"
        assert ban_body["sessions_revoked"] >= 1
        assert ban_body["keys_revoked"] >= 1
        assert ban_body["channels_rotated"] >= 2  # seeded #general + Forest Camp

        rot_evt = _collect_until_type(owner_ws, "cek_rotation_required")
        assert rot_evt["payload"]["reason"] == "ban"
        assert rot_evt["payload"]["excluded_user_id"] == trouble["user_id"]

    # LiveKit kick attempted.
    assert any(ident == trouble["user_id"] for _, ident in lk.removed_calls)

    # Target session & keys revoked immediately.
    assert client.get("/api/v1/auth/me", headers=trouble["headers"]).status_code == 401
    with db.sync_session() as s:
        active_sessions = s.execute(
            select(Session).where(
                Session.user_id == UUID(trouble["user_id"]),
                Session.revoked_at.is_(None),
            )
        ).scalars().all()
        assert active_sessions == []
        active_keys = s.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == UUID(trouble["user_id"]),
                UserIdentityKey.revoked_at.is_(None),
            )
        ).scalars().all()
        assert active_keys == []

    # Bans list includes trouble.
    bans = client.get("/api/v1/admin/bans", headers=owner["headers"])
    assert bans.status_code == 200
    assert bans.json()["total"] == 1
    assert bans.json()["users"][0]["id"] == trouble["user_id"]

    # Audit log decrypts server-encrypted ban note and flags client-encrypted kick note as opaque.
    logs = client.get("/api/v1/admin/audit-logs", headers=owner["headers"])
    assert logs.status_code == 200
    by_action = {entry["action"]: entry for entry in logs.json()["logs"]}
    assert "SUPER_SECRET_BAN_NOTE_42" in (by_action["ban"]["notes"] or "")
    assert by_action["ban"]["notes_opaque"] is False
    assert by_action["kick"]["notes"] is None
    assert by_action["kick"]["notes_opaque"] is True

    # Unban restores status='active'.
    unban = client.delete(
        f"/api/v1/admin/users/{trouble['user_id']}/ban?reason=appeal+approved",
        headers=owner["headers"],
    )
    assert unban.status_code == 200
    assert unban.json()["is_banned"] is False
    assert unban.json()["status"] == "active"

    # Confirm no plaintext ban note exists anywhere in raw DB rows.
    with db.engine.connect() as conn:
        for (raw_note,) in conn.execute(text("SELECT notes_encrypted FROM moderation_logs")):
            if raw_note is not None:
                assert b"SUPER_SECRET_BAN_NOTE_42" not in bytes(raw_note)


def test_provision_user_claim_token_and_invites(env: Any) -> None:
    client, _app, cfg, db, _lk = env
    owner = _register_user(client, db, username="provowner", role="owner")
    admin = _register_user(client, db, username="provadmin", role="admin")

    # Admin cannot provision admin/owner or mint admin/owner invites.
    assert (
        client.post(
            "/api/v1/admin/users/provision",
            headers=admin["headers"],
            json={"username": "badadmin", "display_name": "Bad", "role": "admin"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/invites",
            headers=admin["headers"],
            json={"grants_role": "admin"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/invites",
            headers=admin["headers"],
            json={"grants_role": "owner"},
        ).status_code
        == 403
    )

    # Owner provisions a pending_claim user.
    prov = client.post(
        "/api/v1/admin/users/provision",
        headers=owner["headers"],
        json={
            "username": "newbie",
            "display_name": "Newbie",
            "role": "member",
            "expires_in_hours": 72,
        },
    )
    assert prov.status_code == 201, prov.text
    body = prov.json()
    raw_token = body["claim_token"]
    assert body["user"]["status"] == "pending_claim"
    assert body["claim_uri"] == f"campfire://claim/{cfg.home_domain}/{raw_token}"

    # Verify DB stores only SHA-384 hash of claim_token.
    with db.sync_session() as s:
        tok_row = s.execute(
            select(AccountClaimToken).where(
                AccountClaimToken.user_id == UUID(body["user"]["id"])
            )
        ).scalar_one()
        assert tok_row.token_hash == hash_opaque_token(raw_token)
        assert raw_token not in tok_row.token_hash

    # Banning a pending_claim user marks its claim token used and preserves status='pending_claim'.
    ban_pending = client.post(
        f"/api/v1/admin/users/{body['user']['id']}/ban",
        headers=owner["headers"],
    )
    assert ban_pending.status_code == 200
    assert ban_pending.json()["is_banned"] is True
    assert ban_pending.json()["status"] == "pending_claim"
    with db.sync_session() as s:
        tok_row = s.execute(
            select(AccountClaimToken).where(
                AccountClaimToken.user_id == UUID(body["user"]["id"])
            )
        ).scalar_one()
        assert tok_row.used_at is not None
    unban = client.delete(
        f"/api/v1/admin/users/{body['user']['id']}/ban",
        headers=owner["headers"],
    )
    assert unban.status_code == 200
    assert unban.json()["status"] == "pending_claim"

    # Invite CRUD: owner mints admin invite, lists without exposing code/hash, revokes by UUID.
    inv_resp = client.post(
        "/api/v1/invites",
        headers=owner["headers"],
        json={"grants_role": "admin", "max_uses": 1, "expires_in_hours": 24},
    )
    assert inv_resp.status_code == 201
    inv_body = inv_resp.json()
    inv_list = client.get("/api/v1/invites", headers=owner["headers"])
    assert inv_list.status_code == 200
    match = next(item for item in inv_list.json() if item["id"] == inv_body["id"])
    assert "code" not in match
    assert "code_hash" not in match
    assert match["code_prefix"] == inv_body["code_prefix"]
    del_inv = client.delete(f"/api/v1/invites/{inv_body['id']}", headers=owner["headers"])
    assert del_inv.status_code == 204


def test_admin_settings_and_write_only_smtp_secrets(
    env: Any, monkeypatch: pytest.MonkeyPatch
) -> None:
    import socket

    client, _app, cfg, db, _lk = env
    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    owner = _register_user(client, db, username="cfgowner", role="owner")

    initial = client.get("/api/v1/admin/settings", headers=owner["headers"])
    assert initial.status_code == 200
    assert initial.json()["smtp_configured"] is False
    assert "smtp_password" not in initial.json()

    # user_quota_bytes < max_upload_bytes rejected.
    assert (
        client.patch(
            "/api/v1/admin/settings",
            headers=owner["headers"],
            json={"max_upload_bytes": 100_000, "user_quota_bytes": 50_000},
        ).status_code
        == 422
    )

    # Mark owner as MFA-enrolled so subsequent PATCH calls remain authorized after
    # toggling require_mfa_for_staff=True (full TOTP enrollment flow is tested separately).
    with db.sync_session() as s:
        u = s.get(User, UUID(owner["user_id"]))
        assert u is not None
        u.mfa_enabled = True
        s.commit()
    _app.state.auth_cache.clear()

    secret_smtp_pw = "SUPER_SECRET_SMTP_PASS_2026!"
    with client.websocket_connect("/api/v1/ws") as owner_ws:
        owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
        assert owner_ws.receive_json()["type"] == "auth_ok"

        patched = client.patch(
            "/api/v1/admin/settings",
            headers=owner["headers"],
            json={
                "community_name": "Updated Campfire",
                "max_upload_bytes": 10 * 1024 * 1024,
                "user_quota_bytes": 1024 * 1024 * 1024,
                "max_stream_bitrate_kbps": 8000,
                "max_concurrent_streams": 6,
                "require_invite": False,
                "require_mfa_for_staff": True,
                "smtp": {
                    "host": "smtp.example.org",
                    "port": 587,
                    "username": "mailer@example.org",
                    "password": secret_smtp_pw,
                    "from_address": "noreply@example.org",
                    "use_tls": True,
                },
            },
        )
        assert patched.status_code == 200, patched.text
        pbody = patched.json()
        assert pbody["community_name"] == "Updated Campfire"
        assert pbody["require_mfa_for_staff"] is True
        assert pbody["smtp_configured"] is True
        assert pbody["smtp_host"] == "smtp.example.org"
        assert "smtp_password" not in pbody
        assert secret_smtp_pw not in patched.text

        ws_evt = _collect_until_type(owner_ws, "server_settings_updated")
        assert ws_evt["payload"] == {
            "community_name": "Updated Campfire",
            "max_upload_bytes": 10 * 1024 * 1024,
            "max_stream_bitrate_kbps": 8000,
            "max_concurrent_streams": 6,
            "default_campfire_scene_id": "retro_forest_camp_2d_v1",
            "ai_agents_enabled": False,
            "has_server_icon": False,
            "icon_sha256": None,
        }
        assert secret_smtp_pw not in str(ws_evt)

    info_resp = client.get("/api/v1/info")
    assert info_resp.status_code == 200
    assert info_resp.json()["community_name"] == "Updated Campfire"
    assert info_resp.json()["max_stream_bitrate_kbps"] == 8000
    assert info_resp.json()["max_concurrent_streams"] == 6

    # Raw encrypted_server_secrets blob must not contain plaintext SMTP password.
    with db.sync_session() as s:
        row = s.get(ServerSettings, 1)
        assert row is not None and row.encrypted_server_secrets is not None
        assert secret_smtp_pw.encode() not in row.encrypted_server_secrets

    # Partial update preserves encrypted password.
    partial = client.patch(
        "/api/v1/admin/settings",
        headers=owner["headers"],
        json={"smtp": {"port": 465}},
    )
    assert partial.status_code == 200
    assert partial.json()["smtp_port"] == 465
    assert partial.json()["smtp_host"] == "smtp.example.org"

    from campfire_server.security.server_secrets import load_encrypted_server_secrets

    with db.sync_session() as s:
        row = s.get(ServerSettings, 1)
        assert row is not None
        loaded = load_encrypted_server_secrets(cfg.secret_key_bytes, row.encrypted_server_secrets)
        assert loaded["smtp"]["password"] == secret_smtp_pw

    # Clear SMTP.
    cleared = client.patch(
        "/api/v1/admin/settings",
        headers=owner["headers"],
        json={"clear_smtp": True},
    )
    assert cleared.status_code == 200
    assert cleared.json()["smtp_configured"] is False
    assert cleared.json()["smtp_host"] is None


def test_phase2_schema_zero_plaintext_columns_and_alembic_roundtrip(tmp_path: Path) -> None:
    forbidden_cols = {
        "attachments": {"filename", "original_filename", "mime_type", "content_type"},
        "custom_emojis": {"filename", "mime_type", "content_type"},
        "polls": {"question", "question_text", "body", "title"},
        "poll_options": {"label", "label_text", "text", "body"},
        "message_reactions": {"emoji", "reaction"},
    }
    for table_name, bad_names in forbidden_cols.items():
        table = Base.metadata.tables[table_name]
        actual = set(table.columns.keys())
        overlap = actual & bad_names
        assert not overlap, f"{table_name} has forbidden columns {overlap}"

    # Verify PostgreSQL offline SQL emits all Phase 2 tables cleanly.
    pg_buf = io.StringIO()
    pg_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option(
        "sqlalchemy.url",
        "postgresql+psycopg://campfire:campfire@localhost:5432/campfire",
    )
    with redirect_stdout(pg_buf):
        command.upgrade(pg_cfg, "0003_phase1_perf_indexes:0004_phase2_schema", sql=True)
    pg_sql = pg_buf.getvalue()
    for tbl in (
        "channel_read_states",
        "attachments",
        "custom_emojis",
        "message_reactions",
        "polls",
        "poll_options",
        "poll_votes",
    ):
        assert f"CREATE TABLE {tbl}" in pg_sql

    # Verify SQLite migration roundtrip (0004 upgrade -> downgrade -> upgrade) on a seeded 0003 DB.
    sqlite_path = tmp_path / "phase2_mig.db"
    sqlite_url = f"sqlite:///{sqlite_path}"
    eng = create_engine(sqlite_url)
    # Create only pre-Phase-2 tables to simulate schema at revision 0003_phase1_perf_indexes.
    phase2_tables = {
        "channel_read_states",
        "attachments",
        "custom_emojis",
        "message_reactions",
        "polls",
        "poll_options",
        "poll_votes",
    }
    pre_tables = [t for name, t in Base.metadata.tables.items() if name not in phase2_tables]
    Base.metadata.create_all(eng, tables=pre_tables)
    with eng.begin() as conn:
        conn.execute(text("CREATE TABLE alembic_version (version_num VARCHAR(32) NOT NULL)"))
        conn.execute(
            text("INSERT INTO alembic_version (version_num) VALUES ('0003_phase1_perf_indexes')")
        )
    eng.dispose()

    sq_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    sq_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    sq_cfg.set_main_option("sqlalchemy.url", sqlite_url)
    command.upgrade(sq_cfg, "0004_phase2_schema")
    eng = create_engine(sqlite_url)
    assert phase2_tables.issubset(set(inspect(eng).get_table_names()))
    eng.dispose()

    command.downgrade(sq_cfg, "0003_phase1_perf_indexes")
    eng = create_engine(sqlite_url)
    assert phase2_tables.isdisjoint(set(inspect(eng).get_table_names()))
    eng.dispose()

    command.upgrade(sq_cfg, "0004_phase2_schema")
    eng = create_engine(sqlite_url)
    assert phase2_tables.issubset(set(inspect(eng).get_table_names()))
    eng.dispose()

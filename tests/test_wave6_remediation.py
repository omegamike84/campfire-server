"""Wave 6 server remediation regression tests."""

from __future__ import annotations

import base64
import hashlib
import hmac
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import Attachment, Base, Invite, ServerSettings, User
from campfire_server.main import create_app
from campfire_server.pqc import (
    EMOJI_SIG_DOMAIN,
    MSG_EDIT_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    POLL_SIG_DOMAIN,
    aead_encrypt,
    build_emoji_fek_aad,
    build_emoji_sig_payload,
    build_message_edit_aad,
    build_poll_option_aad,
    build_poll_question_aad,
    build_poll_sig_payload,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    hkdf_sha384,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.security.smtp import SmtpConfig, send_reset_email
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    invite_code_prefix,
)
from campfire_server.security.totp import compute_totp

TEST_SECRET_HEX = "ab" * 32
TEST_LK_KEY = "campfire-wave6-lk-key"
TEST_LK_SECRET = "campfire-wave6-livekit-secret-not-placeholder-32ch"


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


class _RecordingWsHub:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, Any], set[str] | None]] = []

    async def broadcast_channel(
        self,
        channel_id: str | UUID,
        member_user_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        del channel_id, exclude_user_id
        members = (
            {str(uid).lower() for uid in member_user_ids}
            if member_user_ids is not None
            else None
        )
        self.events.append(("channel", event_type, payload, members))
        return 1

    async def broadcast_all(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        del exclude_user_id
        self.events.append(("all", event_type, payload, None))
        return 1

    async def disconnect_device(
        self,
        user_id: str | UUID,
        device_id: str | UUID,
        *,
        code: int = 4401,
        reason: str = "device_revoked",
    ) -> int:
        del user_id, device_id, code, reason
        return 1

    async def disconnect_user(
        self,
        user_id: str | UUID,
        *,
        code: int = 4401,
        reason: str = "revoked",
    ) -> int:
        del user_id, code, reason
        return 1

    def of_type(self, event_type: str) -> list[tuple[str, dict[str, Any], set[str] | None]]:
        return [
            (scope, payload, targets)
            for scope, etype, payload, targets in self.events
            if etype == event_type
        ]

    def clear(self) -> None:
        self.events.clear()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _seed_invite(db: _SqliteTestDb, role: str = "member") -> str:
    code = f"cf-{secrets.token_urlsafe(18)}"
    with db.sync_session() as s:
        s.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                grants_role=role,
                max_uses=10,
                use_count=0,
                revoked=False,
            )
        )
        s.commit()
    return code


def _register(client: TestClient, db: _SqliteTestDb, username: str, role: str = "member") -> dict:
    device_id = uuid4()
    ik = sig_keygen()
    dk = kem_keygen()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(f"pw-{username}".encode(), salt)
    rec_keys = derive_recovery_keys(f"rec-{username}".encode(), rec_salt)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": _seed_invite(db, role),
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(b"ct-device"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                "password_wrapped_vault": _b64(os.urandom(48)),
                "recovery_wrapped_vault": _b64(os.urandom(48)),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "user_id": data["user"]["id"],
        "device_id": str(device_id),
        "ik": ik,
        "pw_keys": pw_keys,
        "headers": _bearer(data["access_token"]),
        "access_token": data["access_token"],
    }


def _make_env(tmp_path: Path):
    db = _SqliteTestDb()
    ws_hub = _RecordingWsHub()
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        secret_key=TEST_SECRET_HEX,
        dev_mode=False,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        uploads_dir=uploads_dir,
    )
    app = create_app(settings, session_factory=db.session_factory, ws_hub=ws_hub)
    with db.sync_session() as s:
        s.add(
            ServerSettings(
                id=1,
                community_name="Wave 6 Test",
                require_invite=True,
                server_sig_public_key=app.state.server_identity.public_key,
            )
        )
        s.commit()
    return db, ws_hub, uploads_dir, app


def _make_message_body(
    user: dict,
    channel_id: str,
    epoch: int,
    cek: bytes,
    *,
    message_type: str = "default",
    attachment_ids: list[str] | None = None,
) -> dict[str, Any]:
    mid = uuid4()
    enc = encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid=str(mid),
        author_id=user["user_id"],
        epoch=epoch,
        plaintext=b'{"v":1,"body":"encrypted"}',
    )
    sig = sig_sign(
        user["ik"].private_key,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    body: dict[str, Any] = {
        "id": str(mid),
        "sender_device_id": user["device_id"],
        "epoch": epoch,
        "message_type": message_type,
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }
    if attachment_ids is not None:
        body["attachment_ids"] = attachment_ids
    return body


def _make_poll_body(
    user: dict,
    channel_id: str,
    epoch: int,
    cek: bytes,
    *,
    allows_multi_select: bool = False,
    closes_at_iso: str = "",
) -> dict[str, Any]:
    poll_id = str(uuid4())
    message_id = str(uuid4())
    q_nonce = os.urandom(12)
    q_key = hkdf_sha384(cek, salt=q_nonce, info=b"campfire-poll-key-v1:" + poll_id.encode())
    q_ct = aead_encrypt(
        q_key,
        q_nonce,
        b"Q?",
        build_poll_question_aad(channel_id, poll_id, message_id, epoch),
    )
    opts = []
    sig_opts = []
    for pos, label in enumerate([b"A", b"B"]):
        oid = str(uuid4())
        ononce = os.urandom(12)
        okey = hkdf_sha384(cek, salt=ononce, info=b"campfire-poll-key-v1:" + poll_id.encode())
        oct_ = aead_encrypt(
            okey,
            ononce,
            label,
            build_poll_option_aad(channel_id, poll_id, oid, pos, epoch),
        )
        opts.append(
            {
                "id": oid,
                "position": pos,
                "label_ciphertext": _b64(oct_),
                "label_nonce": _b64(ononce),
            }
        )
        sig_opts.append((oid, pos, ononce, oct_))
    sig = sig_sign(
        user["ik"].private_key,
        build_poll_sig_payload(
            channel_id,
            poll_id,
            message_id,
            epoch,
            q_nonce,
            q_ct,
            sig_opts,
            allows_multi_select=allows_multi_select,
            closes_at_iso=closes_at_iso,
        ),
        domain_prefix=POLL_SIG_DOMAIN,
    )
    body: dict[str, Any] = {
        "id": poll_id,
        "message_id": message_id,
        "sender_device_id": user["device_id"],
        "epoch": epoch,
        "question_ciphertext": _b64(q_ct),
        "question_nonce": _b64(q_nonce),
        "sender_sig": _b64(sig),
        "allows_multi_select": allows_multi_select,
        "options": opts,
    }
    if closes_at_iso:
        body["closes_at"] = closes_at_iso
    return body


def test_c1_mfa_enforced_on_all_manual_staff_branches(tmp_path: Path) -> None:
    db, _ws, _uploads, app = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register(client, db, "owner1", "owner")
            admin = _register(client, db, "admin1", "admin")
            mod = _register(client, db, "mod1", "moderator")
            alice = _register(client, db, "alice", "member")
            cek = os.urandom(32)

            ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "main", "type": "text"},
            )
            assert ch.status_code == 201
            ch_id = ch.json()["id"]
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/epochs",
                    headers=owner["headers"],
                    json={
                        "epoch": 1,
                        "sender_device_id": owner["device_id"],
                        "rotation_reason": "init",
                    },
                ).status_code
                == 201
            )

            # Seed Alice's message, attachment, and poll BEFORE turning on require_mfa_for_staff.
            att = client.post(
                f"/api/v1/channels/{ch_id}/attachments",
                headers={**alice["headers"], "Content-Type": "application/octet-stream"},
                content=os.urandom(64),
            )
            assert att.status_code == 201
            att_id = att.json()["attachment_id"]

            msg = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=alice["headers"],
                json=_make_message_body(alice, ch_id, 1, cek),
            )
            assert msg.status_code == 201
            msg_id = msg.json()["id"]

            poll = client.post(
                f"/api/v1/channels/{ch_id}/polls",
                headers=alice["headers"],
                json=_make_poll_body(alice, ch_id, 1, cek),
            )
            assert poll.status_code == 201
            poll_id = poll.json()["id"]

            # Enable require_mfa_for_staff; admin & mod are NOT MFA-enrolled.
            with db.sync_session() as s:
                ss = s.get(ServerSettings, 1)
                assert ss is not None
                ss.require_mfa_for_staff = True
                s.commit()

            # 1. post_message system
            r1 = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=mod["headers"],
                json=_make_message_body(mod, ch_id, 1, cek, message_type="system"),
            )
            assert r1.status_code == 403 and r1.json()["detail"] == "mfa_enrollment_required"

            # 2. delete_message (other user's)
            r2 = client.delete(
                f"/api/v1/channels/{ch_id}/messages/{msg_id}",
                headers=mod["headers"],
            )
            assert r2.status_code == 403 and r2.json()["detail"] == "mfa_enrollment_required"

            # 3. delete_attachment (other user's)
            r3 = client.delete(
                f"/api/v1/attachments/{att_id}",
                headers=mod["headers"],
            )
            assert r3.status_code == 403 and r3.json()["detail"] == "mfa_enrollment_required"

            # 4. close_poll (other user's)
            r4 = client.post(
                f"/api/v1/polls/{poll_id}/close",
                headers=mod["headers"],
            )
            assert r4.status_code == 403 and r4.json()["detail"] == "mfa_enrollment_required"

            # 5. revoke_device (other user's)
            r5 = client.post(
                f"/api/v1/keys/devices/{alice['device_id']}/revoke",
                headers=admin["headers"],
            )
            assert r5.status_code == 403 and r5.json()["detail"] == "mfa_enrollment_required"

            # Non-staff action (Alice editing/closing own poll) still succeeds.
            assert (
                client.post(f"/api/v1/polls/{poll_id}/close", headers=alice["headers"]).status_code
                == 200
            )
    finally:
        db.dispose()


def test_h2_smtp_tls_and_crlf_guards(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    import socket

    monkeypatch.setattr(
        socket,
        "getaddrinfo",
        lambda host, *args, **kwargs: [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))
        ],
    )
    db, _ws, _uploads, app = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register(client, db, "owner1", "owner")

            # Reject cleartext SMTP in production mode (use_tls=False, starttls=False).
            assert (
                client.patch(
                    "/api/v1/admin/settings",
                    headers=owner["headers"],
                    json={
                        "smtp": {
                            "host": "smtp.example.org",
                            "port": 25,
                            "use_tls": False,
                            "starttls": False,
                        }
                    },
                ).status_code
                == 422
            )

            # Reject CRLF control chars in community_name and SMTP header fields.
            assert (
                client.patch(
                    "/api/v1/admin/settings",
                    headers=owner["headers"],
                    json={"community_name": "Camp\r\nBcc: evil@example.org"},
                ).status_code
                == 422
            )
            assert (
                client.patch(
                    "/api/v1/admin/settings",
                    headers=owner["headers"],
                    json={
                        "smtp": {
                            "host": "smtp.example.org",
                            "from_address": "a@example.org\r\nX-Evil: 1",
                        }
                    },
                ).status_code
                == 422
            )

            # Explicit starttls=True with use_tls=False is accepted.
            ok = client.patch(
                "/api/v1/admin/settings",
                headers=owner["headers"],
                json={
                    "smtp": {
                        "host": "smtp.example.org",
                        "port": 587,
                        "use_tls": False,
                        "starttls": True,
                    }
                },
            )
            assert ok.status_code == 200
            assert ok.json()["smtp_starttls"] is True
            assert ok.json()["smtp_use_tls"] is False
    finally:
        db.dispose()


@pytest.mark.asyncio
async def test_h2_send_reset_email_refuses_cleartext() -> None:
    cfg = SmtpConfig(
        host="smtp.example.org",
        port=25,
        username=None,
        password=None,
        from_address="noreply@example.org",
        starttls=False,
        use_tls=False,
    )
    with pytest.raises(ValueError, match="cleartext"):
        await send_reset_email(
            cfg,
            "user@example.org",
            "tok" * 16,
            "Campfire",
            require_tls=True,
        )


def test_h3_h4_h8_m4_m18_emoji_admin_channel_hardening(tmp_path: Path) -> None:
    db, ws_hub, _uploads, app = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register(client, db, "owner1", "owner")
            admin = _register(client, db, "admin1", "admin")
            mod = _register(client, db, "mod1", "moderator")
            alice = _register(client, db, "alice", "member")
            cek = os.urandom(32)

            # Create public channel + epoch 1.
            ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "general", "type": "text", "is_private": False},
            )
            assert ch.status_code == 201
            ch_id = ch.json()["id"]
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/epochs",
                    headers=owner["headers"],
                    json={
                        "epoch": 1,
                        "sender_device_id": owner["device_id"],
                        "rotation_reason": "init",
                    },
                ).status_code
                == 201
            )

            # H-3: Reaction rejects future/non-existent epoch.
            mresp = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=alice["headers"],
                json=_make_message_body(alice, ch_id, 1, cek),
            )
            assert mresp.status_code == 201
            mid = mresp.json()["id"]
            slot_id = hmac.new(b"k" * 32, b"m|e", hashlib.sha384).hexdigest()[:64]
            bad_react = client.post(
                f"/api/v1/channels/{ch_id}/messages/{mid}/reactions",
                headers=alice["headers"],
                json={
                    "reaction_slot_id": slot_id,
                    "ciphertext_emoji": _b64(os.urandom(32)),
                    "nonce": _b64(os.urandom(12)),
                    "epoch": 99,
                },
            )
            assert bad_react.status_code == 409

            # H-8 / M-7: Preview upload rejected with 409 once attachment is linked to a message.
            att = client.post(
                f"/api/v1/channels/{ch_id}/attachments",
                headers={**alice["headers"], "Content-Type": "application/octet-stream"},
                content=os.urandom(64),
            )
            assert att.status_code == 201
            att_id = att.json()["attachment_id"]
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/messages",
                    headers=alice["headers"],
                    json=_make_message_body(alice, ch_id, 1, cek, attachment_ids=[att_id]),
                ).status_code
                == 201
            )
            with db.sync_session() as s:
                row = s.get(Attachment, UUID(att_id))
                assert row is not None and row.message_id is not None
            prev_after_link = client.post(
                f"/api/v1/attachments/{att_id}/preview",
                headers={**alice["headers"], "Content-Type": "application/octet-stream"},
                content=os.urandom(32),
            )
            assert prev_after_link.status_code == 409

            # M-4: Editing a poll message directly is rejected with 409.
            poll_body = _make_poll_body(owner, ch_id, 1, cek)
            presp = client.post(
                f"/api/v1/channels/{ch_id}/polls",
                headers=owner["headers"],
                json=poll_body,
            )
            assert presp.status_code == 201
            poll_id = presp.json()["id"]
            poll_msg_id = presp.json()["message_id"]
            edit_nonce = os.urandom(12)
            edit_ct = os.urandom(32)
            edit_sig = sig_sign(
                owner["ik"].private_key,
                build_message_edit_aad(ch_id, poll_msg_id, owner["user_id"], 1)
                + b"|"
                + edit_nonce
                + edit_ct,
                domain_prefix=MSG_EDIT_SIG_DOMAIN,
            )
            edit_poll_msg = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{poll_msg_id}",
                headers=owner["headers"],
                json={
                    "sender_device_id": owner["device_id"],
                    "epoch": 1,
                    "nonce": _b64(edit_nonce),
                    "ciphertext": _b64(edit_ct),
                    "sender_sig": _b64(edit_sig),
                },
            )
            assert edit_poll_msg.status_code == 409

            # M-18: Moderator cannot close owner's poll (hierarchy enforced).
            assert (
                client.post(f"/api/v1/polls/{poll_id}/close", headers=mod["headers"]).status_code
                == 403
            )

            # Emoji delete hierarchy: moderator cannot delete owner's custom emoji.
            eid = str(uuid4())
            blob = os.urandom(64)
            nonce = os.urandom(12)
            wfek = os.urandom(48)
            esig = sig_sign(
                owner["ik"].private_key,
                build_emoji_sig_payload(
                    eid,
                    "owner_badge",
                    owner["device_id"],
                    1,
                    nonce,
                    wfek,
                    hashlib.sha384(blob).digest(),
                ),
                domain_prefix=EMOJI_SIG_DOMAIN,
            )
            # Sanity-check AAD helper import used cleanly
            _ = build_emoji_fek_aad(eid, "owner_badge", owner["device_id"], 1)
            er = client.post(
                "/api/v1/emojis",
                headers=owner["headers"],
                json={
                    "id": eid,
                    "shortcode": "owner_badge",
                    "epoch": 1,
                    "wrapped_fek_b64": _b64(wfek),
                    "nonce_b64": _b64(nonce),
                    "sender_device_id": owner["device_id"],
                    "sender_sig_b64": _b64(esig),
                    "blob_b64": _b64(blob),
                },
            )
            assert er.status_code == 201
            assert client.delete(f"/api/v1/emojis/{eid}", headers=mod["headers"]).status_code == 403

            # Admin LIKE escaping: q='%' matches zero users (no wildcard injection).
            search_pct = client.get("/api/v1/admin/users?q=%25", headers=admin["headers"])
            assert search_pct.status_code == 200
            assert search_pct.json()["total"] == 0

            # Flipping channel is_private False -> True emits cek_rotation_required.
            ws_hub.clear()
            flipped = client.patch(
                f"/api/v1/channels/{ch_id}",
                headers=owner["headers"],
                json={"is_private": True},
            )
            assert flipped.status_code == 200
            rot_events = ws_hub.of_type("cek_rotation_required")
            assert len(rot_events) == 1
            assert rot_events[0][1]["reason"] == "visibility_changed"
            assert rot_events[0][1]["next_epoch"] == 2

            # H-4: MFA required on BOTH PUT and DELETE /api/v1/auth/email when mfa_enabled=True.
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
            bcode1, bcode2 = cf.json()["backup_codes"][:2]

            put_no_mfa = client.put(
                "/api/v1/auth/email",
                headers=alice["headers"],
                json={
                    "email": "alice@example.org",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                },
            )
            assert put_no_mfa.status_code == 401
            assert put_no_mfa.json()["mfa_required"] is True

            put_ok = client.put(
                "/api/v1/auth/email",
                headers=alice["headers"],
                json={
                    "email": "alice@example.org",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "backup_code": bcode1,
                },
            )
            assert put_ok.status_code == 200

            del_no_mfa = client.request(
                "DELETE",
                "/api/v1/auth/email",
                headers=alice["headers"],
                json={"auth_secret_b64": _b64(alice["pw_keys"].auth_secret)},
            )
            assert del_no_mfa.status_code == 401
            assert del_no_mfa.json()["mfa_required"] is True

            del_ok = client.request(
                "DELETE",
                "/api/v1/auth/email",
                headers=alice["headers"],
                json={
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "backup_code": bcode2,
                },
            )
            assert del_ok.status_code == 204

            # reset-mfa defaults to revoke_sessions=True (even with empty body).
            with db.sync_session() as s:
                au = s.get(User, UUID(alice["user_id"]))
                assert au is not None and au.mfa_enabled is True
            rst = client.post(
                f"/api/v1/admin/users/{alice['user_id']}/reset-mfa",
                headers=owner["headers"],
            )
            assert rst.status_code == 200
            assert rst.json()["sessions_revoked"] >= 1
            assert client.get("/api/v1/auth/me", headers=alice["headers"]).status_code == 401

            # POST /api/v1/auth/mfa/enroll is rate-limited (10 / 300s per user).
            codes = [
                client.post("/api/v1/auth/mfa/enroll", headers=mod["headers"]).status_code
                for _ in range(11)
            ]
            assert codes[:10] == [200] * 10
            assert codes[10] == 429
    finally:
        db.dispose()

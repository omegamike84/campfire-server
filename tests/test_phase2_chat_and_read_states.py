"""Phase 2 Track 3A tests: message edit/delete/pagination, read states & device revocation."""

from __future__ import annotations

import base64
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Attachment,
    Base,
    Channel,
    ChannelReadState,
    Invite,
    Message,
    ModerationLog,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_EDIT_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    aead_encrypt,
    build_cek_envelope_aad,
    build_message_edit_aad,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    kem_encapsulate,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.security.server_secrets import decrypt_mod_log_note
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    invite_code_prefix,
)

TEST_SECRET_HEX = "ab" * 32
TEST_LK_KEY = "campfire-track3a-lk-key"
TEST_LK_SECRET = "campfire-track3a-livekit-secret-not-placeholder-32ch"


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
    """In-memory fake AppWsHub that captures broadcast/direct/disconnect calls."""

    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, Any], set[str] | None, str | None]] = []
        self.disconnected_devices: list[tuple[str, str, int, str]] = []

    async def broadcast_channel(
        self,
        channel_id: str | UUID,
        member_user_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        members = (
            {str(uid).lower() for uid in member_user_ids}
            if member_user_ids is not None
            else None
        )
        self.events.append(
            (
                "channel",
                event_type,
                payload,
                members,
                str(exclude_user_id).lower() if exclude_user_id else None,
            )
        )
        return 1

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        self.events.append(("user", event_type, payload, {str(user_id).lower()}, None))
        return 1

    async def disconnect_device(
        self,
        user_id: str | UUID,
        device_id: str | UUID,
        *,
        code: int = 4401,
        reason: str = "device_revoked",
    ) -> int:
        self.disconnected_devices.append(
            (str(user_id).lower(), str(device_id).lower(), code, reason)
        )
        return 1

    def of_type(self, event_type: str) -> list[tuple[str, dict[str, Any], set[str] | None]]:
        return [
            (scope, payload, targets)
            for scope, etype, payload, targets, _ in self.events
            if etype == event_type
        ]

    def clear(self) -> None:
        self.events.clear()
        self.disconnected_devices.clear()


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


def _make_device_identity() -> dict[str, Any]:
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


def _register_user(
    client: TestClient,
    invite_code: str,
    username: str,
    display_name: str,
) -> dict[str, Any]:
    identity = _make_device_identity()
    salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(f"pw-{username}".encode(), salt)
    rec_keys = derive_recovery_keys(f"rec-{username}".encode(), rec_salt)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite_code,
            "username": username,
            "display_name": display_name,
            "auth_salt": _b64(salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(identity["device_id"]),
            "device_label_ciphertext": _b64(b"ct-device-label-1"),
            "ik_sig_pub": _b64(identity["ik"].public_key),
            "dk_kem_pub": _b64(identity["dk"].public_key),
            "device_self_sig": _b64(identity["self_sig"]),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(os.urandom(48)),
                "recovery_wrapped_vault": _b64(os.urandom(48)),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "user_id": data["user"]["id"],
        "username": username,
        "role": data["user"]["role"],
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
        "auth_secret": pw_keys.auth_secret,
        "identity": identity,
    }


def _sign_new_message(
    user: dict[str, Any],
    channel_id: str,
    epoch: int,
    cek: bytes,
    plaintext: bytes,
    message_id: UUID | None = None,
) -> dict[str, Any]:
    mid = message_id or uuid4()
    enc = encrypt_message(
        cek=cek,
        channel_id=channel_id,
        obj_uuid=str(mid),
        author_id=user["user_id"],
        epoch=epoch,
        plaintext=plaintext,
    )
    sig = sig_sign(
        user["identity"]["ik"].private_key,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": str(mid),
        "sender_device_id": str(user["identity"]["device_id"]),
        "epoch": epoch,
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }


def _sign_edit_message(
    user: dict[str, Any],
    channel_id: str,
    message_id: str,
    epoch: int,
    cek: bytes,
    new_plaintext: bytes,
) -> dict[str, Any]:
    nonce = os.urandom(12)
    aad = build_message_edit_aad(channel_id, message_id, user["user_id"], epoch)
    ct = aead_encrypt(cek, nonce, new_plaintext, aad)
    sig_payload = aad + b"|" + nonce + ct
    sig = sig_sign(
        user["identity"]["ik"].private_key,
        sig_payload,
        domain_prefix=MSG_EDIT_SIG_DOMAIN,
    )
    return {
        "sender_device_id": str(user["identity"]["device_id"]),
        "epoch": epoch,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
    }


def _build_env(tmp_path: Path):
    db = _SqliteTestDb()
    ws_hub = _RecordingWsHub()
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    settings = Settings(
        dev_mode=False,
        secret_key=TEST_SECRET_HEX,
        uploads_dir=uploads_dir,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url="wss://campfire.test/livekit",
        require_invite=True,
    )
    app = create_app(settings, session_factory=db.session_factory, ws_hub=ws_hub)
    with db.sync_session() as s:
        s.add(
            ServerSettings(
                id=1,
                community_name="Track 3A Test",
                require_invite=True,
                server_sig_public_key=app.state.server_identity.public_key,
            )
        )
        s.commit()
    return db, ws_hub, settings, app, uploads_dir


def test_message_edit_delete_and_attachment_cleanup(tmp_path: Path) -> None:
    db, ws_hub, settings, app, uploads_dir = _build_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner_inv = _seed_invite(db, "owner")
            mod_inv = _seed_invite(db, "moderator")
            mem_inv = _seed_invite(db, "member")

            owner = _register_user(client, owner_inv, "owner1", "Owner")
            mod = _register_user(client, mod_inv, "mod1", "Mod")
            alice = _register_user(client, mem_inv, "alice", "Alice")
            bob = _register_user(client, mem_inv, "bob", "Bob")

            ch_resp = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "general",
                    "type": "text",
                    "creator_device_id": str(owner["identity"]["device_id"]),
                },
            )
            assert ch_resp.status_code == 201, ch_resp.text
            ch_id = ch_resp.json()["id"]
            cek = os.urandom(32)

            # Alice posts message m1
            m1_payload = _sign_new_message(alice, ch_id, 1, cek, b"original secret message")
            r_post = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=_bearer(alice["access_token"]),
                json=m1_payload,
            )
            assert r_post.status_code == 201, r_post.text
            m1_id = r_post.json()["id"]
            assert r_post.json()["edited_at"] is None

            # Bob cannot edit Alice's message (403)
            bob_edit = _sign_edit_message(bob, ch_id, m1_id, 1, cek, b"hacked")
            r_bob_edit = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(bob["access_token"]),
                json=bob_edit,
            )
            assert r_bob_edit.status_code == 403

            # Unknown plaintext field rejected (422)
            alice_edit = _sign_edit_message(alice, ch_id, m1_id, 1, cek, b"edited secret")
            r_plain = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(alice["access_token"]),
                json={**alice_edit, "body": "plaintext leak"},
            )
            assert r_plain.status_code == 422

            # Tampered signature rejected (400)
            bad_sig = bytearray(base64.b64decode(alice_edit["sender_sig"]))
            bad_sig[-1] ^= 0xFF
            r_bad_sig = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(alice["access_token"]),
                json={**alice_edit, "sender_sig": _b64(bytes(bad_sig))},
            )
            assert r_bad_sig.status_code == 400

            # Epoch mismatch rejected (409)
            wrong_epoch_edit = _sign_edit_message(alice, ch_id, m1_id, 2, cek, b"wrong epoch")
            r_wrong_ep = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(alice["access_token"]),
                json=wrong_epoch_edit,
            )
            assert r_wrong_ep.status_code == 409

            # Valid author edit succeeds and broadcasts message_updated
            ws_hub.clear()
            r_edit = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(alice["access_token"]),
                json=alice_edit,
            )
            assert r_edit.status_code == 200, r_edit.text
            edited = r_edit.json()
            assert edited["edited_at"] is not None
            assert edited["ciphertext"] == alice_edit["ciphertext"]
            updated_events = ws_hub.of_type("message_updated")
            assert len(updated_events) == 1
            assert updated_events[0][1]["id"] == m1_id
            assert updated_events[0][1]["ciphertext"] == alice_edit["ciphertext"]

            # Create linked attachment blobs + an outside sentinel file to test traversal guard
            att_file = uploads_dir / f"{uuid4()}.enc"
            preview_file = uploads_dir / f"{uuid4()}.preview.enc"
            outside_file = tmp_path / "do_not_delete.enc"
            att_file.write_bytes(b"encrypted-blob")
            preview_file.write_bytes(b"encrypted-preview")
            outside_file.write_bytes(b"must-survive")

            with db.sync_session() as s:
                s.add(
                    Attachment(
                        id=uuid4(),
                        message_id=UUID(m1_id),
                        channel_id=UUID(ch_id),
                        uploader_id=UUID(alice["user_id"]),
                        storage_uuid_path=att_file.name,
                        preview_uuid_path=preview_file.name,
                        ciphertext_byte_size=14,
                    )
                )
                s.add(
                    Attachment(
                        id=uuid4(),
                        message_id=UUID(m1_id),
                        channel_id=UUID(ch_id),
                        uploader_id=UUID(alice["user_id"]),
                        storage_uuid_path=f"../{outside_file.name}",
                        preview_uuid_path=None,
                        ciphertext_byte_size=12,
                    )
                )
                s.commit()

            # Bob cannot delete Alice's message (403)
            r_bob_del = client.delete(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(bob["access_token"]),
            )
            assert r_bob_del.status_code == 403

            # Alice deletes her own message -> scrubbed + files removed + WS emitted
            ws_hub.clear()
            r_del = client.delete(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(alice["access_token"]),
            )
            assert r_del.status_code == 204
            assert not att_file.exists()
            assert not preview_file.exists()
            assert outside_file.exists()  # traversal guard protected external file

            with db.sync_session() as s:
                row = s.get(Message, UUID(m1_id))
                assert row is not None
                assert row.deleted_at is not None
                assert row.ciphertext == b""
                assert row.nonce == b""
                assert row.sender_sig == b""
                remaining_atts = (
                    s.execute(select(Attachment).where(Attachment.message_id == UUID(m1_id)))
                    .scalars()
                    .all()
                )
                assert remaining_atts == []

            del_events = ws_hub.of_type("message_deleted")
            assert len(del_events) == 1
            assert del_events[0][1]["message_id"] == m1_id
            assert del_events[0][1]["id"] == m1_id
            assert del_events[0][1]["deleted_by"] == alice["user_id"]

            # Editing a deleted message is rejected (409)
            r_edit_del = client.patch(
                f"/api/v1/channels/{ch_id}/messages/{m1_id}",
                headers=_bearer(alice["access_token"]),
                json=alice_edit,
            )
            assert r_edit_del.status_code == 409

            # Moderator deletes Alice's second message -> writes encrypted moderation log
            m2_payload = _sign_new_message(alice, ch_id, 1, cek, b"mod will delete this")
            r_post2 = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=_bearer(alice["access_token"]),
                json=m2_payload,
            )
            assert r_post2.status_code == 201
            m2_id = r_post2.json()["id"]

            r_mod_del = client.delete(
                f"/api/v1/channels/{ch_id}/messages/{m2_id}",
                headers=_bearer(mod["access_token"]),
            )
            assert r_mod_del.status_code == 204
            with db.sync_session() as s:
                logs = (
                    s.execute(
                        select(ModerationLog).where(ModerationLog.action == "message_delete")
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1
                assert logs[0].actor_id == UUID(mod["user_id"])
                assert logs[0].target_user_id == UUID(alice["user_id"])
                note_text, is_opaque = decrypt_mod_log_note(
                    settings.secret_key_bytes, logs[0].notes_encrypted
                )
                assert not is_opaque
                assert note_text is not None
                assert json.loads(note_text)["message_id"] == m2_id

            # Moderator cannot delete owner's message (403)
            m_owner = _sign_new_message(owner, ch_id, 1, cek, b"owner message")
            r_po = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=_bearer(owner["access_token"]),
                json=m_owner,
            )
            assert r_po.status_code == 201
            r_mod_owner = client.delete(
                f"/api/v1/channels/{ch_id}/messages/{r_po.json()['id']}",
                headers=_bearer(mod["access_token"]),
            )
            assert r_mod_owner.status_code == 403
    finally:
        db.dispose()


def test_cursor_pagination_12_messages_in_pages_of_5(tmp_path: Path) -> None:
    db, _ws_hub, _settings, app, _uploads_dir = _build_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner_inv = _seed_invite(db, "owner")
            owner = _register_user(client, owner_inv, "pag_owner", "Owner")

            ch_resp = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "history",
                    "type": "text",
                    "creator_device_id": str(owner["identity"]["device_id"]),
                },
            )
            assert ch_resp.status_code == 201
            ch_id = ch_resp.json()["id"]
            cek = os.urandom(32)

            posted_ids: list[str] = []
            for idx in range(12):
                payload = _sign_new_message(owner, ch_id, 1, cek, f"msg-{idx}".encode())
                resp = client.post(
                    f"/api/v1/channels/{ch_id}/messages",
                    headers=_bearer(owner["access_token"]),
                    json=payload,
                )
                assert resp.status_code == 201
                posted_ids.append(resp.json()["id"])

            # Soft-delete 1 extra message to verify deleted rows are excluded
            deleted_payload = _sign_new_message(owner, ch_id, 1, cek, b"to-delete")
            r_extra = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=_bearer(owner["access_token"]),
                json=deleted_payload,
            )
            assert r_extra.status_code == 201
            assert (
                client.delete(
                    f"/api/v1/channels/{ch_id}/messages/{r_extra.json()['id']}",
                    headers=_bearer(owner["access_token"]),
                ).status_code
                == 204
            )

            # Force 3 messages to share identical created_at to exercise (created_at, id) tiebreak
            tie_ts = datetime(2026, 6, 1, 12, 0, 0, tzinfo=UTC)
            with db.sync_session() as s:
                for mid in posted_ids[4:7]:
                    row = s.get(Message, UUID(mid))
                    assert row is not None
                    row.created_at = tie_ts
                s.commit()

            # Paginate with ?paginated=true envelope in pages of 5
            collected: list[str] = []
            params: dict[str, Any] = {"limit": 5, "paginated": "true"}
            page_sizes: list[int] = []
            has_more_flags: list[bool] = []
            while True:
                resp = client.get(
                    f"/api/v1/channels/{ch_id}/messages",
                    headers=_bearer(owner["access_token"]),
                    params=params,
                )
                assert resp.status_code == 200, resp.text
                body = resp.json()
                page_sizes.append(len(body["messages"]))
                has_more_flags.append(body["has_more"])
                assert resp.headers["X-Has-More"] == ("true" if body["has_more"] else "false")
                collected.extend(m["id"] for m in body["messages"])
                if not body["has_more"]:
                    assert body["next_before_id"] is None
                    assert body["next_before_created_at"] is None
                    break
                params = {
                    "limit": 5,
                    "paginated": "true",
                    "before_id": body["next_before_id"],
                    "before_created_at": body["next_before_created_at"],
                }

            assert page_sizes == [5, 5, 2]
            assert has_more_flags == [True, True, False]
            assert len(collected) == 12
            assert len(set(collected)) == 12
            assert set(collected) == set(posted_ids)
    finally:
        db.dispose()


def test_read_states_unread_increments_and_mute(tmp_path: Path) -> None:
    db, ws_hub, _settings, app, _uploads_dir = _build_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner_inv = _seed_invite(db, "owner")
            mem_inv = _seed_invite(db, "member")

            owner = _register_user(client, owner_inv, "rs_owner", "Owner")
            alice = _register_user(client, mem_inv, "rs_alice", "Alice")
            bob = _register_user(client, mem_inv, "rs_bob", "Bob")

            # One public channel + one private channel with only owner & alice
            pub_ch = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "public-chat",
                    "type": "text",
                    "creator_device_id": str(owner["identity"]["device_id"]),
                },
            ).json()["id"]
            priv_ch = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "secret-room",
                    "type": "text",
                    "is_private": True,
                    "member_ids": [alice["user_id"]],
                    "creator_device_id": str(owner["identity"]["device_id"]),
                },
            ).json()["id"]

            cek = os.urandom(32)
            # Owner posts 2 messages to public channel
            last_pub_id = ""
            for i in range(2):
                r = client.post(
                    f"/api/v1/channels/{pub_ch}/messages",
                    headers=_bearer(owner["access_token"]),
                    json=_sign_new_message(owner, pub_ch, 1, cek, f"pub-{i}".encode()),
                )
                assert r.status_code == 201
                last_pub_id = r.json()["id"]

            # Owner posts 1 message to private channel
            r_priv = client.post(
                f"/api/v1/channels/{priv_ch}/messages",
                headers=_bearer(owner["access_token"]),
                json=_sign_new_message(owner, priv_ch, 1, cek, b"priv-0"),
            )
            assert r_priv.status_code == 201

            # Check unread counts: owner=0/0, alice=2/1, bob=2 (private channel hidden)
            owner_rs = {
                x["channel_id"]: x
                for x in client.get(
                    "/api/v1/read-states", headers=_bearer(owner["access_token"])
                ).json()
            }
            alice_rs = {
                x["channel_id"]: x
                for x in client.get(
                    "/api/v1/read-states", headers=_bearer(alice["access_token"])
                ).json()
            }
            bob_rs = {
                x["channel_id"]: x
                for x in client.get(
                    "/api/v1/read-states", headers=_bearer(bob["access_token"])
                ).json()
            }

            assert owner_rs[pub_ch]["unread_count"] == 0
            assert owner_rs[priv_ch]["unread_count"] == 0
            assert alice_rs[pub_ch]["unread_count"] == 2
            assert alice_rs[priv_ch]["unread_count"] == 1
            assert bob_rs[pub_ch]["unread_count"] == 2
            assert priv_ch not in bob_rs

            # Alice marks public channel read -> unread=0, emits read_state_updated ONLY to alice
            ws_hub.clear()
            r_read = client.post(
                f"/api/v1/channels/{pub_ch}/read",
                headers=_bearer(alice["access_token"]),
                json={"last_read_message_id": last_pub_id},
            )
            assert r_read.status_code == 200, r_read.text
            assert r_read.json()["unread_count"] == 0
            assert r_read.json()["last_read_message_id"] == last_pub_id

            rs_events = ws_hub.of_type("read_state_updated")
            assert len(rs_events) == 1
            assert rs_events[0][0] == "user"
            assert rs_events[0][2] == {alice["user_id"].lower()}
            assert rs_events[0][1]["unread_count"] == 0

            # Alice mutes private channel -> preserves unread_count=1
            ws_hub.clear()
            r_mute = client.patch(
                f"/api/v1/channels/{priv_ch}/mute",
                headers=_bearer(alice["access_token"]),
                json={"muted": True},
            )
            assert r_mute.status_code == 200, r_mute.text
            assert r_mute.json()["muted"] is True
            assert r_mute.json()["unread_count"] == 1
            rs_mute_events = ws_hub.of_type("read_state_updated")
            assert len(rs_mute_events) == 1
            assert rs_mute_events[0][2] == {alice["user_id"].lower()}
            assert rs_mute_events[0][1]["muted"] is True

            # Verify Bob still has unread_count=2 on public channel (O(1) seq, no eager row)
            with db.sync_session() as s:
                pub_row = s.get(Channel, UUID(pub_ch))
                assert pub_row is not None
                assert pub_row.last_message_seq == 2
                bob_state = s.get(ChannelReadState, (UUID(bob["user_id"]), UUID(pub_ch)))
                assert bob_state is None
            bob_rs_after = {
                x["channel_id"]: x
                for x in client.get(
                    "/api/v1/read-states", headers=_bearer(bob["access_token"])
                ).json()
            }
            assert bob_rs_after[pub_ch]["unread_count"] == 2
    finally:
        db.dispose()


def test_device_listing_revocation_and_epoch_forward_secrecy(tmp_path: Path) -> None:
    db, ws_hub, settings, app, _uploads_dir = _build_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner_inv = _seed_invite(db, "owner")
            mem_inv = _seed_invite(db, "member")

            owner = _register_user(client, owner_inv, "dev_owner", "Owner")
            alice = _register_user(client, mem_inv, "dev_alice", "Alice")
            bob = _register_user(client, mem_inv, "dev_bob", "Bob")

            # Alice registers a second device & logs in with it
            dev2 = _make_device_identity()
            r_reg2 = client.post(
                "/api/v1/keys/devices",
                headers=_bearer(alice["access_token"]),
                json={
                    "device_id": str(dev2["device_id"]),
                    "device_label_ciphertext": _b64(b"ct-laptop-label"),
                    "ik_sig_pub": _b64(dev2["ik"].public_key),
                    "dk_kem_pub": _b64(dev2["dk"].public_key),
                    "device_self_sig": _b64(dev2["self_sig"]),
                },
            )
            assert r_reg2.status_code == 201, r_reg2.text
            r_login2 = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "dev_alice",
                    "auth_secret_b64": _b64(alice["auth_secret"]),
                    "device_id": str(dev2["device_id"]),
                },
            )
            assert r_login2.status_code == 200, r_login2.text
            dev2_access = r_login2.json()["access_token"]
            dev2_refresh = r_login2.json()["refresh_token"]

            # GET /api/v1/keys/devices/me marks current device accurately
            me_list = client.get(
                "/api/v1/keys/devices/me",
                headers=_bearer(alice["access_token"]),
            )
            assert me_list.status_code == 200
            devices = me_list.json()
            assert len(devices) == 2
            by_id = {d["device_id"]: d for d in devices}
            assert by_id[str(alice["identity"]["device_id"])]["is_current"] is True
            assert by_id[str(dev2["device_id"])]["is_current"] is False
            assert by_id[str(dev2["device_id"])]["revoked_at"] is None

            # Create a channel
            ch_id = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "vault",
                    "type": "text",
                    "creator_device_id": str(owner["identity"]["device_id"]),
                },
            ).json()["id"]

            # Bob cannot revoke Alice's device (403)
            r_bob_rev = client.post(
                f"/api/v1/keys/devices/{dev2['device_id']}/revoke",
                headers=_bearer(bob["access_token"]),
            )
            assert r_bob_rev.status_code == 403

            # Owner (admin/owner) revokes Alice's second device
            ws_hub.clear()
            r_rev = client.post(
                f"/api/v1/keys/devices/{dev2['device_id']}/revoke",
                headers=_bearer(owner["access_token"]),
            )
            assert r_rev.status_code == 200, r_rev.text
            rev_body = r_rev.json()
            assert rev_body["device_id"] == str(dev2["device_id"])
            assert rev_body["sessions_revoked"] == 1
            assert rev_body["channels_notified"] >= 1

            # Verify DB revoked_at, session invalidated, and encrypted moderation log
            with db.sync_session() as s:
                key_row = (
                    s.execute(
                        select(UserIdentityKey).where(
                            UserIdentityKey.device_id == dev2["device_id"]
                        )
                    )
                    .scalars()
                    .one()
                )
                assert key_row.revoked_at is not None
                sess_rows = (
                    s.execute(select(Session).where(Session.device_id == dev2["device_id"]))
                    .scalars()
                    .all()
                )
                assert all(sr.revoked_at is not None for sr in sess_rows)
                mod_logs = (
                    s.execute(
                        select(ModerationLog).where(ModerationLog.action == "device_revoked")
                    )
                    .scalars()
                    .all()
                )
                assert len(mod_logs) == 1
                note, is_opaque = decrypt_mod_log_note(
                    settings.secret_key_bytes, mod_logs[0].notes_encrypted
                )
                assert not is_opaque and note is not None
                assert json.loads(note)["device_id"] == str(dev2["device_id"])

            # WS disconnect + cek_rotation_required emitted to every accessible channel
            assert len(ws_hub.disconnected_devices) == 1
            assert ws_hub.disconnected_devices[0][1] == str(dev2["device_id"]).lower()
            rot_events = ws_hub.of_type("cek_rotation_required")
            assert len(rot_events) == rev_body["channels_notified"]
            assert len(rot_events) >= 1
            assert ch_id in {payload["channel_id"] for _, payload, _ in rot_events}
            for _, payload, _ in rot_events:
                assert payload["reason"] == "device_revoked"
                assert payload["excluded_device_id"] == str(dev2["device_id"])

            # Revoked device's access & refresh tokens are rejected
            assert (
                client.get("/api/v1/auth/me", headers=_bearer(dev2_access)).status_code == 401
            )
            assert (
                client.post(
                    "/api/v1/auth/refresh",
                    json={"refresh_token": dev2_refresh},
                ).status_code
                == 401
            )

            # Rotate channel to epoch 2
            r_ep2 = client.post(
                f"/api/v1/channels/{ch_id}/epochs",
                headers=_bearer(owner["access_token"]),
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["identity"]["device_id"]),
                    "rotation_reason": "device_revoked",
                },
            )
            assert r_ep2.status_code == 201, r_ep2.text

            # Uploading an epoch 2 CEK envelope for the revoked device is blocked (404)
            new_cek = os.urandom(32)
            kem_ct, ss = kem_encapsulate(dev2["dk"].public_key)
            wrap_nonce = os.urandom(12)
            aad = build_cek_envelope_aad(
                ch_id,
                2,
                str(owner["identity"]["device_id"]),
                str(dev2["device_id"]),
            )
            wrapped_cek = wrap_nonce + aead_encrypt(ss, wrap_nonce, new_cek, aad)
            env_sig = sig_sign(
                owner["identity"]["ik"].private_key,
                aad + b"|" + kem_ct + wrapped_cek,
                domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
            )
            r_env_revoked = client.post(
                f"/api/v1/channels/{ch_id}/envelopes",
                headers=_bearer(owner["access_token"]),
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["identity"]["device_id"]),
                    "envelopes": [
                        {
                            "recipient_device_id": str(dev2["device_id"]),
                            "kem_ciphertext": _b64(kem_ct),
                            "wrapped_cek": _b64(wrapped_cek),
                            "sender_sig": _b64(env_sig),
                        }
                    ],
                },
            )
            assert r_env_revoked.status_code == 404

            # Active device posting to stale epoch 1 is blocked (409)
            stale_msg = _sign_new_message(alice, ch_id, 1, new_cek, b"stale epoch msg")
            r_stale = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=_bearer(alice["access_token"]),
                json=stale_msg,
            )
            assert r_stale.status_code == 409

            # GET /api/v1/keys/devices/me shows revoked device with revoked_at set
            me_after = client.get(
                "/api/v1/keys/devices/me",
                headers=_bearer(alice["access_token"]),
            ).json()
            after_by_id = {d["device_id"]: d for d in me_after}
            assert after_by_id[str(dev2["device_id"])]["revoked_at"] is not None

            # Owner cannot have their device revoked by an admin
            admin_inv = _seed_invite(db, "admin")
            admin_user = _register_user(client, admin_inv, "dev_admin", "Admin")
            r_admin_on_owner = client.post(
                f"/api/v1/keys/devices/{owner['identity']['device_id']}/revoke",
                headers=_bearer(admin_user["access_token"]),
            )
            assert r_admin_on_owner.status_code == 403

            # Confirm User table still intact for alice
            with db.sync_session() as s:
                assert s.get(User, UUID(alice["user_id"])) is not None
    finally:
        db.dispose()

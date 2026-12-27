"""Phase 2 Wave 5 Track 5A tests: streaming encrypted attachments."""

from __future__ import annotations

import base64
import os
import secrets
import stat
from contextlib import asynccontextmanager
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
    Invite,
    ServerSettings,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    MSG_SIG_DOMAIN,
    aead_encrypt,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    invite_code_prefix,
)

TEST_SECRET_HEX = "ef" * 32
TEST_LK_KEY = "campfire-track5a-lk-key"
TEST_LK_SECRET = "campfire-track5a-livekit-secret-not-placeholder-32ch"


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
        self.sql_log: list[str] = []

        @event.listens_for(self.engine, "connect")
        def _enable_sqlite_fks(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        @event.listens_for(self.engine, "before_cursor_execute")
        def _record_queries(_conn: Any, _cur: Any, stmt: str, *_args: Any) -> None:
            self.sql_log.append(stmt)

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

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        self.events.append(("user", event_type, payload, {str(user_id).lower()}))
        return 1

    def of_type(self, event_type: str) -> list[tuple[str, dict[str, Any], set[str] | None]]:
        return [
            (scope, payload, targets)
            for scope, etype, payload, targets in self.events
            if etype == event_type
        ]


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
    return {"device_id": device_id, "ik": ik, "dk": dk, "self_sig": self_sig}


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
        "identity": identity,
    }


def _sign_new_message(
    user: dict[str, Any],
    channel_id: str,
    epoch: int,
    cek: bytes,
    plaintext: bytes,
    *,
    message_id: UUID | None = None,
    attachment_ids: list[str] | None = None,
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
    body: dict[str, Any] = {
        "id": str(mid),
        "sender_device_id": str(user["identity"]["device_id"]),
        "epoch": epoch,
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }
    if attachment_ids is not None:
        body["attachment_ids"] = attachment_ids
    return body


def _make_app(tmp_path: Path, db: _SqliteTestDb, ws_hub: _RecordingWsHub):
    uploads_dir = tmp_path / "uploads"
    settings = Settings(
        community_name="Track 5A Test",
        secret_key=TEST_SECRET_HEX,  # type: ignore[arg-type]
        dev_mode=False,
        uploads_dir=uploads_dir,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,  # type: ignore[arg-type]
    )
    app = create_app(settings=settings, session_factory=db.session_factory, ws_hub=ws_hub)
    return app, uploads_dir


def _bootstrap_users_and_channel(client: TestClient, db: _SqliteTestDb):
    owner = _register_user(client, _seed_invite(db, "owner"), "owner", "Owner")
    alice = _register_user(client, _seed_invite(db, "member"), "alice", "Alice")
    bob = _register_user(client, _seed_invite(db, "member"), "bob", "Bob")

    ch_resp = client.get("/api/v1/channels", headers=_bearer(alice["access_token"]))
    assert ch_resp.status_code == 200
    general = next(c for c in ch_resp.json() if c["name"] == "general")

    # Initialize epoch 1 on #general
    init_resp = client.post(
        f"/api/v1/channels/{general['id']}/keys/init",
        headers=_bearer(owner["access_token"]),
        json={"sender_device_id": str(owner["identity"]["device_id"])},
    )
    if init_resp.status_code not in (200, 201, 404):
        assert init_resp.status_code in (200, 201), init_resp.text

    # Create a second public text channel + a private channel
    ch2_resp = client.post(
        "/api/v1/channels",
        headers=_bearer(owner["access_token"]),
        json={
            "name": "screenshots",
            "type": "text",
            "creator_device_id": str(owner["identity"]["device_id"]),
        },
    )
    assert ch2_resp.status_code == 201, ch2_resp.text
    ch2 = ch2_resp.json()

    priv_resp = client.post(
        "/api/v1/channels",
        headers=_bearer(owner["access_token"]),
        json={
            "name": "secret-club",
            "type": "text",
            "is_private": True,
            "member_ids": [owner["user_id"], alice["user_id"]],
            "creator_device_id": str(owner["identity"]["device_id"]),
        },
    )
    assert priv_resp.status_code == 201, priv_resp.text
    priv = priv_resp.json()

    return owner, alice, bob, general, ch2, priv


def _assert_download_security_headers(resp, expected_filename: str) -> None:
    assert resp.headers["content-type"] == "application/octet-stream"
    assert resp.headers["content-disposition"] == f'attachment; filename="{expected_filename}"'
    assert resp.headers["x-content-type-options"] == "nosniff"
    assert resp.headers["content-security-policy"] == "default-src 'none'"
    assert resp.headers["cache-control"] == "private, no-store"


def test_attachment_streaming_upload_preview_roundtrip_and_zero_plaintext(tmp_path: Path) -> None:
    db = _SqliteTestDb()
    ws_hub = _RecordingWsHub()
    app, uploads_dir = _make_app(tmp_path, db, ws_hub)
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info")
            assert info.status_code == 200
            assert "encrypted_attachments" in info.json()["capabilities"]

            _owner, alice, bob, _general, ch2, priv = _bootstrap_users_and_channel(client, db)
            channel_id = ch2["id"]
            att_id = str(uuid4())
            cek = os.urandom(32)
            fek = os.urandom(32)

            # Build real encrypted payload wrapping a PNG magic header + plaintext secret name.
            secret_filename = "super-secret-tax-return.png"
            raw_image = b"\x89PNG\r\n\x1a\n" + os.urandom(150_000)  # > 64 KiB (multi-chunk)
            nonce = os.urandom(12)
            aad = f"campfire-file-v1|{channel_id}|{att_id}".encode()
            blob_ct = nonce + aead_encrypt(fek, nonce, raw_image, aad)

            # Stream raw encrypted blob with client-chosen X-Attachment-Id for AAD binding.
            # Deliberately send a deceptive filename/MIME header to assert server ignores them.
            up = client.post(
                f"/api/v1/channels/{channel_id}/attachments",
                headers={
                    **_bearer(alice["access_token"]),
                    "X-Attachment-Id": att_id,
                    "Content-Type": "application/octet-stream",
                    "Content-Disposition": f'attachment; filename="{secret_filename}"',
                    "X-Filename": secret_filename,
                },
                content=blob_ct,
            )
            assert up.status_code == 201, up.text
            meta = up.json()
            assert meta["attachment_id"] == att_id
            assert meta["channel_id"] == channel_id
            assert meta["ciphertext_byte_size"] == len(blob_ct)
            assert meta["has_preview"] is False

            # File on disk must be strictly <uploads_dir>/<uuid>.enc with mode 0600.
            blob_path = uploads_dir / f"{att_id}.enc"
            assert blob_path.is_file()
            assert stat.S_IMODE(blob_path.stat().st_mode) == 0o600
            assert not list(uploads_dir.glob(".tmp-*"))

            # Duplicate ID rejected with 409.
            dup = client.post(
                f"/api/v1/channels/{channel_id}/attachments",
                headers={**_bearer(alice["access_token"]), "X-Attachment-Id": att_id},
                content=b"duplicate-bytes-1234",
            )
            assert dup.status_code == 409

            # Non-uploader cannot upload preview.
            other_prev = client.post(
                f"/api/v1/attachments/{att_id}/preview",
                headers=_bearer(bob["access_token"]),
                content=os.urandom(128),
            )
            assert other_prev.status_code == 403

            # Upload encrypted preview thumbnail.
            raw_thumb = b"\xff\xd8\xff\xe0" + os.urandom(2048)
            pnonce = os.urandom(12)
            paad = f"campfire-preview-v1|{channel_id}|{att_id}".encode()
            prev_ct = pnonce + aead_encrypt(fek, pnonce, raw_thumb, paad)
            up_prev = client.post(
                f"/api/v1/attachments/{att_id}/preview",
                headers=_bearer(alice["access_token"]),
                content=prev_ct,
            )
            assert up_prev.status_code == 201, up_prev.text
            prev_meta = up_prev.json()
            assert prev_meta["has_preview"] is True
            assert prev_meta["ciphertext_byte_size"] == len(blob_ct) + len(prev_ct)

            preview_path = uploads_dir / f"{att_id}.preview.enc"
            assert preview_path.is_file()
            assert stat.S_IMODE(preview_path.stat().st_mode) == 0o600

            # Overwriting preview updates ciphertext_byte_size accurately (delta only).
            prev_ct_v2 = pnonce + aead_encrypt(fek, pnonce, raw_thumb + b"x" * 100, paad)
            up_prev_v2 = client.post(
                f"/api/v1/attachments/{att_id}/preview",
                headers=_bearer(alice["access_token"]),
                content=prev_ct_v2,
            )
            assert up_prev_v2.status_code == 201, up_prev_v2.text
            assert up_prev_v2.json()["ciphertext_byte_size"] == len(blob_ct) + len(prev_ct_v2)

            # Download blob & preview and verify exact byte round-trip + security headers.
            dl = client.get(
                f"/api/v1/attachments/{att_id}",
                headers=_bearer(bob["access_token"]),
            )
            assert dl.status_code == 200
            _assert_download_security_headers(dl, f"{att_id}.enc")
            assert dl.content == blob_ct

            dl_prev = client.get(
                f"/api/v1/attachments/{att_id}/preview",
                headers=_bearer(bob["access_token"]),
            )
            assert dl_prev.status_code == 200
            _assert_download_security_headers(dl_prev, f"{att_id}.preview.enc")
            assert dl_prev.content == prev_ct_v2

            # Zero-plaintext & zero raw magic-byte scan on disk and DB.
            for fpath in uploads_dir.iterdir():
                if fpath.is_file():
                    raw = fpath.read_bytes()
                    for marker in (
                        b"\x89PNG",
                        b"\xff\xd8\xff",
                        b"GIF8",
                        b"RIFF",
                        secret_filename.encode(),
                    ):
                        assert marker not in raw
            with db.sync_session() as s:
                row = s.get(Attachment, UUID(att_id))
                assert row is not None
                row_repr = repr(row.__dict__)
                assert secret_filename not in row_repr
                assert "image/png" not in row_repr
                assert not hasattr(row, "filename")
                assert not hasattr(row, "mime_type")

            # Link attachment to message & verify hydration on POST, WS, and GET (no N+1).
            msg_payload = _sign_new_message(
                alice,
                channel_id,
                1,
                cek,
                b"encrypted-caption",
                attachment_ids=[att_id],
            )
            post_msg = client.post(
                f"/api/v1/channels/{channel_id}/messages",
                headers=_bearer(alice["access_token"]),
                json=msg_payload,
            )
            assert post_msg.status_code == 201, post_msg.text
            posted = post_msg.json()
            assert posted["attachments"] == [
                {
                    "attachment_id": att_id,
                    "ciphertext_byte_size": len(blob_ct) + len(prev_ct_v2),
                    "has_preview": True,
                    "origin_domain": None,
                }
            ]

            ws_events = ws_hub.of_type("message_created")
            assert ws_events
            assert ws_events[-1][1]["attachments"] == posted["attachments"]

            # Post a second message with another attachment to verify single IN query hydration.
            att_id_2 = str(uuid4())
            up2 = client.post(
                f"/api/v1/channels/{channel_id}/attachments?attachment_id={att_id_2}",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(512),
            )
            assert up2.status_code == 201, up2.text
            post_msg2 = client.post(
                f"/api/v1/channels/{channel_id}/messages",
                headers=_bearer(alice["access_token"]),
                json=_sign_new_message(
                    alice,
                    channel_id,
                    1,
                    cek,
                    b"second-caption",
                    attachment_ids=[att_id_2],
                ),
            )
            assert post_msg2.status_code == 201, post_msg2.text

            db.sql_log.clear()
            listed = client.get(
                f"/api/v1/channels/{channel_id}/messages",
                headers=_bearer(bob["access_token"]),
            )
            assert listed.status_code == 200
            msgs = listed.json()
            assert len(msgs) == 2
            att_queries = [q for q in db.sql_log if "FROM attachments" in q]
            assert len(att_queries) == 1

            # Private channel enforces membership on upload and download.
            priv_up = client.post(
                f"/api/v1/channels/{priv['id']}/attachments",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(256),
            )
            assert priv_up.status_code == 201
            priv_att_id = priv_up.json()["attachment_id"]
            assert (
                client.post(
                    f"/api/v1/channels/{priv['id']}/attachments",
                    headers=_bearer(bob["access_token"]),
                    content=os.urandom(256),
                ).status_code
                == 403
            )
            assert (
                client.get(
                    f"/api/v1/attachments/{priv_att_id}",
                    headers=_bearer(bob["access_token"]),
                ).status_code
                == 403
            )
            assert (
                client.delete(
                    f"/api/v1/attachments/{priv_att_id}",
                    headers=_bearer(bob["access_token"]),
                ).status_code
                == 403
            )
    finally:
        db.dispose()


def test_attachment_limits_quota_cleanup_and_invalid_inputs(tmp_path: Path) -> None:
    db = _SqliteTestDb()
    ws_hub = _RecordingWsHub()
    app, uploads_dir = _make_app(tmp_path, db, ws_hub)
    try:
        with TestClient(app) as client:
            _owner, alice, _bob, _general, ch2, _priv = _bootstrap_users_and_channel(client, db)
            channel_id = ch2["id"]

            # Lower max_upload_bytes and user_quota_bytes to small testable values.
            with db.sync_session() as s:
                cfg = s.get(ServerSettings, 1)
                assert cfg is not None
                cfg.max_upload_bytes = 1024
                cfg.user_quota_bytes = 1800
                s.commit()

            # Empty body rejected.
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/attachments",
                    headers=_bearer(alice["access_token"]),
                    content=b"",
                ).status_code
                == 400
            )

            # Invalid UUID / mismatched header & query rejected.
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/attachments",
                    headers={**_bearer(alice["access_token"]), "X-Attachment-Id": "not-a-uuid"},
                    content=b"abc",
                ).status_code
                == 400
            )
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/attachments?attachment_id={uuid4()}",
                    headers={**_bearer(alice["access_token"]), "X-Attachment-Id": str(uuid4())},
                    content=b"abc",
                ).status_code
                == 400
            )

            # Exceeding max_upload_bytes returns 413 and cleans up temp/target files.
            too_big = client.post(
                f"/api/v1/channels/{channel_id}/attachments",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(1025),
            )
            assert too_big.status_code == 413
            assert not uploads_dir.exists() or list(uploads_dir.iterdir()) == []

            # Streaming without Content-Length exceeding max_upload_bytes also returns 413.
            def _gen_over_max():
                yield os.urandom(600)
                yield os.urandom(600)

            streamed_too_big = client.post(
                f"/api/v1/channels/{channel_id}/attachments",
                headers=_bearer(alice["access_token"]),
                content=_gen_over_max(),
            )
            assert streamed_too_big.status_code == 413
            assert not uploads_dir.exists() or not list(uploads_dir.glob(".tmp-*"))

            # First upload succeeds (1000 bytes).
            ok1 = client.post(
                f"/api/v1/channels/{channel_id}/attachments",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(1000),
            )
            assert ok1.status_code == 201, ok1.text

            # Second upload would push user total to 1900 > 1800 quota -> 507 + no temp files.
            quota_fail = client.post(
                f"/api/v1/channels/{channel_id}/attachments",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(900),
            )
            assert quota_fail.status_code == 507
            assert not list(uploads_dir.glob(".tmp-*"))
            assert len(list(uploads_dir.glob("*.enc"))) == 1

            # Preview exceeding remaining quota (800 remaining) -> 507 and no temp/preview file.
            att1_id = ok1.json()["attachment_id"]
            prev_quota_fail = client.post(
                f"/api/v1/attachments/{att1_id}/preview",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(801),
            )
            assert prev_quota_fail.status_code == 507
            assert not list(uploads_dir.glob(".tmp-*"))
            assert not (uploads_dir / f"{att1_id}.preview.enc").exists()
    finally:
        db.dispose()


def test_attachment_hijack_reuse_and_delete_cleanup(tmp_path: Path) -> None:
    db = _SqliteTestDb()
    ws_hub = _RecordingWsHub()
    app, uploads_dir = _make_app(tmp_path, db, ws_hub)
    try:
        with TestClient(app) as client:
            owner, alice, bob, general, ch2, _priv = _bootstrap_users_and_channel(client, db)
            cek = os.urandom(32)

            # Ensure general has epoch 1 initialized for tests.
            with db.sync_session() as s:
                from campfire_server.db import ChannelKeyEpoch

                gen_id = UUID(general["id"])
                if s.get(ChannelKeyEpoch, (gen_id, 1)) is None:
                    s.add(
                        ChannelKeyEpoch(
                            channel_id=gen_id,
                            epoch=1,
                            created_by_device_id=owner["identity"]["device_id"],
                            rotation_reason="test_init",
                        )
                    )
                    s.commit()

            # Alice uploads an attachment in ch2.
            up = client.post(
                f"/api/v1/channels/{ch2['id']}/attachments",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(512),
            )
            assert up.status_code == 201
            att_id = up.json()["attachment_id"]
            up_prev = client.post(
                f"/api/v1/attachments/{att_id}/preview",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(128),
            )
            assert up_prev.status_code == 201

            # Cross-user hijack rejected (403).
            assert (
                client.post(
                    f"/api/v1/channels/{ch2['id']}/messages",
                    headers=_bearer(bob["access_token"]),
                    json=_sign_new_message(
                        bob, ch2["id"], 1, cek, b"hijack", attachment_ids=[att_id]
                    ),
                ).status_code
                == 403
            )

            # Cross-channel hijack rejected (403).
            assert (
                client.post(
                    f"/api/v1/channels/{general['id']}/messages",
                    headers=_bearer(alice["access_token"]),
                    json=_sign_new_message(
                        alice, general["id"], 1, cek, b"cross-channel", attachment_ids=[att_id]
                    ),
                ).status_code
                == 403
            )

            # Duplicate attachment_ids in one message rejected (400).
            assert (
                client.post(
                    f"/api/v1/channels/{ch2['id']}/messages",
                    headers=_bearer(alice["access_token"]),
                    json=_sign_new_message(
                        alice, ch2["id"], 1, cek, b"dup", attachment_ids=[att_id, att_id]
                    ),
                ).status_code
                == 400
            )

            # Unknown attachment rejected (404).
            assert (
                client.post(
                    f"/api/v1/channels/{ch2['id']}/messages",
                    headers=_bearer(alice["access_token"]),
                    json=_sign_new_message(
                        alice, ch2["id"], 1, cek, b"missing", attachment_ids=[str(uuid4())]
                    ),
                ).status_code
                == 404
            )

            # Valid message link succeeds.
            msg1 = client.post(
                f"/api/v1/channels/{ch2['id']}/messages",
                headers=_bearer(alice["access_token"]),
                json=_sign_new_message(
                    alice, ch2["id"], 1, cek, b"legit", attachment_ids=[att_id]
                ),
            )
            assert msg1.status_code == 201, msg1.text
            msg1_id = msg1.json()["id"]

            # Reusing already-linked attachment rejected (409).
            assert (
                client.post(
                    f"/api/v1/channels/{ch2['id']}/messages",
                    headers=_bearer(alice["access_token"]),
                    json=_sign_new_message(
                        alice, ch2["id"], 1, cek, b"reuse", attachment_ids=[att_id]
                    ),
                ).status_code
                == 409
            )

            # Message delete cleans up linked attachment rows and both .enc/.preview.enc files.
            assert (uploads_dir / f"{att_id}.enc").is_file()
            assert (uploads_dir / f"{att_id}.preview.enc").is_file()
            del_msg = client.delete(
                f"/api/v1/channels/{ch2['id']}/messages/{msg1_id}",
                headers=_bearer(alice["access_token"]),
            )
            assert del_msg.status_code == 204
            assert not (uploads_dir / f"{att_id}.enc").exists()
            assert not (uploads_dir / f"{att_id}.preview.enc").exists()
            with db.sync_session() as s:
                assert s.get(Attachment, UUID(att_id)) is None

            # Direct DELETE /attachments/{id} cleans up both files and enforces auth.
            up2 = client.post(
                f"/api/v1/channels/{ch2['id']}/attachments",
                headers=_bearer(alice["access_token"]),
                content=os.urandom(300),
            )
            assert up2.status_code == 201
            att2_id = up2.json()["attachment_id"]
            assert (
                client.post(
                    f"/api/v1/attachments/{att2_id}/preview",
                    headers=_bearer(alice["access_token"]),
                    content=os.urandom(100),
                ).status_code
                == 201
            )
            assert (
                client.delete(
                    f"/api/v1/attachments/{att2_id}",
                    headers=_bearer(bob["access_token"]),
                ).status_code
                == 403
            )
            assert (
                client.delete(
                    f"/api/v1/attachments/{att2_id}",
                    headers=_bearer(owner["access_token"]),
                ).status_code
                == 204
            )
            assert not (uploads_dir / f"{att2_id}.enc").exists()
            assert not (uploads_dir / f"{att2_id}.preview.enc").exists()
            with db.sync_session() as s:
                assert (
                    s.execute(select(Attachment).where(Attachment.id == UUID(att2_id))).first()
                    is None
                )
    finally:
        db.dispose()


def test_caddyfiles_have_scoped_attachment_body_limits() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    for name in ("Caddyfile", "Caddyfile.dev"):
        text = (repo_root / name).read_text(encoding="utf-8")
        wh_idx = text.index("handle @webhooks")
        att_idx = text.index("handle @attachment_uploads")
        api_idx = text.index("handle @api_paths")
        assert wh_idx < att_idx < api_idx, f"{name} matcher order invalid"
        assert "path /api/v1/channels/*/attachments /api/v1/attachments/*/preview" in text
        if name == "Caddyfile":
            assert "max_size {$CAMPFIRE_MAX_UPLOAD_BODY:55MB}" in text
        else:
            assert "max_size 55MB" in text
        assert "max_size 2MB" in text

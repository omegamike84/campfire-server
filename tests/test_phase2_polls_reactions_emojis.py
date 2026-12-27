"""Phase 2 Track 4A tests: encrypted reactions, custom server emojis, and zero-knowledge polls."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import stat
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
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
    Base,
    Channel,
    ChannelReadState,
    CustomEmoji,
    Invite,
    Message,
    MessageReaction,
    Poll,
    PollOption,
    ServerSettings,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    EMOJI_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    POLL_SIG_DOMAIN,
    aead_encrypt,
    build_emoji_fek_aad,
    build_emoji_sig_payload,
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
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    invite_code_prefix,
)

TEST_SECRET_HEX = "cd" * 32
TEST_LK_KEY = "campfire-track4a-lk-key"
TEST_LK_SECRET = "campfire-track4a-livekit-secret-not-placeholder-32ch"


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
        self.sql_count = 0

        @event.listens_for(self.engine, "connect")
        def _enable_sqlite_fks(dbapi_conn: Any, _connection_record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        @event.listens_for(self.engine, "before_cursor_execute")
        def _count_queries(*_args: Any, **_kwargs: Any) -> None:
            self.sql_count += 1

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

    def clear(self) -> None:
        self.events.clear()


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


def _build_reaction_payload(
    cek: bytes,
    channel_id: str,
    message_id: str,
    user_id: str,
    epoch: int,
    emoji_text: str,
) -> dict[str, Any]:
    slot_key = hkdf_sha384(
        ikm=cek,
        salt=b"",
        info=b"campfire-react-slot-v1|" + channel_id.encode("utf-8"),
        length=32,
    )
    slot_id = hmac.new(
        slot_key,
        f"{message_id}|{emoji_text}".encode(),
        hashlib.sha384,
    ).hexdigest()[:64]
    nonce = os.urandom(12)
    k_react = hkdf_sha384(
        ikm=cek,
        salt=nonce,
        info=b"campfire-react-key-v1:" + message_id.encode("utf-8"),
        length=32,
    )
    aad = (
        f"campfire-react-aad-v1|{channel_id}|{message_id}|{user_id}|{slot_id}|{epoch}"
    ).encode()
    ct = aead_encrypt(k_react, nonce, emoji_text.encode("utf-8"), aad)
    return {
        "reaction_slot_id": slot_id,
        "ciphertext_emoji": _b64(ct),
        "nonce": _b64(nonce),
        "epoch": epoch,
    }


def _build_emoji_payload(
    user: dict[str, Any],
    shortcode: str,
    epoch: int,
    raw_media_bytes: bytes,
    emoji_id: UUID | None = None,
) -> tuple[dict[str, Any], bytes]:
    eid = str(emoji_id or uuid4())
    fek = os.urandom(32)
    server_emoji_key = os.urandom(32)
    nonce = os.urandom(12)
    blob_nonce = os.urandom(12)
    blob_aad = f"campfire-emoji-blob-aad-v1|{eid}|{shortcode}|{epoch}".encode()
    blob_ct = blob_nonce + aead_encrypt(fek, blob_nonce, raw_media_bytes, blob_aad)

    fek_aad = build_emoji_fek_aad(eid, shortcode, str(user["identity"]["device_id"]), epoch)
    wrapped_fek = aead_encrypt(server_emoji_key, nonce, fek, fek_aad)
    blob_sha384 = hashlib.sha384(blob_ct).digest()
    sig_payload = build_emoji_sig_payload(
        eid, shortcode, str(user["identity"]["device_id"]), epoch, nonce, wrapped_fek, blob_sha384
    )
    sig = sig_sign(
        user["identity"]["ik"].private_key,
        sig_payload,
        domain_prefix=EMOJI_SIG_DOMAIN,
    )
    payload = {
        "id": eid,
        "shortcode": shortcode,
        "epoch": epoch,
        "wrapped_fek_b64": _b64(wrapped_fek),
        "nonce_b64": _b64(nonce),
        "sender_device_id": str(user["identity"]["device_id"]),
        "sender_sig_b64": _b64(sig),
        "blob_b64": _b64(blob_ct),
    }
    return payload, blob_ct


def _build_poll_payload(
    user: dict[str, Any],
    channel_id: str,
    epoch: int,
    cek: bytes,
    question: str,
    option_labels: list[str],
    *,
    allows_multi_select: bool = False,
    closes_at: str | None = None,
) -> dict[str, Any]:
    poll_id = str(uuid4())
    message_id = str(uuid4())
    q_nonce = os.urandom(12)
    q_key = hkdf_sha384(
        ikm=cek,
        salt=q_nonce,
        info=b"campfire-poll-key-v1:" + poll_id.encode("utf-8"),
        length=32,
    )
    q_aad = build_poll_question_aad(channel_id, poll_id, message_id, epoch)
    q_ct = aead_encrypt(q_key, q_nonce, question.encode("utf-8"), q_aad)

    options_payload: list[dict[str, Any]] = []
    sig_options: list[tuple[str | bytes, int, bytes, bytes]] = []
    for pos, label in enumerate(option_labels):
        opt_id = str(uuid4())
        opt_nonce = os.urandom(12)
        opt_key = hkdf_sha384(
            ikm=cek,
            salt=opt_nonce,
            info=b"campfire-poll-key-v1:" + poll_id.encode("utf-8"),
            length=32,
        )
        opt_aad = build_poll_option_aad(channel_id, poll_id, opt_id, pos, epoch)
        opt_ct = aead_encrypt(opt_key, opt_nonce, label.encode("utf-8"), opt_aad)
        options_payload.append(
            {
                "id": opt_id,
                "position": pos,
                "label_ciphertext": _b64(opt_ct),
                "label_nonce": _b64(opt_nonce),
            }
        )
        sig_options.append((opt_id, pos, opt_nonce, opt_ct))

    closes_at_iso = ""
    if closes_at is not None:
        closes_at_iso = (
            datetime.fromisoformat(closes_at.replace("Z", "+00:00"))
            .astimezone(UTC)
            .strftime("%Y-%m-%dT%H:%M:%SZ")
        )
    sig_payload = build_poll_sig_payload(
        channel_id,
        poll_id,
        message_id,
        epoch,
        q_nonce,
        q_ct,
        sig_options,
        allows_multi_select=allows_multi_select,
        closes_at_iso=closes_at_iso,
    )
    sender_sig = sig_sign(
        user["identity"]["ik"].private_key,
        sig_payload,
        domain_prefix=POLL_SIG_DOMAIN,
    )
    body: dict[str, Any] = {
        "id": poll_id,
        "message_id": message_id,
        "sender_device_id": str(user["identity"]["device_id"]),
        "epoch": epoch,
        "question_ciphertext": _b64(q_ct),
        "question_nonce": _b64(q_nonce),
        "sender_sig": _b64(sender_sig),
        "allows_multi_select": allows_multi_select,
        "options": options_payload,
    }
    if closes_at is not None:
        body["closes_at"] = closes_at
    return body


def _make_test_env(tmp_path: Path):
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
                community_name="Track 4A Test Community",
                require_invite=True,
                server_sig_public_key=app.state.server_identity.public_key,
            )
        )
        s.commit()
    return db, ws_hub, uploads_dir, app


def _bootstrap_users_and_channel(client: TestClient, db: _SqliteTestDb):
    owner = _register_user(client, _seed_invite(db, "owner"), "owner1", "Owner")
    mod = _register_user(client, _seed_invite(db, "moderator"), "mod1", "Mod")
    alice = _register_user(client, _seed_invite(db, "member"), "alice", "Alice")
    bob = _register_user(client, _seed_invite(db, "member"), "bob", "Bob")

    ch_resp = client.post(
        "/api/v1/channels",
        headers=_bearer(owner["access_token"]),
        json={"name": "general", "type": "text", "is_private": False},
    )
    assert ch_resp.status_code == 201, ch_resp.text
    channel_id = ch_resp.json()["id"]

    # Ensure epoch 1 exists
    ep_resp = client.post(
        f"/api/v1/channels/{channel_id}/epochs",
        headers=_bearer(owner["access_token"]),
        json={
            "epoch": 1,
            "sender_device_id": str(owner["identity"]["device_id"]),
            "rotation_reason": "init",
        },
    )
    assert ep_resp.status_code == 201, ep_resp.text

    priv_resp = client.post(
        "/api/v1/channels",
        headers=_bearer(owner["access_token"]),
        json={
            "name": "secret",
            "type": "text",
            "is_private": True,
            "member_ids": [owner["user_id"], alice["user_id"]],
        },
    )
    assert priv_resp.status_code == 201, priv_resp.text
    private_channel_id = priv_resp.json()["id"]
    return owner, mod, alice, bob, channel_id, private_channel_id


def test_info_exposes_phase2_wave4_capabilities(tmp_path: Path) -> None:
    db, _ws_hub, _uploads, app = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            resp = client.get("/api/v1/info")
            assert resp.status_code == 200
            caps = resp.json()["capabilities"]
            assert "polls" in caps
            assert "reactions" in caps
            assert "custom_emojis" in caps
    finally:
        db.dispose()


def test_reactions_add_idempotent_remove_and_zero_plaintext(tmp_path: Path) -> None:
    db, ws_hub, _uploads, app = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            _owner, _mod, alice, bob, channel_id, private_channel_id = (
                _bootstrap_users_and_channel(client, db)
            )
            cek = os.urandom(32)
            msg_payload = _sign_new_message(
                alice, channel_id, 1, cek, json.dumps({"v": 1, "body": "secret text"}).encode()
            )
            mresp = client.post(
                f"/api/v1/channels/{channel_id}/messages",
                headers=_bearer(alice["access_token"]),
                json=msg_payload,
            )
            assert mresp.status_code == 201
            message_id = mresp.json()["id"]

            ws_hub.clear()
            secret_emoji = "🔥"
            alice_react = _build_reaction_payload(
                cek, channel_id, message_id, alice["user_id"], 1, secret_emoji
            )
            slot_id = alice_react["reaction_slot_id"]

            # Reject plaintext/unknown field
            bad = dict(alice_react)
            bad["emoji"] = secret_emoji
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions",
                    headers=_bearer(alice["access_token"]),
                    json=bad,
                ).status_code
                == 422
            )

            # Reject bad slot id
            bad_slot = dict(alice_react)
            bad_slot["reaction_slot_id"] = "NOT_HEX_UPPER"
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions",
                    headers=_bearer(alice["access_token"]),
                    json=bad_slot,
                ).status_code
                == 422
            )

            # Alice adds reaction
            r1 = client.post(
                f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions",
                headers=_bearer(alice["access_token"]),
                json=alice_react,
            )
            assert r1.status_code == 200, r1.text
            assert r1.json()["reactions"] == [
                {
                    "reaction_slot_id": slot_id,
                    "count": 1,
                    "me_reacted": True,
                    "ciphertext_emoji_b64": alice_react["ciphertext_emoji"],
                    "nonce_b64": alice_react["nonce"],
                    "epoch": 1,
                    "sample_user_id": alice["user_id"],
                }
            ]

            # Idempotent re-add keeps count == 1
            r1_dup = client.post(
                f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions",
                headers=_bearer(alice["access_token"]),
                json=alice_react,
            )
            assert r1_dup.status_code == 200
            assert r1_dup.json()["reactions"][0]["count"] == 1

            # Bob adds same reaction slot
            bob_react = _build_reaction_payload(
                cek, channel_id, message_id, bob["user_id"], 1, secret_emoji
            )
            assert bob_react["reaction_slot_id"] == slot_id
            r2 = client.post(
                f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions",
                headers=_bearer(bob["access_token"]),
                json=bob_react,
            )
            assert r2.status_code == 200
            assert r2.json()["reactions"][0]["count"] == 2
            assert r2.json()["reactions"][0]["me_reacted"] is True

            react_events = ws_hub.of_type("reaction_updated")
            assert len(react_events) == 3
            last_ev = react_events[-1][1]
            assert last_ev["action"] == "add"
            assert last_ev["count"] == 2
            assert last_ev["reaction_slot_id"] == slot_id
            assert last_ev["ciphertext_emoji_b64"]
            assert last_ev["nonce_b64"]
            assert last_ev["sample_user_id"] == alice["user_id"]
            assert "me_reacted" not in last_ev

            # Zero plaintext emoji in DB
            with db.sync_session() as s:
                db_rows = s.execute(select(MessageReaction)).scalars().all()
                assert len(db_rows) == 2
                for row in db_rows:
                    assert secret_emoji.encode("utf-8") not in row.ciphertext_emoji
                    assert secret_emoji not in row.reaction_slot_id

            # Batched messages list embeds aggregated reactions with viewer-scoped me_reacted
            list_alice = client.get(
                f"/api/v1/channels/{channel_id}/messages",
                headers=_bearer(alice["access_token"]),
            )
            assert list_alice.status_code == 200
            assert list_alice.json()[0]["reactions"][0]["count"] == 2
            assert list_alice.json()[0]["reactions"][0]["me_reacted"] is True

            # Alice removes her reaction -> count drops to 1, Bob's remains
            ws_hub.clear()
            del_resp = client.delete(
                f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions/{slot_id}",
                headers=_bearer(alice["access_token"]),
            )
            assert del_resp.status_code == 204
            del_events = ws_hub.of_type("reaction_updated")
            assert len(del_events) == 1
            assert del_events[0][1]["action"] == "remove"
            assert del_events[0][1]["count"] == 1
            assert del_events[0][1]["ciphertext_emoji_b64"] is not None
            # sample_user_id MUST reflect Bob (the remaining sample row), not Alice (remover)
            assert del_events[0][1]["sample_user_id"] == bob["user_id"]
            assert del_events[0][1]["user_id"] == alice["user_id"]

            list_alice_after = client.get(
                f"/api/v1/channels/{channel_id}/messages",
                headers=_bearer(alice["access_token"]),
            )
            assert list_alice_after.json()[0]["reactions"][0]["count"] == 1
            assert list_alice_after.json()[0]["reactions"][0]["me_reacted"] is False

            # Bob removes his reaction -> count drops to 0, sample cleared
            ws_hub.clear()
            assert (
                client.delete(
                    f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions/{slot_id}",
                    headers=_bearer(bob["access_token"]),
                ).status_code
                == 204
            )
            del_events2 = ws_hub.of_type("reaction_updated")
            assert del_events2[0][1]["count"] == 0
            assert del_events2[0][1]["ciphertext_emoji_b64"] is None
            assert del_events2[0][1]["sample_user_id"] is None

            # Bob blocked on private channel message reactions
            ep_priv = client.post(
                f"/api/v1/channels/{private_channel_id}/epochs",
                headers=_bearer(_owner["access_token"]),
                json={
                    "epoch": 1,
                    "sender_device_id": str(_owner["identity"]["device_id"]),
                    "rotation_reason": "init",
                },
            )
            assert ep_priv.status_code == 201
            pmsg = _sign_new_message(alice, private_channel_id, 1, cek, b'{"body":"priv"}')
            pm_resp = client.post(
                f"/api/v1/channels/{private_channel_id}/messages",
                headers=_bearer(alice["access_token"]),
                json=pmsg,
            )
            assert pm_resp.status_code == 201
            pmid = pm_resp.json()["id"]
            assert (
                client.post(
                    f"/api/v1/channels/{private_channel_id}/messages/{pmid}/reactions",
                    headers=_bearer(bob["access_token"]),
                    json=bob_react,
                ).status_code
                == 403
            )

            # Deleted message rejects reactions (409)
            assert (
                client.delete(
                    f"/api/v1/channels/{channel_id}/messages/{message_id}",
                    headers=_bearer(alice["access_token"]),
                ).status_code
                == 204
            )
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/messages/{message_id}/reactions",
                    headers=_bearer(alice["access_token"]),
                    json=alice_react,
                ).status_code
                == 409
            )
    finally:
        db.dispose()


def test_custom_emojis_lifecycle_headers_and_zero_magic_bytes(tmp_path: Path) -> None:
    db, ws_hub, uploads_dir, app = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            _owner, mod, alice, _bob, _ch, _priv = _bootstrap_users_and_channel(client, db)
            png_magic = b"\x89PNG\r\n\x1a\n" + os.urandom(128)
            jpeg_magic = b"\xff\xd8\xff\xe0" + os.urandom(128)

            # Member cannot create custom emoji (403)
            member_payload, _ = _build_emoji_payload(alice, "campfire_wave", 1, png_magic)
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(alice["access_token"]),
                    json=member_payload,
                ).status_code
                == 403
            )

            # Bad shortcode rejected (422)
            bad_sc, _ = _build_emoji_payload(mod, "Bad-Emoji!", 1, png_magic)
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(mod["access_token"]),
                    json=bad_sc,
                ).status_code
                == 422
            )

            # Plaintext metadata field rejected (422)
            extra_field, _ = _build_emoji_payload(mod, "sparkle_fire", 1, png_magic)
            extra_field["filename"] = "fire.png"
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(mod["access_token"]),
                    json=extra_field,
                ).status_code
                == 422
            )

            # Tampered signature rejected (400)
            tampered, _ = _build_emoji_payload(mod, "tampered_one", 1, png_magic)
            raw_sig = bytearray(base64.b64decode(tampered["sender_sig_b64"]))
            raw_sig[5] ^= 0xFF
            tampered["sender_sig_b64"] = _b64(bytes(raw_sig))
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(mod["access_token"]),
                    json=tampered,
                ).status_code
                == 400
            )

            # Tampered blob_b64 (with untouched signature) rejected (400)
            tampered_blob, _ = _build_emoji_payload(mod, "tampered_blob", 1, png_magic)
            raw_blob = bytearray(base64.b64decode(tampered_blob["blob_b64"]))
            raw_blob[0] ^= 0xAA
            tampered_blob["blob_b64"] = _b64(bytes(raw_blob))
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(mod["access_token"]),
                    json=tampered_blob,
                ).status_code
                == 400
            )

            # Mismatched sender_device_id rejected (403)
            mismatch, _ = _build_emoji_payload(alice, "mismatch_dev", 1, png_magic)
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(mod["access_token"]),
                    json=mismatch,
                ).status_code
                == 403
            )

            # Valid create by moderator
            ws_hub.clear()
            valid_payload, expected_ct = _build_emoji_payload(mod, "campfire_logs", 1, png_magic)
            resp = client.post(
                "/api/v1/emojis",
                headers=_bearer(mod["access_token"]),
                json=valid_payload,
            )
            assert resp.status_code == 201, resp.text
            emoji_id = resp.json()["id"]
            assert resp.json()["shortcode"] == "campfire_logs"
            assert resp.json()["created_by"] == mod["user_id"]

            ev = ws_hub.of_type("custom_emoji_updated")
            assert len(ev) == 1
            assert ev[0][1] == {
                "action": "created",
                "emoji_id": emoji_id,
                "shortcode": "campfire_logs",
            }

            # Duplicate shortcode rejected (409)
            dup_payload, _ = _build_emoji_payload(mod, "campfire_logs", 1, jpeg_magic)
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(mod["access_token"]),
                    json=dup_payload,
                ).status_code
                == 409
            )

            # Second emoji to verify alphabetical ordering on GET /api/v1/emojis
            second_payload, _ = _build_emoji_payload(mod, "alpha_ember", 1, jpeg_magic)
            assert (
                client.post(
                    "/api/v1/emojis",
                    headers=_bearer(mod["access_token"]),
                    json=second_payload,
                ).status_code
                == 201
            )

            listing = client.get("/api/v1/emojis", headers=_bearer(alice["access_token"]))
            assert listing.status_code == 200
            assert [e["shortcode"] for e in listing.json()] == ["alpha_ember", "campfire_logs"]

            # On-disk blob is strictly encrypted (zero PNG/JPEG magic bytes) & mode 0600
            blob_file = uploads_dir / "emojis" / f"{emoji_id}.enc"
            assert blob_file.is_file()
            assert stat.S_IMODE(blob_file.stat().st_mode) == 0o600
            disk_bytes = blob_file.read_bytes()
            assert disk_bytes == expected_ct
            assert not disk_bytes.startswith(b"\x89PNG\r\n\x1a\n")
            assert b"\x89PNG\r\n\x1a\n" not in disk_bytes

            # Blob download returns strict security headers
            blob_resp = client.get(
                f"/api/v1/emojis/{emoji_id}/blob",
                headers=_bearer(alice["access_token"]),
            )
            assert blob_resp.status_code == 200
            assert blob_resp.content == expected_ct
            assert blob_resp.headers["content-type"] == "application/octet-stream"
            assert (
                blob_resp.headers["content-disposition"]
                == f'attachment; filename="{emoji_id}.enc"'
            )
            assert blob_resp.headers["x-content-type-options"] == "nosniff"
            assert blob_resp.headers["content-security-policy"] == "default-src 'none'"
            assert blob_resp.headers["cache-control"] == "private, no-store"

            # Member cannot delete (403)
            assert (
                client.delete(
                    f"/api/v1/emojis/{emoji_id}",
                    headers=_bearer(alice["access_token"]),
                ).status_code
                == 403
            )

            # Mod deletes -> removes DB row + .enc file + broadcasts deleted
            ws_hub.clear()
            assert (
                client.delete(
                    f"/api/v1/emojis/{emoji_id}",
                    headers=_bearer(mod["access_token"]),
                ).status_code
                == 204
            )
            assert not blob_file.exists()
            with db.sync_session() as s:
                assert s.get(CustomEmoji, UUID(emoji_id)) is None
            del_ev = ws_hub.of_type("custom_emoji_updated")
            assert len(del_ev) == 1
            assert del_ev[0][1] == {
                "action": "deleted",
                "emoji_id": emoji_id,
                "shortcode": "campfire_logs",
            }
    finally:
        db.dispose()


def test_polls_create_vote_multi_close_expiry_and_zero_plaintext(tmp_path: Path) -> None:
    db, ws_hub, _uploads, app = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner, mod, alice, bob, channel_id, _priv = _bootstrap_users_and_channel(client, db)
            cek = os.urandom(32)
            secret_q = "Where should we camp tonight?"
            secret_opts = ["Pine Ridge", "Silver Lake", "Cedar Creek"]

            # Reject plaintext field
            bad_plain = _build_poll_payload(alice, channel_id, 1, cek, secret_q, secret_opts)
            bad_plain["question"] = secret_q
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/polls",
                    headers=_bearer(alice["access_token"]),
                    json=bad_plain,
                ).status_code
                == 422
            )

            # Reject <2 options
            too_few = _build_poll_payload(alice, channel_id, 1, cek, secret_q, ["Only One"])
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/polls",
                    headers=_bearer(alice["access_token"]),
                    json=too_few,
                ).status_code
                == 422
            )

            # Reject tampered PQ signature (400)
            tampered = _build_poll_payload(alice, channel_id, 1, cek, secret_q, secret_opts)
            sig_bytes = bytearray(base64.b64decode(tampered["sender_sig"]))
            sig_bytes[12] ^= 0xFF
            tampered["sender_sig"] = _b64(bytes(sig_bytes))
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/polls",
                    headers=_bearer(alice["access_token"]),
                    json=tampered,
                ).status_code
                == 400
            )

            # Tampering allows_multi_select fails PQ signature verification (400)
            tampered_multi = _build_poll_payload(
                alice, channel_id, 1, cek, secret_q, secret_opts, allows_multi_select=False
            )
            tampered_multi["allows_multi_select"] = True
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/polls",
                    headers=_bearer(alice["access_token"]),
                    json=tampered_multi,
                ).status_code
                == 400
            )

            # Tampering closes_at fails PQ signature verification (400)
            t1_iso = (datetime.now(UTC) + timedelta(hours=1)).strftime("%Y-%m-%dT%H:%M:%SZ")
            t2_iso = (datetime.now(UTC) + timedelta(hours=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
            tampered_close = _build_poll_payload(
                alice, channel_id, 1, cek, secret_q, secret_opts, closes_at=t1_iso
            )
            tampered_close["closes_at"] = t2_iso
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/polls",
                    headers=_bearer(alice["access_token"]),
                    json=tampered_close,
                ).status_code
                == 400
            )

            # Tampering option position fails PQ signature verification (400)
            tampered_pos = _build_poll_payload(alice, channel_id, 1, cek, secret_q, secret_opts)
            tampered_pos["options"][0]["position"], tampered_pos["options"][1]["position"] = (
                tampered_pos["options"][1]["position"],
                tampered_pos["options"][0]["position"],
            )
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/polls",
                    headers=_bearer(alice["access_token"]),
                    json=tampered_pos,
                ).status_code
                == 400
            )

            # Create single-choice poll
            ws_hub.clear()
            poll_body = _build_poll_payload(
                alice, channel_id, 1, cek, secret_q, secret_opts, allows_multi_select=False
            )
            presp = client.post(
                f"/api/v1/channels/{channel_id}/polls",
                headers=_bearer(alice["access_token"]),
                json=poll_body,
            )
            assert presp.status_code == 201, presp.text
            poll_data = presp.json()
            poll_id = poll_data["id"]
            opt0_id = poll_data["options"][0]["id"]
            opt1_id = poll_data["options"][1]["id"]
            assert poll_data["total_voters"] == 0
            assert poll_data["my_votes"] == []

            # Unread count incremented via O(1) channel sequence for bob (no eager row)
            with db.sync_session() as s:
                ch_row = s.get(Channel, UUID(channel_id))
                assert ch_row is not None and ch_row.last_message_seq >= 1
                bob_rs = s.get(ChannelReadState, (UUID(bob["user_id"]), UUID(channel_id)))
                assert bob_rs is None
            bob_rs_list = {
                x["channel_id"]: x
                for x in client.get(
                    "/api/v1/read-states", headers=_bearer(bob["access_token"])
                ).json()
            }
            assert bob_rs_list[channel_id]["unread_count"] >= 1

            # WS message_created (with embedded poll summary) + poll_updated (created)
            mc = ws_hub.of_type("message_created")
            assert len(mc) == 1
            assert mc[0][1]["message_type"] == "poll"
            assert mc[0][1]["poll"]["id"] == poll_id
            pu = ws_hub.of_type("poll_updated")
            assert len(pu) == 1
            assert pu[0][1]["action"] == "created"

            # Zero plaintext in DB across polls, poll_options, and messages
            with db.sync_session() as s:
                db_poll = s.get(Poll, UUID(poll_id))
                assert db_poll is not None
                assert secret_q.encode() not in db_poll.question_ciphertext
                db_msg = s.get(Message, db_poll.message_id)
                assert db_msg is not None and db_msg.message_type == "poll"
                assert secret_q.encode() not in db_msg.ciphertext
                db_opts = (
                    s.execute(select(PollOption).where(PollOption.poll_id == db_poll.id))
                    .scalars()
                    .all()
                )
                for opt_row in db_opts:
                    for label in secret_opts:
                        assert label.encode() not in opt_row.label_ciphertext

            # Single-choice: bob votes opt0, switches to opt1, toggles off opt1
            ws_hub.clear()
            v1 = client.post(
                f"/api/v1/polls/{poll_id}/vote",
                headers=_bearer(bob["access_token"]),
                json={"option_id": opt0_id},
            )
            assert v1.status_code == 200
            assert v1.json()["total_voters"] == 1
            assert v1.json()["my_votes"] == [opt0_id]
            assert {o["id"]: o["vote_count"] for o in v1.json()["options"]}[opt0_id] == 1

            v2 = client.post(
                f"/api/v1/polls/{poll_id}/vote",
                headers=_bearer(bob["access_token"]),
                json={"option_id": opt1_id},
            )
            assert v2.status_code == 200
            counts_v2 = {o["id"]: o["vote_count"] for o in v2.json()["options"]}
            assert counts_v2[opt0_id] == 0
            assert counts_v2[opt1_id] == 1
            assert v2.json()["total_voters"] == 1
            assert v2.json()["my_votes"] == [opt1_id]

            # WS poll_updated never exposes voter user IDs
            poll_ev = ws_hub.of_type("poll_updated")[-1][1]
            assert poll_ev["action"] == "voted"
            assert "user_id" not in poll_ev
            assert "voters" not in poll_ev
            assert poll_ev["total_voters"] == 1

            v3 = client.post(
                f"/api/v1/polls/{poll_id}/vote",
                headers=_bearer(bob["access_token"]),
                json={"option_id": opt1_id},
            )
            assert v3.status_code == 200
            assert v3.json()["total_voters"] == 0
            assert v3.json()["my_votes"] == []
            assert ws_hub.of_type("poll_updated")[-1][1]["action"] == "unvoted"

            # Non-author member cannot close poll (403)
            assert (
                client.post(
                    f"/api/v1/polls/{poll_id}/close",
                    headers=_bearer(bob["access_token"]),
                ).status_code
                == 403
            )

            # Creator closes poll -> rejects subsequent votes (409)
            ws_hub.clear()
            close_resp = client.post(
                f"/api/v1/polls/{poll_id}/close",
                headers=_bearer(alice["access_token"]),
            )
            assert close_resp.status_code == 200
            assert close_resp.json()["closed_at"] is not None
            assert close_resp.json()["closed_by"] == alice["user_id"]
            assert ws_hub.of_type("poll_updated")[-1][1]["action"] == "closed"
            assert (
                client.post(
                    f"/api/v1/polls/{poll_id}/vote",
                    headers=_bearer(bob["access_token"]),
                    json={"option_id": opt0_id},
                ).status_code
                == 409
            )

            # Multi-choice poll allows multiple options simultaneously & mod can close
            multi_body = _build_poll_payload(
                alice, channel_id, 1, cek, "Snacks?", ["Smores", "Chili"], allows_multi_select=True
            )
            mresp = client.post(
                f"/api/v1/channels/{channel_id}/polls",
                headers=_bearer(alice["access_token"]),
                json=multi_body,
            )
            assert mresp.status_code == 201
            multi_id = mresp.json()["id"]
            m_opt0 = mresp.json()["options"][0]["id"]
            m_opt1 = mresp.json()["options"][1]["id"]
            assert (
                client.post(
                    f"/api/v1/polls/{multi_id}/vote",
                    headers=_bearer(bob["access_token"]),
                    json={"option_id": m_opt0},
                ).status_code
                == 200
            )
            mv2 = client.post(
                f"/api/v1/polls/{multi_id}/vote",
                headers=_bearer(bob["access_token"]),
                json={"option_id": m_opt1},
            )
            assert mv2.status_code == 200
            assert set(mv2.json()["my_votes"]) == {m_opt0, m_opt1}
            assert mv2.json()["total_voters"] == 1

            # Mod can close alice's poll
            assert (
                client.post(
                    f"/api/v1/polls/{multi_id}/close",
                    headers=_bearer(mod["access_token"]),
                ).status_code
                == 200
            )

            # Expired poll (closes_at moved to past) rejects votes (409)
            future_iso = (datetime.now(UTC) + timedelta(hours=1)).isoformat()
            exp_body = _build_poll_payload(
                alice, channel_id, 1, cek, "Expiring?", ["Yes", "No"], closes_at=future_iso
            )
            exp_resp = client.post(
                f"/api/v1/channels/{channel_id}/polls",
                headers=_bearer(alice["access_token"]),
                json=exp_body,
            )
            assert exp_resp.status_code == 201
            exp_id = exp_resp.json()["id"]
            exp_opt0 = exp_resp.json()["options"][0]["id"]
            with db.sync_session() as s:
                row = s.get(Poll, UUID(exp_id))
                assert row is not None
                row.closes_at = datetime.now(UTC) - timedelta(seconds=5)
                s.commit()
            assert (
                client.post(
                    f"/api/v1/polls/{exp_id}/vote",
                    headers=_bearer(bob["access_token"]),
                    json={"option_id": exp_opt0},
                ).status_code
                == 409
            )

            # Stale epoch rejected (409) after rotating to epoch 2
            rot = client.post(
                f"/api/v1/channels/{channel_id}/epochs",
                headers=_bearer(owner["access_token"]),
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["identity"]["device_id"]),
                    "rotation_reason": "manual",
                },
            )
            assert rot.status_code == 201
            stale_poll = _build_poll_payload(alice, channel_id, 1, cek, "Old?", ["A", "B"])
            assert (
                client.post(
                    f"/api/v1/channels/{channel_id}/polls",
                    headers=_bearer(alice["access_token"]),
                    json=stale_poll,
                ).status_code
                == 409
            )

            # Batched messages GET embeds reactions + polls with flat SQL query count (no N+1)
            db.sql_count = 0
            list_resp = client.get(
                f"/api/v1/channels/{channel_id}/messages",
                headers=_bearer(bob["access_token"]),
            )
            assert list_resp.status_code == 200
            queries_used = db.sql_count
            items = list_resp.json()
            assert len(items) == 3
            polls_embedded = [item["poll"] for item in items if item["poll"] is not None]
            assert len(polls_embedded) == 3
            # Verify bob's own vote state is embedded accurately on the multi-choice poll
            multi_embedded = next(p for p in polls_embedded if p["id"] == multi_id)
            assert set(multi_embedded["my_votes"]) == {m_opt0, m_opt1}
            # Auth (1) + channel (1) + messages (1) + reactions IN (1) + polls IN (1)
            # + options IN (1) + votes IN (1) <= 10 total queries
            assert queries_used <= 10, f"Unexpected N+1 query count: {queries_used}"
    finally:
        db.dispose()

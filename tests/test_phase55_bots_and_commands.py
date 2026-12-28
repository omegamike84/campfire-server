"""Phase 5.5 backend tests: scoped E2EE bots, /command manifests, and Caddy web mount."""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import secrets
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.exc import IntegrityError
from starlette.websockets import WebSocketDisconnect

from campfire_server.config import Settings
from campfire_server.db import (
    BotToken,
    Message,
    User,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    aead_decrypt,
    aead_encrypt,
    build_cek_envelope_aad,
    decrypt_message,
    derive_password_keys,
    derive_recovery_keys,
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
    hash_invite_code,
    invite_code_prefix,
)
from campfire_server.ws_hub import AppWsHub
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _FakeLiveKitService,
    _SqliteTestDb,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value, validate=True)


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.channel_events: list[tuple[str, set[str] | None, str, dict[str, Any]]] = []
        self.disconnected_users: list[tuple[str, int, str]] = []

    async def broadcast_channel(
        self,
        channel_id: str | UUID,
        member_user_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        normalized = (
            {str(uid).lower() for uid in member_user_ids} if member_user_ids is not None else None
        )
        self.channel_events.append((str(channel_id).lower(), normalized, event_type, payload))
        return await super().broadcast_channel(
            channel_id,
            member_user_ids,
            event_type,
            payload,
            exclude_user_id=exclude_user_id,
        )

    async def disconnect_user(
        self,
        user_id: str | UUID,
        *,
        code: int = 4403,
        reason: str = "kicked",
    ) -> int:
        self.disconnected_users.append((str(user_id).lower(), code, reason))
        return await super().disconnect_user(user_id, code=code, reason=reason)


def _register_human(
    client: TestClient,
    sqlite_db: _SqliteTestDb,
    *,
    username: str,
    display_name: str,
    role: str = "member",
) -> dict[str, Any]:
    invite_code = f"INV-{secrets.token_urlsafe(12)}"
    with sqlite_db.sync_session() as db:
        from campfire_server.db import Invite

        db.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(invite_code),
                code_prefix=invite_code_prefix(invite_code),
                grants_role=role,
                max_uses=1,
            )
        )
        db.commit()

    ik = sig_keygen()
    dk = kem_keygen()
    device_id = uuid4()
    auth_salt = os.urandom(16)
    recovery_salt = os.urandom(16)
    password = f"pw-{username}-12345".encode()
    recovery_key = f"rk-{username}-99999".encode()
    pw_keys = derive_password_keys(password, auth_salt)
    rk_keys = derive_recovery_keys(recovery_key, recovery_salt)
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": display_name,
            "invite_code": invite_code,
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(recovery_salt),
            "recovery_auth_secret_b64": _b64(rk_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(b"desktop"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(
                    (pw_n := os.urandom(12)) + aead_encrypt(pw_keys.vault_key, pw_n, b"v")
                ),
                "recovery_wrapped_vault": _b64(
                    (rk_n := os.urandom(12)) + aead_encrypt(rk_keys.recovery_vault_key, rk_n, b"v")
                ),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return {
        "user_id": UUID(body["user"]["id"]),
        "username": username,
        "device_id": device_id,
        "ik": ik,
        "dk": dk,
        "token": body["access_token"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _sign_device_payload(
    device_id: UUID, ik: Any, dk: Any, label: bytes = b"bot-dev"
) -> dict[str, str]:
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    return {
        "device_id": str(device_id),
        "device_label_ciphertext": _b64(label),
        "ik_sig_pub": _b64(ik.public_key),
        "dk_kem_pub": _b64(dk.public_key),
        "device_self_sig": _b64(self_sig),
    }


def _make_encrypted_msg_body(
    *,
    channel_id: UUID,
    epoch: int,
    author_id: UUID,
    sender_device_id: UUID,
    sender_ik_priv: bytes,
    cek: bytes,
    plaintext: bytes,
    msg_id: UUID | None = None,
) -> dict[str, Any]:
    mid = msg_id or uuid4()
    enc = encrypt_message(
        cek=cek,
        channel_id=str(channel_id),
        obj_uuid=str(mid),
        author_id=str(author_id),
        epoch=epoch,
        plaintext=plaintext,
    )
    sig = sig_sign(
        sender_ik_priv,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": str(mid),
        "sender_device_id": str(sender_device_id),
        "epoch": epoch,
        "message_type": "default",
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }


def _wrap_cek_envelope(
    *,
    channel_id: UUID,
    epoch: int,
    sender_device_id: UUID,
    sender_ik_priv: bytes,
    recipient_device_id: UUID,
    recipient_dk_pub: bytes,
    cek: bytes,
) -> dict[str, str]:
    kem_ct, ss = kem_encapsulate(recipient_dk_pub)
    aad = build_cek_envelope_aad(
        str(channel_id),
        epoch,
        str(sender_device_id),
        str(recipient_device_id),
    )
    wrap_nonce = os.urandom(12)
    wrapped = wrap_nonce + aead_encrypt(ss, wrap_nonce, cek, aad=aad)
    sig = sig_sign(
        sender_ik_priv,
        aad + b"|" + kem_ct + wrapped,
        domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
    )
    return {
        "recipient_device_id": str(recipient_device_id),
        "kem_ciphertext": _b64(kem_ct),
        "wrapped_cek": _b64(wrapped),
        "sender_sig": _b64(sig),
    }


def _unwrap_cek_envelope(
    env: dict[str, Any],
    recipient_dk_priv: bytes,
) -> bytes:
    aad = build_cek_envelope_aad(
        env["channel_id"],
        env["epoch"],
        env["sender_device_id"],
        env["recipient_device_id"],
    )
    ss = kem_decapsulate(recipient_dk_priv, _b64d(env["kem_ciphertext"]))
    wrapped = _b64d(env["wrapped_cek"])
    return aead_decrypt(ss, wrapped[:12], wrapped[12:], aad=aad)


@pytest.fixture()
def env(tmp_path: Path):
    sqlite_db = _SqliteTestDb()
    lk_service = _FakeLiveKitService()
    ws_hub = _RecordingWsHub()

    settings = Settings(
        _env_file=None,
        secret_key="33" * 32,
        dev_mode=False,
        community_name="Campfire Bot Test",
        home_domain="camp.local",
        require_invite=True,
        uploads_dir=tmp_path / "uploads",
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url="wss://camp.local/livekit",
    )
    app = create_app(
        settings=settings,
        session_factory=sqlite_db.session_factory,
        livekit_service=lk_service,
        ws_hub=ws_hub,
    )
    with TestClient(app) as client:
        owner = _register_human(
            client, sqlite_db, username="owner", display_name="Owner", role="owner"
        )
        alice = _register_human(
            client, sqlite_db, username="alice", display_name="Alice", role="member"
        )
        bob = _register_human(client, sqlite_db, username="bob", display_name="Bob", role="member")
        yield {
            "client": client,
            "db": sqlite_db,
            "ws_hub": ws_hub,
            "lk": lk_service,
            "owner": owner,
            "alice": alice,
            "bob": bob,
        }
    sqlite_db.dispose()


# ---------------------------------------------------------------------------
# 1. Alembic migration 0013_phase55_bots_and_commands
# ---------------------------------------------------------------------------


def test_alembic_0013_single_head_roundtrip_and_pg_ddl(tmp_path: Path) -> None:
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(alembic_cfg)
    assert len(script.get_heads()) == 1
    assert script.get_revision("0013_phase55_bots_and_commands") is not None
    rev = script.get_revision("0013_phase55_bots_and_commands")
    assert rev is not None
    assert rev.down_revision == "0012_phase51_avatars_friends_dms"

    # PostgreSQL offline DDL compiles cleanly.
    buf = io.StringIO()
    with redirect_stdout(buf):
        command.upgrade(
            alembic_cfg,
            "0012_phase51_avatars_friends_dms:0013_phase55_bots_and_commands",
            sql=True,
        )
    sql_out = buf.getvalue()
    assert "CREATE TABLE bot_tokens" in sql_out
    assert "CREATE TABLE bot_channel_grants" in sql_out
    assert "CREATE TABLE bot_commands" in sql_out
    assert "is_bot = true OR password_hash IS NOT NULL" in sql_out

    # SQLite upgrade + CHECK verification + downgrade round-trip.
    db_file = tmp_path / "m0013.db"
    db_url = f"sqlite:///{db_file}"
    sq_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    sq_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    sq_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(sq_cfg, "head")

    eng = create_engine(db_url)
    with eng.begin() as conn:
        insp = inspect(conn)
        tables = set(insp.get_table_names())
        assert {"bot_tokens", "bot_channel_grants", "bot_commands"}.issubset(tables)

        # Active bot with NULL credentials MUST succeed.
        bot_id = str(uuid4())
        conn.execute(
            text(
                "INSERT INTO users (id, username, home_domain, auth_salt, display_name, "
                "role, status, is_bot, mfa_enabled, is_banned, created_at) "
                "VALUES (:id, 'testbot', 'camp.local', X'0102030405060708090a0b0c0d0e0f10', "
                "'Test Bot', 'member', 'active', 1, 0, 0, '2026-12-26T00:00:00Z')"
            ),
            {"id": bot_id},
        )
        # Active human with NULL credentials MUST still fail closed.
        with pytest.raises(IntegrityError), conn.begin_nested():
            conn.execute(
                text(
                    "INSERT INTO users (id, username, home_domain, auth_salt, display_name, "
                    "role, status, is_bot, mfa_enabled, is_banned, created_at) "
                    "VALUES (:id, 'badhuman', 'camp.local', X'0102030405060708090a0b0c0d0e0f10', "
                    "'Bad', 'member', 'active', 0, 0, 0, '2026-12-26T00:00:00Z')"
                ),
                {"id": str(uuid4())},
            )

        # Duplicate global command (channel_id IS NULL) MUST be blocked by partial unique index.
        conn.execute(
            text(
                "INSERT INTO bot_commands (id, bot_user_id, channel_id, name, description, "
                "args_schema_json, updated_at) "
                "VALUES (:id, :bot_id, NULL, 'ping', 'Global ping', '{}', '2026-12-26T00:00:00Z')"
            ),
            {"id": str(uuid4()), "bot_id": bot_id},
        )
        with pytest.raises(IntegrityError), conn.begin_nested():
            conn.execute(
                text(
                    "INSERT INTO bot_commands (id, bot_user_id, channel_id, name, description, "
                    "args_schema_json, updated_at) "
                    "VALUES (:id, :bot_id, NULL, 'ping', 'Dup ping', '{}', '2026-12-26T00:00:00Z')"
                ),
                {"id": str(uuid4()), "bot_id": bot_id},
            )

        # Delete the bot row (cascades bot_commands) so downgrade CHECK restoration succeeds.
        conn.execute(text("DELETE FROM users WHERE id = :id"), {"id": bot_id})
    eng.dispose()

    command.downgrade(sq_cfg, "0012_phase51_avatars_friends_dms")
    eng2 = create_engine(db_url)
    with eng2.connect() as conn:
        tables_after = set(inspect(conn).get_table_names())
        assert "bot_tokens" not in tables_after
        assert "bot_channel_grants" not in tables_after
        assert "bot_commands" not in tables_after
    eng2.dispose()


# ---------------------------------------------------------------------------
# 2. Discovery capabilities & Caddy web mount
# ---------------------------------------------------------------------------


def test_info_advertises_phase55_capabilities_and_caddy_mounts_web(env: dict[str, Any]) -> None:
    resp = env["client"].get("/api/v1/info")
    assert resp.status_code == 200
    caps = set(resp.json()["capabilities"])
    assert {"bots_e2ee", "slash_commands", "web_lite"}.issubset(caps)

    for caddy_name in ("Caddyfile", "Caddyfile.dev"):
        content = (_SERVER_ROOT / caddy_name).read_text(encoding="utf-8")
        assert "root * /srv/web" in content
        assert "try_files {path} /index.html" in content
        assert "file_server" in content
        assert "Content-Security-Policy" in content
        assert "object-src 'none'" in content
        assert "base-uri 'self'" in content
        assert "form-action 'none'" in content
        assert "'unsafe-inline'" not in content
        assert "@webhooks" in content
        assert 'respond "Forbidden" 403' in content
        assert "@attachment_uploads" in content
        assert "@api_paths" in content
        assert "handle_path /livekit/*" in content

    for compose_name in ("docker-compose.yml", "docker-compose.dev.yml"):
        content = (_SERVER_ROOT / compose_name).read_text(encoding="utf-8")
        assert "${CAMPFIRE_WEB_DIR:-../campfire-web/dist}:/srv/web:ro" in content


# ---------------------------------------------------------------------------
# 3. Full Bot Lifecycle, Isolation, E2EE Commands/Embeds/Interactive & Revocation
# ---------------------------------------------------------------------------


def test_bot_lifecycle_isolation_e2ee_commands_and_revocation(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    sqlite_db: _SqliteTestDb = env["db"]
    ws_hub: _RecordingWsHub = env["ws_hub"]
    owner = env["owner"]
    alice = env["alice"]
    bob = env["bob"]

    # Create two public channels (#general, #random) and one campfire room.
    general = client.post(
        "/api/v1/channels",
        json={"name": "general", "type": "text", "creator_device_id": str(owner["device_id"])},
        headers=owner["headers"],
    )
    assert general.status_code == 201, general.text
    general_id = UUID(general.json()["id"])

    random_ch = client.post(
        "/api/v1/channels",
        json={"name": "random", "type": "text", "creator_device_id": str(owner["device_id"])},
        headers=owner["headers"],
    )
    assert random_ch.status_code == 201
    random_id = UUID(random_ch.json()["id"])

    campfire = client.post(
        "/api/v1/channels",
        json={"name": "hearth", "type": "campfire"},
        headers=owner["headers"],
    )
    assert campfire.status_code == 201
    campfire_id = UUID(campfire.json()["id"])

    # Create DM between Alice and Bob.
    dm = client.post(
        "/api/v1/dms", json={"peer_user_id": str(bob["user_id"])}, headers=alice["headers"]
    )
    assert dm.status_code == 201
    dm_id = UUID(dm.json()["channel_id"])

    # Non-admin cannot create bots.
    assert (
        client.post(
            "/api/v1/admin/bots",
            json={"username": "nope", "display_name": "Nope"},
            headers=alice["headers"],
        ).status_code
        == 403
    )

    # Admin creates bot.
    created = client.post(
        "/api/v1/admin/bots",
        json={
            "username": "ops-bot",
            "display_name": "Ops Bot",
            "token_label": "primary",
            "expires_in_days": 30,
        },
        headers=owner["headers"],
    )
    assert created.status_code == 201, created.text
    created_body = created.json()
    bot_id = UUID(created_body["bot"]["id"])
    bot_device_id = UUID(created_body["device_id"])
    token_id = UUID(created_body["token_id"])
    raw_token: str = created_body["token"]
    assert raw_token.startswith("cfb_")
    assert created_body["token_prefix"] == raw_token[:12]
    assert created_body["bot"]["role"] == "member"
    assert created_body["bot"]["is_bot"] is True
    bot_headers = {"Authorization": f"Bearer {raw_token}"}

    # Raw token MUST NOT be stored in DB or exposed in GET /api/v1/admin/bots.
    with sqlite_db.sync_session() as db:
        tok_row = db.execute(select(BotToken).where(BotToken.id == token_id)).scalar_one()
        assert tok_row.token_hash == hashlib.sha384(raw_token.encode("utf-8")).hexdigest()
        assert raw_token not in tok_row.token_hash
        assert tok_row.token_prefix == raw_token[:12]
        bot_row = db.get(User, bot_id)
        assert bot_row is not None
        assert bot_row.password_hash is None
        assert bot_row.recovery_salt is None
        assert bot_row.recovery_auth_hash is None

    listing = client.get("/api/v1/admin/bots", headers=owner["headers"])
    assert listing.status_code == 200
    assert raw_token not in listing.text
    assert "token_hash" not in listing.text

    # Bot role escalation MUST fail.
    assert (
        client.patch(
            f"/api/v1/admin/users/{bot_id}/role",
            json={"role": "admin"},
            headers=owner["headers"],
        ).status_code
        == 400
    )

    # Pre-key bootstrap: ONLY /users/me and POST /keys/devices succeed before device key exists!
    assert client.get("/api/v1/users/me", headers=bot_headers).status_code == 200
    assert client.get("/api/v1/channels", headers=bot_headers).status_code == 401
    assert client.get("/api/v1/read-states", headers=bot_headers).status_code == 401

    with (
        pytest.raises(WebSocketDisconnect) as exc_info,
        client.websocket_connect("/api/v1/ws") as ws,
    ):
        ws.send_json({"type": "auth", "token": raw_token})
        ws.receive_json()
    assert exc_info.value.code == 4401

    # Bot cannot register an arbitrary device_id.
    bot_ik = sig_keygen()
    bot_dk = kem_keygen()
    wrong_dev = uuid4()
    assert (
        client.post(
            "/api/v1/keys/devices",
            json=_sign_device_payload(wrong_dev, bot_ik, bot_dk),
            headers=bot_headers,
        ).status_code
        == 403
    )

    # Bot registers its assigned PQ device keypair.
    reg_dev = client.post(
        "/api/v1/keys/devices",
        json=_sign_device_payload(bot_device_id, bot_ik, bot_dk),
        headers=bot_headers,
    )
    assert reg_dev.status_code == 201, reg_dev.text

    # Now bot authenticates normally, but is DEFAULT-DENY on all channels (including public ones).
    assert client.get("/api/v1/channels", headers=bot_headers).json() == []
    assert client.get(f"/api/v1/channels/{general_id}", headers=bot_headers).status_code == 403
    assert client.get(f"/api/v1/channels/{general_id}/keys", headers=bot_headers).status_code == 403
    assert (
        client.get(f"/api/v1/channels/{general_id}/messages", headers=bot_headers).status_code
        == 403
    )
    assert (
        client.get(f"/api/v1/channels/{general_id}/commands", headers=bot_headers).status_code
        == 403
    )
    assert client.get(f"/api/v1/channels/{random_id}", headers=bot_headers).status_code == 403
    assert client.get("/api/v1/read-states", headers=bot_headers).json() == []

    # Bot rejected on DM, Friends, LiveKit /join, Admin endpoints.
    assert client.get("/api/v1/dms", headers=bot_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/dms", json={"peer_user_id": str(alice["user_id"])}, headers=bot_headers
        ).status_code
        == 403
    )
    assert client.get(f"/api/v1/dms/{dm_id}/keys", headers=bot_headers).status_code == 403
    assert client.get("/api/v1/friends", headers=bot_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/friends/request", json={"handle": "alice"}, headers=bot_headers
        ).status_code
        == 403
    )
    assert (
        client.post(f"/api/v1/channels/{campfire_id}/join", headers=bot_headers).status_code == 403
    )
    assert client.get("/api/v1/admin/bots", headers=bot_headers).status_code == 403
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{dm_id}", headers=owner["headers"]
        ).status_code
        == 404
    )

    # Cannot grant bot CEK envelope on ungranted public channel!
    cek = os.urandom(32)
    assert (
        client.post(
            f"/api/v1/channels/{general_id}/envelopes",
            json={
                "epoch": 1,
                "sender_device_id": str(owner["device_id"]),
                "envelopes": [
                    _wrap_cek_envelope(
                        channel_id=general_id,
                        epoch=1,
                        sender_device_id=owner["device_id"],
                        sender_ik_priv=owner["ik"].private_key,
                        recipient_device_id=bot_device_id,
                        recipient_dk_pub=bot_dk.public_key,
                        cek=cek,
                    )
                ],
            },
            headers=owner["headers"],
        ).status_code
        == 403
    )

    # Grant bot access to #general (idempotent).
    grant = client.post(
        f"/api/v1/admin/bots/{bot_id}/channels/{general_id}",
        headers=owner["headers"],
    )
    assert grant.status_code == 201
    grant2 = client.post(
        f"/api/v1/admin/bots/{bot_id}/channels/{general_id}",
        headers=owner["headers"],
    )
    assert grant2.status_code == 200

    # Channel list & detail show has_bots=True, bot_count=1, bot_names=["Ops Bot"].
    ch_detail = client.get(f"/api/v1/channels/{general_id}", headers=alice["headers"])
    assert ch_detail.status_code == 200
    assert ch_detail.json()["has_bots"] is True
    assert ch_detail.json()["bot_count"] == 1
    assert ch_detail.json()["bot_names"] == ["Ops Bot"]

    ch_random = client.get(f"/api/v1/channels/{random_id}", headers=alice["headers"])
    assert ch_random.json()["has_bots"] is False
    assert ch_random.json()["bot_count"] == 0
    assert ch_random.json()["bot_names"] == []

    # Bot can see #general only.
    bot_chs = client.get("/api/v1/channels", headers=bot_headers).json()
    assert [UUID(c["id"]) for c in bot_chs] == [general_id]

    # Public channel keys for #general include bot's device with is_bot=True; #random does NOT.
    gen_keys = client.get(f"/api/v1/channels/{general_id}/keys", headers=owner["headers"]).json()
    bot_key_entries = [k for k in gen_keys if k["device_id"] == str(bot_device_id)]
    assert len(bot_key_entries) == 1
    assert bot_key_entries[0]["is_bot"] is True
    human_key_entries = [k for k in gen_keys if k["device_id"] == str(alice["device_id"])]
    assert len(human_key_entries) == 1
    assert human_key_entries[0]["is_bot"] is False
    rnd_keys = client.get(f"/api/v1/channels/{random_id}/keys", headers=owner["headers"]).json()
    assert not any(k["device_id"] == str(bot_device_id) for k in rnd_keys)

    # Owner wraps CEK for bot (and Alice).
    env_resp = client.post(
        f"/api/v1/channels/{general_id}/envelopes",
        json={
            "epoch": 1,
            "sender_device_id": str(owner["device_id"]),
            "envelopes": [
                _wrap_cek_envelope(
                    channel_id=general_id,
                    epoch=1,
                    sender_device_id=owner["device_id"],
                    sender_ik_priv=owner["ik"].private_key,
                    recipient_device_id=bot_device_id,
                    recipient_dk_pub=bot_dk.public_key,
                    cek=cek,
                ),
                _wrap_cek_envelope(
                    channel_id=general_id,
                    epoch=1,
                    sender_device_id=owner["device_id"],
                    sender_ik_priv=owner["ik"].private_key,
                    recipient_device_id=alice["device_id"],
                    recipient_dk_pub=alice["dk"].public_key,
                    cek=cek,
                ),
            ],
        },
        headers=owner["headers"],
    )
    assert env_resp.status_code == 201, env_resp.text

    # Bot fetches & decrypts CEK.
    bot_envs = client.get(f"/api/v1/channels/{general_id}/envelopes/me", headers=bot_headers).json()
    assert len(bot_envs) == 1
    bot_cek = _unwrap_cek_envelope(bot_envs[0], bot_dk.private_key)
    assert bot_cek == cek

    # Command registration: human denied, bad regex denied, ungranted channel denied.
    assert (
        client.put(
            "/api/v1/bots/me/commands",
            json={"commands": [{"name": "ping", "description": "Ping"}]},
            headers=alice["headers"],
        ).status_code
        == 403
    )
    assert (
        client.put(
            "/api/v1/bots/me/commands",
            json={"commands": [{"name": "BadName!", "description": "Bad"}]},
            headers=bot_headers,
        ).status_code
        == 422
    )
    assert (
        client.put(
            "/api/v1/bots/me/commands",
            json={
                "channel_id": str(random_id),
                "commands": [{"name": "ping", "description": "Ping"}],
            },
            headers=bot_headers,
        ).status_code
        == 403
    )

    # Register global commands + channel-specific override.
    put_global = client.put(
        "/api/v1/bots/me/commands",
        json={
            "commands": [
                {"name": "ping", "description": "Global ping", "args_schema": {}},
                {"name": "status", "description": "Check status", "args_schema": {"env": "string"}},
            ]
        },
        headers=bot_headers,
    )
    assert put_global.status_code == 200, put_global.text
    put_ch = client.put(
        "/api/v1/bots/me/commands",
        json={
            "channel_id": str(general_id),
            "commands": [
                {"name": "ping", "description": "General ping override", "args_schema": {}},
            ],
        },
        headers=bot_headers,
    )
    assert put_ch.status_code == 200
    assert any(ev[2] == "bot_commands_updated" for ev in ws_hub.channel_events)

    cmds_resp = client.get(f"/api/v1/channels/{general_id}/commands", headers=alice["headers"])
    assert cmds_resp.status_code == 200
    bots_cmds = cmds_resp.json()["bots"]
    assert len(bots_cmds) == 1
    assert bots_cmds[0]["display_name"] == "Ops Bot"
    merged = {c["name"]: c["description"] for c in bots_cmds[0]["commands"]}
    assert merged == {"ping": "General ping override", "status": "Check status"}

    # DM commands endpoint returns empty list.
    assert client.get(f"/api/v1/channels/{dm_id}/commands", headers=alice["headers"]).json() == {
        "channel_id": str(dm_id),
        "bots": [],
    }

    # E2EE command, embed, and interactive messages round-trip & zero-plaintext check!
    secret_cmd_marker = "SECRET_CMD_ROLL_4D12"
    secret_embed_marker = "SECRET_EMBED_DEPLOY_GREEN"
    secret_inter_marker = "SECRET_INTERACTIVE_APPROVE"

    cmd_payload = json.dumps(
        {
            "v": 1,
            "kind": "command",
            "body": f"/status {secret_cmd_marker}",
            "command": "status",
            "args": secret_cmd_marker,
        }
    ).encode("utf-8")
    embed_payload = json.dumps(
        {
            "v": 1,
            "kind": "embed",
            "body": secret_embed_marker,
            "embed": {
                "title": "Deploy",
                "description": secret_embed_marker,
                "fields": [{"name": "Env", "value": "prod", "inline": True}],
                "footer": "ops-bot",
            },
            "buttons": [{"id": "ok", "label": "Approve", "style": "accent"}],
        }
    ).encode("utf-8")
    interactive_payload = json.dumps(
        {
            "v": 1,
            "kind": "interactive",
            "body": secret_inter_marker,
            "interaction": {
                "action_id": "ok",
                "target_message_id": str(uuid4()),
            },
        }
    ).encode("utf-8")

    # Bot connects over WS — verify it receives #general message_created but NEVER #random!
    with client.websocket_connect("/api/v1/ws") as bot_ws:
        bot_ws.send_json({"type": "auth", "token": raw_token})
        auth_ok = bot_ws.receive_json()
        assert auth_ok["type"] == "auth_ok"
        assert auth_ok["user_id"] == str(bot_id)

        # Human sends command in #general.
        m_cmd = client.post(
            f"/api/v1/channels/{general_id}/messages",
            json=_make_encrypted_msg_body(
                channel_id=general_id,
                epoch=1,
                author_id=alice["user_id"],
                sender_device_id=alice["device_id"],
                sender_ik_priv=alice["ik"].private_key,
                cek=cek,
                plaintext=cmd_payload,
            ),
            headers=alice["headers"],
        )
        assert m_cmd.status_code == 201
        ws_ev = bot_ws.receive_json()
        assert ws_ev["type"] == "message_created"
        assert ws_ev["payload"]["channel_id"] == str(general_id)

        # Human posts in ungranted #random — bot WS must NOT receive it!
        m_rnd = client.post(
            f"/api/v1/channels/{random_id}/messages",
            json=_make_encrypted_msg_body(
                channel_id=random_id,
                epoch=1,
                author_id=alice["user_id"],
                sender_device_id=alice["device_id"],
                sender_ik_priv=alice["ik"].private_key,
                cek=cek,
                plaintext=b"UNGRANTED_RANDOM_SECRET",
            ),
            headers=alice["headers"],
        )
        assert m_rnd.status_code == 201
        # Send ping/pong to confirm no ungranted event is sitting ahead on bot's socket.
        # (Allow #general's own coarse ember_warmth_updated queued after message_created.)
        bot_ws.send_json({"type": "ping"})
        pong = bot_ws.receive_json()
        while pong["type"] == "ember_warmth_updated":
            assert pong["payload"]["channel_id"] == str(general_id)
            pong = bot_ws.receive_json()
        assert pong["type"] == "pong"

    # Bot posts E2EE embed & interactive responses.
    m_embed = client.post(
        f"/api/v1/channels/{general_id}/messages",
        json=_make_encrypted_msg_body(
            channel_id=general_id,
            epoch=1,
            author_id=bot_id,
            sender_device_id=bot_device_id,
            sender_ik_priv=bot_ik.private_key,
            cek=bot_cek,
            plaintext=embed_payload,
        ),
        headers=bot_headers,
    )
    assert m_embed.status_code == 201

    m_inter = client.post(
        f"/api/v1/channels/{general_id}/messages",
        json=_make_encrypted_msg_body(
            channel_id=general_id,
            epoch=1,
            author_id=bot_id,
            sender_device_id=bot_device_id,
            sender_ik_priv=bot_ik.private_key,
            cek=bot_cek,
            plaintext=interactive_payload,
        ),
        headers=bot_headers,
    )
    assert m_inter.status_code == 201

    # Alice decrypts bot's embed & interactive messages.
    alice_msgs = client.get(
        f"/api/v1/channels/{general_id}/messages", headers=alice["headers"]
    ).json()
    decrypted_kinds = set()
    for m in alice_msgs:
        pt = decrypt_message(
            cek=cek,
            channel_id=m["channel_id"],
            obj_uuid=m["id"],
            author_id=m["author_id"],
            epoch=m["epoch"],
            nonce=_b64d(m["nonce"]),
            ciphertext=_b64d(m["ciphertext"]),
        )
        decrypted_kinds.add(json.loads(pt.decode("utf-8"))["kind"])
    assert decrypted_kinds == {"command", "embed", "interactive"}

    # Zero-plaintext DB scan on messages table.
    with sqlite_db.sync_session() as db:
        rows = db.execute(select(Message)).scalars().all()
        blob = b"".join(r.ciphertext + r.nonce + r.sender_sig for r in rows)
        for marker in (
            secret_cmd_marker,
            secret_embed_marker,
            secret_inter_marker,
            "UNGRANTED_RANDOM_SECRET",
        ):
            assert marker.encode("utf-8") not in blob

    # Revoke bot from #general -> cek_rotation_pending=True, cek_rotation_required emitted.
    ws_hub.channel_events.clear()
    rev_ch = client.delete(
        f"/api/v1/admin/bots/{bot_id}/channels/{general_id}",
        headers=owner["headers"],
    )
    assert rev_ch.status_code == 204
    ch_after = client.get(f"/api/v1/channels/{general_id}", headers=alice["headers"]).json()
    assert ch_after["cek_rotation_pending"] is True
    assert ch_after["has_bots"] is False
    assert ch_after["bot_count"] == 0
    assert ch_after["bot_names"] == []
    assert any(
        ev[2] == "cek_rotation_required" and ev[3]["reason"] == "bot_removed"
        for ev in ws_hub.channel_events
    )
    assert (
        client.get(f"/api/v1/channels/{general_id}/messages", headers=bot_headers).status_code
        == 403
    )

    # Mint secondary token & revoke primary token -> primary rejected immediately on REST & WS.
    minted = client.post(
        f"/api/v1/admin/bots/{bot_id}/tokens",
        json={"label": "secondary"},
        headers=owner["headers"],
    )
    assert minted.status_code == 201
    second_token = minted.json()["token"]
    second_headers = {"Authorization": f"Bearer {second_token}"}

    assert (
        client.delete(
            f"/api/v1/admin/bots/{bot_id}/tokens/{token_id}",
            headers=owner["headers"],
        ).status_code
        == 204
    )
    assert client.get("/api/v1/users/me", headers=bot_headers).status_code == 401
    with (
        pytest.raises(WebSocketDisconnect) as exc_info2,
        client.websocket_connect("/api/v1/ws") as ws,
    ):
        ws.send_json({"type": "auth", "token": raw_token})
        ws.receive_json()
    assert exc_info2.value.code == 4401

    # Secondary token still works until bot deletion.
    assert client.get("/api/v1/users/me", headers=second_headers).status_code == 200

    # Re-grant bot to #random, then DELETE bot -> cek_rotation_pending=True & revoke all.
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{random_id}",
            headers=owner["headers"],
        ).status_code
        == 201
    )
    ws_hub.channel_events.clear()
    assert (
        client.delete(f"/api/v1/admin/bots/{bot_id}", headers=owner["headers"]).status_code == 204
    )

    rnd_after = client.get(f"/api/v1/channels/{random_id}", headers=alice["headers"]).json()
    assert rnd_after["cek_rotation_pending"] is True
    assert rnd_after["has_bots"] is False
    assert any(
        ev[0] == str(random_id).lower()
        and ev[2] == "cek_rotation_required"
        and ev[3]["reason"] == "bot_removed"
        for ev in ws_hub.channel_events
    )
    assert client.get("/api/v1/users/me", headers=second_headers).status_code == 401
    assert client.get("/api/v1/admin/bots", headers=owner["headers"]).json() == []


# ---------------------------------------------------------------------------
# 4. Phase 5.5 Security & QA Audit Regression Tests
# ---------------------------------------------------------------------------


def _create_and_register_bot(
    client: TestClient,
    owner_headers: dict[str, str],
    *,
    username: str,
    display_name: str,
) -> dict[str, Any]:
    created = client.post(
        "/api/v1/admin/bots",
        json={"username": username, "display_name": display_name},
        headers=owner_headers,
    )
    assert created.status_code == 201, created.text
    body = created.json()
    bot_id = UUID(body["bot"]["id"])
    device_id = UUID(body["device_id"])
    raw_token: str = body["token"]
    headers = {"Authorization": f"Bearer {raw_token}"}
    ik = sig_keygen()
    dk = kem_keygen()
    reg = client.post(
        "/api/v1/keys/devices",
        json=_sign_device_payload(device_id, ik, dk),
        headers=headers,
    )
    assert reg.status_code == 201, reg.text
    return {
        "bot_id": bot_id,
        "device_id": device_id,
        "token": raw_token,
        "token_id": UUID(body["token_id"]),
        "headers": headers,
        "ik": ik,
        "dk": dk,
    }


def test_bot_device_revocation_targets_only_granted_channels(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    ws_hub: _RecordingWsHub = env["ws_hub"]
    owner = env["owner"]
    alice = env["alice"]

    pub_ungranted = client.post(
        "/api/v1/channels",
        json={
            "name": "pub-ungranted",
            "type": "text",
            "creator_device_id": str(owner["device_id"]),
        },
        headers=owner["headers"],
    )
    assert pub_ungranted.status_code == 201
    pub_ungranted_id = UUID(pub_ungranted.json()["id"])

    priv_granted = client.post(
        "/api/v1/channels",
        json={
            "name": "priv-granted",
            "type": "text",
            "is_private": True,
            "member_ids": [str(alice["user_id"])],
            "creator_device_id": str(owner["device_id"]),
        },
        headers=owner["headers"],
    )
    assert priv_granted.status_code == 201
    priv_granted_id = UUID(priv_granted.json()["id"])

    bot = _create_and_register_bot(
        client, owner["headers"], username="priv-bot", display_name="Priv Bot"
    )
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot['bot_id']}/channels/{priv_granted_id}",
            headers=owner["headers"],
        ).status_code
        == 201
    )

    ws_hub.channel_events.clear()
    rev = client.post(
        f"/api/v1/keys/devices/{bot['device_id']}/revoke",
        headers=owner["headers"],
    )
    assert rev.status_code == 200, rev.text

    priv_after = client.get(f"/api/v1/channels/{priv_granted_id}", headers=owner["headers"]).json()
    pub_after = client.get(f"/api/v1/channels/{pub_ungranted_id}", headers=owner["headers"]).json()
    assert priv_after["cek_rotation_pending"] is True
    assert pub_after["cek_rotation_pending"] is False

    rot_events = [ev for ev in ws_hub.channel_events if ev[2] == "cek_rotation_required"]
    assert [ev[0] for ev in rot_events] == [str(priv_granted_id).lower()]
    assert rot_events[0][1] == {str(owner["user_id"]).lower(), str(alice["user_id"]).lower()}


def test_bot_commands_rejects_oversized_and_deep_args_schema(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    owner = env["owner"]
    bot = _create_and_register_bot(
        client, owner["headers"], username="schema-bot", display_name="Schema Bot"
    )

    # Oversized serialized JSON (> 4096 UTF-8 bytes) -> 422.
    oversized = client.put(
        "/api/v1/bots/me/commands",
        json={
            "commands": [
                {
                    "name": "big",
                    "description": "Too big",
                    "args_schema": {"blob": "x" * 4100},
                }
            ]
        },
        headers=bot["headers"],
    )
    assert oversized.status_code == 422, oversized.text

    # Nesting depth > 4 -> 422.
    deep = client.put(
        "/api/v1/bots/me/commands",
        json={
            "commands": [
                {
                    "name": "deep",
                    "description": "Too deep",
                    "args_schema": {"a": {"b": {"c": {"d": {"e": 1}}}}},
                }
            ]
        },
        headers=bot["headers"],
    )
    assert deep.status_code == 422, deep.text

    # Nesting depth == 4 within 4096 bytes -> 200.
    ok_depth = client.put(
        "/api/v1/bots/me/commands",
        json={
            "commands": [
                {
                    "name": "okdepth",
                    "description": "Allowed depth",
                    "args_schema": {"a": {"b": {"c": {"d": 1}}}},
                }
            ]
        },
        headers=bot["headers"],
    )
    assert ok_depth.status_code == 200, ok_depth.text


def test_banned_bot_cannot_receive_cek_envelope_on_public_channel(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    sqlite_db: _SqliteTestDb = env["db"]
    owner = env["owner"]

    pub = client.post(
        "/api/v1/channels",
        json={"name": "pub-ban-test", "type": "text", "creator_device_id": str(owner["device_id"])},
        headers=owner["headers"],
    )
    assert pub.status_code == 201
    pub_id = UUID(pub.json()["id"])

    bot = _create_and_register_bot(
        client, owner["headers"], username="ban-bot", display_name="Ban Bot"
    )
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot['bot_id']}/channels/{pub_id}",
            headers=owner["headers"],
        ).status_code
        == 201
    )

    # Mark bot banned directly while keeping its identity key unrevoked to exercise
    # the upload_cek_envelopes SQL filter directly.
    with sqlite_db.sync_session() as db:
        row = db.get(User, bot["bot_id"])
        assert row is not None
        row.is_banned = True
        db.commit()

    resp = client.post(
        f"/api/v1/channels/{pub_id}/envelopes",
        json={
            "epoch": 1,
            "sender_device_id": str(owner["device_id"]),
            "envelopes": [
                _wrap_cek_envelope(
                    channel_id=pub_id,
                    epoch=1,
                    sender_device_id=owner["device_id"],
                    sender_ik_priv=owner["ik"].private_key,
                    recipient_device_id=bot["device_id"],
                    recipient_dk_pub=bot["dk"].public_key,
                    cek=os.urandom(32),
                )
            ],
        },
        headers=owner["headers"],
    )
    assert resp.status_code == 403, resp.text


def test_mint_bot_token_allocates_fresh_device_after_revocation(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    owner = env["owner"]

    bot = _create_and_register_bot(
        client, owner["headers"], username="rot-bot", display_name="Rot Bot"
    )
    old_device_id = bot["device_id"]

    rev = client.post(
        f"/api/v1/keys/devices/{old_device_id}/revoke",
        headers=owner["headers"],
    )
    assert rev.status_code == 200

    minted = client.post(
        f"/api/v1/admin/bots/{bot['bot_id']}/tokens",
        json={"label": "post-revoke"},
        headers=owner["headers"],
    )
    assert minted.status_code == 201, minted.text
    new_device_id = UUID(minted.json()["device_id"])
    assert new_device_id != old_device_id

    # The new token can register a fresh PQ key for the newly allocated device_id.
    new_headers = {"Authorization": f"Bearer {minted.json()['token']}"}
    reg_new = client.post(
        "/api/v1/keys/devices",
        json=_sign_device_payload(new_device_id, sig_keygen(), kem_keygen()),
        headers=new_headers,
    )
    assert reg_new.status_code == 201, reg_new.text


def test_room_endpoints_reject_bots_with_403(env: dict[str, Any]) -> None:
    client: TestClient = env["client"]
    owner = env["owner"]

    campfire = client.post(
        "/api/v1/channels",
        json={"name": "bot-room-check", "type": "campfire"},
        headers=owner["headers"],
    )
    assert campfire.status_code == 201
    campfire_id = UUID(campfire.json()["id"])

    bot = _create_and_register_bot(
        client, owner["headers"], username="room-bot", display_name="Room Bot"
    )
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot['bot_id']}/channels/{campfire_id}",
            headers=owner["headers"],
        ).status_code
        == 201
    )

    h = bot["headers"]
    assert client.post(f"/api/v1/channels/{campfire_id}/join", headers=h).status_code == 403
    assert client.post(f"/api/v1/channels/{campfire_id}/leave", headers=h).status_code == 403
    assert (
        client.post(
            f"/api/v1/channels/{campfire_id}/seats/claim",
            json={"seat_id": "seat_1"},
            headers=h,
        ).status_code
        == 403
    )
    assert (
        client.post(f"/api/v1/channels/{campfire_id}/seats/release", headers=h).status_code == 403
    )
    assert (
        client.post(
            f"/api/v1/channels/{campfire_id}/toast",
            json={"active": True},
            headers=h,
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/channels/{campfire_id}/streams/start",
            json={"stream_type": "screen", "preset": "720p30"},
            headers=h,
        ).status_code
        == 403
    )
    assert (
        client.post(f"/api/v1/channels/{campfire_id}/streams/stop", headers=h).status_code == 403
    )
    assert (
        client.put(f"/api/v1/channels/{campfire_id}/surfaces/screen_1", headers=h).status_code
        == 403
    )
    assert (
        client.delete(f"/api/v1/channels/{campfire_id}/surfaces/screen_1", headers=h).status_code
        == 403
    )

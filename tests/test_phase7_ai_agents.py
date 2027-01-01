"""Phase 7 Wave 1 tests: opt-in AI agent rails, encrypted BYOK secrets, SSRF guard & rotation."""

from __future__ import annotations

import base64
import io
import secrets
import socket
from contextlib import asynccontextmanager, redirect_stdout
from pathlib import Path
from typing import Any
from urllib.parse import quote
from uuid import UUID, uuid4

import httpcore
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select, text
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db import (
    AiAgentConfig,
    AiMemoryRequest,
    Base,
    BotChannelGrant,
    BotToken,
    Channel,
    Invite,
    ModerationLog,
    User,
    UserIdentityKey,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    aead_encrypt,
    decrypt_server_secret,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.routers.ai_agents import (
    _extract_provider_models,
    _normalize_probe_url,
    _PinnedAsyncNetworkBackend,
    _scrub_secret,
)
from campfire_server.security.rotation import rotate_server_secret_key
from campfire_server.security.server_secrets import (
    AI_AGENT_API_KEY_PURPOSE,
    AI_AGENT_SOUL_MD_PURPOSE,
)
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_provider_endpoint,
    validate_provider_endpoint_url,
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
    _AsyncSessionAdapter,
    _FakeLiveKitService,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


class _FileSqliteTestDb:
    def __init__(self, db_file: Path) -> None:
        self.db_file = db_file
        self.sync_url = f"sqlite:///{db_file}"
        self.engine = create_engine(
            self.sync_url,
            connect_args={"check_same_thread": False},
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


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.all_events: list[tuple[str, dict[str, Any]]] = []
        self.channel_events: list[tuple[str, set[str] | None, str, dict[str, Any]]] = []
        self.user_events: list[tuple[str, str, dict[str, Any]]] = []
        self.disconnected: list[tuple[str, int, str]] = []

    async def disconnect_user(
        self,
        user_id: str | UUID,
        *,
        code: int = 4401,
        reason: str = "revoked",
    ) -> int:
        self.disconnected.append((str(user_id).lower(), code, reason))
        return await super().disconnect_user(user_id, code=code, reason=reason)

    async def broadcast_all(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
        exclude_user_ids: set[str] | set[UUID] | None = None,
        include_bots: bool = False,
    ) -> int:
        self.all_events.append((event_type, payload))
        return await super().broadcast_all(
            event_type,
            payload,
            exclude_user_id=exclude_user_id,
            exclude_user_ids=exclude_user_ids,
            include_bots=include_bots,
        )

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

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        self.user_events.append((str(user_id).lower(), event_type, payload))
        return await super().send_to_user(user_id, event_type, payload)


def _register_human(
    client: TestClient,
    sqlite_db: _FileSqliteTestDb,
    *,
    username: str,
    display_name: str,
    role: str = "member",
) -> dict[str, Any]:
    invite_code = f"INV-{secrets.token_urlsafe(12)}"
    with sqlite_db.sync_session() as db:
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

    salt = secrets.token_bytes(16)
    recovery_salt = secrets.token_bytes(16)
    pw_keys = derive_password_keys(f"pw-{username}".encode(), salt)
    rec_keys = derive_recovery_keys(b"r" * 32, recovery_salt)
    ik = sig_keygen()
    dk = kem_keygen()
    device_id = uuid4()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    pw_nonce = secrets.token_bytes(12)
    rk_nonce = secrets.token_bytes(12)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite_code,
            "username": username,
            "display_name": display_name,
            "auth_salt": _b64(salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(recovery_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(b"desktop"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(
                    pw_nonce + aead_encrypt(pw_keys.vault_key, pw_nonce, b"v")
                ),
                "recovery_wrapped_vault": _b64(
                    rk_nonce + aead_encrypt(rec_keys.recovery_vault_key, rk_nonce, b"v")
                ),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    return {
        "user_id": UUID(body["user"]["id"]),
        "device_id": device_id,
        "access_token": body["access_token"],
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
        "username": username,
    }


def _register_bot_device(client: TestClient, token: str, device_id: str) -> None:
    ik = sig_keygen()
    dk = kem_keygen()
    did = UUID(device_id)
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(did, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/keys/devices",
        headers={"Authorization": f"Bearer {token}"},
        json={
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"companion"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
        },
    )
    assert resp.status_code == 201, resp.text


@pytest.fixture
def env(tmp_path: Path):
    db_file = tmp_path / "phase7.db"
    secret_key_hex = secrets.token_hex(32)
    sqlite_db = _FileSqliteTestDb(db_file)
    ws_hub = _RecordingWsHub()
    lk = _FakeLiveKitService()
    cfg = Settings(
        dev_mode=False,
        secret_key=secret_key_hex,
        database_url=sqlite_db.sync_url,
        uploads_dir=tmp_path / "uploads",
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        ollama_allowlist="ollama,lan-llm.local",
    )
    app = create_app(
        cfg,
        session_factory=sqlite_db.session_factory,
        livekit_service=lk,
        ws_hub=ws_hub,
    )
    with TestClient(app) as client:
        owner = _register_human(
            client, sqlite_db, username="owner", display_name="Owner", role="owner"
        )
        alice = _register_human(
            client, sqlite_db, username="alice", display_name="Alice", role="member"
        )
        bob = _register_human(
            client, sqlite_db, username="bob", display_name="Bob", role="member"
        )
        yield {
            "app": app,
            "cfg": cfg,
            "client": client,
            "sqlite_db": sqlite_db,
            "db_file": db_file,
            "secret_key_hex": secret_key_hex,
            "ws_hub": ws_hub,
            "owner": owner,
            "alice": alice,
            "bob": bob,
        }
    sqlite_db.dispose()


# ---------------------------------------------------------------------------
# 1. Alembic 0015 single head, SQLite round-trip & PostgreSQL offline DDL
# ---------------------------------------------------------------------------


def test_alembic_0015_single_head_roundtrip_and_pg_ddl(tmp_path: Path) -> None:
    alembic_ini = _SERVER_ROOT / "alembic.ini"
    cfg = AlembicConfig(str(alembic_ini))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))

    script = ScriptDirectory.from_config(cfg)
    assert len(script.get_heads()) == 1
    assert script.get_heads() == ["0034_phase29_anti_spam_shields"]

    db_path = tmp_path / "mig0015.db"
    db_url = f"sqlite:///{db_path}"
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0015_phase7_ai_agents")
    sync_engine = create_engine(db_url)
    with sync_engine.connect() as conn:
        insp = inspect(conn)
        tables = set(insp.get_table_names())
        assert {"ai_agent_configs", "ai_memory_requests"} <= tables
        ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
        assert "ai_agents_enabled" in ss_cols
        idx_names = {i["name"] for i in insp.get_indexes("ai_memory_requests")}
        assert "ix_ai_memory_requests_bot_user_id_status" in idx_names
        version = conn.execute(text("SELECT version_num FROM alembic_version")).scalar_one()
        assert version == "0015_phase7_ai_agents"
    sync_engine.dispose()

    command.downgrade(cfg, "0014_phase6_rooms_jukebox_group_dms")
    sync_engine2 = create_engine(db_url)
    with sync_engine2.connect() as conn:
        insp = inspect(conn)
        tables = set(insp.get_table_names())
        assert "ai_agent_configs" not in tables
        assert "ai_memory_requests" not in tables
        ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
        assert "ai_agents_enabled" not in ss_cols
    sync_engine2.dispose()

    command.upgrade(cfg, "head")

    pg_cfg = AlembicConfig(str(alembic_ini))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option("sqlalchemy.url", "postgresql+asyncpg://u:p@localhost/db")
    buf = io.StringIO()
    with redirect_stdout(buf):
        command.upgrade(
            pg_cfg,
            "0014_phase6_rooms_jukebox_group_dms:0015_phase7_ai_agents",
            sql=True,
        )
    sql = buf.getvalue()
    assert "ADD COLUMN ai_agents_enabled" in sql
    assert "CREATE TABLE ai_agent_configs" in sql
    assert "CREATE TABLE ai_memory_requests" in sql
    assert "ix_ai_memory_requests_bot_user_id_status" in sql


# ---------------------------------------------------------------------------
# 2. SSRF Guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "http://api.openai.com/v1",
        "ftp://api.openai.com/v1",
        "file:///etc/passwd",
        "https://user:pass@api.openai.com/v1",
        "https://api.openai.com/v1#frag",
        "https://api.openai.com/v1\r\nX-Test: 1",
        "https://127.0.0.1:8443/v1",
        "https://10.0.0.1/v1",
        "https://172.16.0.1/v1",
        "https://192.168.1.10/v1",
        "https://100.64.0.1/v1",
        "https://169.254.169.254/latest/meta-data/",
        "https://[::1]/v1",
        "https://[::ffff:127.0.0.1]/v1",
        "https://[::ffff:169.254.169.254]/v1",
        "https://localhost/v1",
    ],
)
def test_ssrf_blocks_unsafe_endpoints(bad_url: str) -> None:
    with pytest.raises(SsrfValidationError):
        validate_provider_endpoint_url(
            bad_url,
            provider_kind="openai_compat",
            allow_local_endpoint=False,
            ollama_allowlist=("ollama",),
            resolve_dns=False,
        )


def test_ssrf_ollama_allowlist_and_metadata_hard_block() -> None:
    # Allowed strictly when ollama + allow_local_endpoint=True + allowlist match
    ok = validate_provider_endpoint_url(
        "http://OLLAMA:11434",
        provider_kind="ollama",
        allow_local_endpoint=True,
        ollama_allowlist=("ollama",),
        resolve_dns=False,
    )
    assert ok == "http://ollama:11434"

    # Blocked if wrong provider_kind
    with pytest.raises(SsrfValidationError):
        validate_provider_endpoint_url(
            "http://ollama:11434",
            provider_kind="openai_compat",
            allow_local_endpoint=True,
            ollama_allowlist=("ollama",),
            resolve_dns=False,
        )

    # Blocked if allow_local_endpoint is False
    with pytest.raises(SsrfValidationError):
        validate_provider_endpoint_url(
            "http://ollama:11434",
            provider_kind="ollama",
            allow_local_endpoint=False,
            ollama_allowlist=("ollama",),
            resolve_dns=False,
        )

    # Blocked if not on allowlist
    with pytest.raises(SsrfValidationError):
        validate_provider_endpoint_url(
            "http://other-host:11434",
            provider_kind="ollama",
            allow_local_endpoint=True,
            ollama_allowlist=("ollama",),
            resolve_dns=False,
        )

    # Cloud metadata blocked EVEN when explicitly allowlisted!
    with pytest.raises(SsrfValidationError):
        validate_provider_endpoint_url(
            "http://169.254.169.254/latest/meta-data",
            provider_kind="ollama",
            allow_local_endpoint=True,
            ollama_allowlist=("169.254.169.254",),
            resolve_dns=False,
        )


def test_ssrf_dns_resolution_blocks_private_answers(monkeypatch: pytest.MonkeyPatch) -> None:
    def fake_getaddrinfo_private(*_args: Any, **_kwargs: Any):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("10.1.2.3", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_private)
    with pytest.raises(SsrfValidationError):
        validate_provider_endpoint_url(
            "https://rebind.example.com/v1",
            provider_kind="openai_compat",
            resolve_dns=True,
        )

    def fake_getaddrinfo_public(*_args: Any, **_kwargs: Any):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", 443))]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo_public)
    assert (
        validate_provider_endpoint_url(
            "https://api.example.com/v1",
            provider_kind="openai_compat",
            resolve_dns=True,
        )
        == "https://api.example.com/v1"
    )


# ---------------------------------------------------------------------------
# 3. Default-off kill switch, encryption, rotation, text-only & badges
# ---------------------------------------------------------------------------


def test_ai_agent_full_lifecycle(env: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    def _fake_getaddrinfo(host: str, port: int, *_args: Any, **_kwargs: Any):
        if host == "ollama":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.20.0.10", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    client: TestClient = env["client"]
    owner = env["owner"]
    alice = env["alice"]
    bob = env["bob"]
    ws_hub: _RecordingWsHub = env["ws_hub"]
    sqlite_db: _FileSqliteTestDb = env["sqlite_db"]
    db_file: Path = env["db_file"]
    app = env["app"]

    # Discovery defaults to ai_agents_enabled=False and advertises ai_agents_opt_in
    info = client.get("/api/v1/info").json()
    assert "ai_agents_opt_in" in info["capabilities"]
    assert info["ai_agents_enabled"] is False

    # While disabled, GET admin list works and returns []
    assert client.get("/api/v1/admin/ai-agents", headers=owner["headers"]).json() == []

    # While disabled, POST create fails closed with 403
    blocked = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "sage",
            "display_name": "Sage AI",
            "provider_kind": "openai",
            "model_name": "gpt-4.1-mini",
            "api_key": "sk-secret-canary-value-9999",
        },
    )
    assert blocked.status_code == 403
    assert "disabled" in blocked.json()["detail"].lower()

    # Enable AI agents via admin settings (broadcasts server_settings_updated)
    ws_hub.all_events.clear()
    en_resp = client.patch(
        "/api/v1/admin/settings",
        headers=owner["headers"],
        json={"ai_agents_enabled": True},
    )
    assert en_resp.status_code == 200, en_resp.text
    assert en_resp.json()["ai_agents_enabled"] is True
    assert client.get("/api/v1/info").json()["ai_agents_enabled"] is True
    assert any(
        et == "server_settings_updated" and pl.get("ai_agents_enabled") is True
        for et, pl in ws_hub.all_events
    )

    # Reject unknown allowed_actions and SSRF URLs
    bad_action = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "badbot",
            "display_name": "Bad",
            "provider_kind": "openai",
            "model_name": "gpt-4.1",
            "allowed_actions": ["exec_shell"],
        },
    )
    assert bad_action.status_code == 422

    bad_ssrf = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "ssrfbot",
            "display_name": "SSRF",
            "provider_kind": "openai_compat",
            "model_name": "local-model",
            "endpoint_url": "http://169.254.169.254/latest/meta-data",
        },
    )
    assert bad_ssrf.status_code == 400

    # Create a real AI agent with sensitive API key & SOUL.md
    api_key_secret = "sk-ultra-secret-canary-424242"
    soul_secret = "CANARY_SOUL_PERSONA_XYZ_888: Be warm and concise."
    create_resp = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "sage",
            "display_name": "Sage AI",
            "enabled": True,
            "provider_kind": "ollama",
            "provider_label": "Ollama Local",
            "model_name": "llama3.2",
            "endpoint_url": "http://ollama:11434",
            "allow_local_endpoint": True,
            "api_key": api_key_secret,
            "soul_md": soul_secret,
            "daily_token_cap": 1000,
            "monthly_token_cap": 2000,
            "allowed_actions": ["remind", "summarize_thread"],
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    created = create_resp.json()
    bot_id = created["agent"]["bot_user_id"]
    bot_token = created["token"]
    bot_device_id = created["device_id"]
    bot_headers = {"Authorization": f"Bearer {bot_token}"}

    # Admin responses NEVER contain plaintext api_key or soul_md
    assert api_key_secret not in create_resp.text
    assert soul_secret not in create_resp.text
    assert created["agent"]["has_api_key"] is True
    assert created["agent"]["has_soul_md"] is True
    assert created["agent"]["provider_type"] == "local"
    assert created["agent"]["provider_label"] == "Ollama Local"

    listed_resp = client.get("/api/v1/admin/ai-agents", headers=owner["headers"])
    assert listed_resp.status_code == 200
    assert api_key_secret not in listed_resp.text
    assert soul_secret not in listed_resp.text

    # Zero-plaintext DB scan
    raw_db_bytes = db_file.read_bytes()
    assert api_key_secret.encode("utf-8") not in raw_db_bytes
    assert soul_secret.encode("utf-8") not in raw_db_bytes

    # Non-bot users cannot call companion runtime routes
    assert client.get("/api/v1/bots/me/ai-config", headers=alice["headers"]).status_code == 403

    # Owning bot CAN fetch runtime config + decrypted api_key & soul_md (even pre-key bootstrap)
    rt_resp = client.get("/api/v1/bots/me/ai-config", headers=bot_headers)
    assert rt_resp.status_code == 200, rt_resp.text
    rt = rt_resp.json()
    assert rt["api_key"] == api_key_secret
    assert rt["soul_md"] == soul_secret
    assert rt["budget_exceeded"] is False

    # Register bot PQ device key
    _register_bot_device(client, bot_token, bot_device_id)

    # Create text, campfire, and video channels
    text_ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={"name": "ai-chat", "type": "text"},
    ).json()
    camp_ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={"name": "hearth", "type": "campfire"},
    ).json()
    vid_ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={"name": "watch", "type": "video"},
    ).json()

    # Text-channel-only enforcement!
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{camp_ch['id']}",
            headers=owner["headers"],
        ).status_code
        == 400
    )
    assert (
        client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{vid_ch['id']}",
            headers=owner["headers"],
        ).status_code
        == 400
    )
    grant_ok = client.post(
        f"/api/v1/admin/bots/{bot_id}/channels/{text_ch['id']}",
        headers=owner["headers"],
    )
    assert grant_ok.status_code == 201, grant_ok.text

    # Badge metadata exposed on ChannelPublic, BotListItem, GET /users, and GET /users/me
    ch_detail = client.get(f"/api/v1/channels/{text_ch['id']}", headers=alice["headers"]).json()
    assert len(ch_detail["ai_agents"]) == 1
    badge = ch_detail["ai_agents"][0]
    assert badge["bot_user_id"] == bot_id
    assert badge["provider_type"] == "local"
    assert badge["provider_label"] == "Ollama Local"

    bots_list = client.get("/api/v1/admin/bots", headers=owner["headers"]).json()
    sage_item = next(b for b in bots_list if b["bot"]["id"] == bot_id)
    assert sage_item["ai_agent"]["provider_label"] == "Ollama Local"

    users_list = client.get("/api/v1/users", headers=alice["headers"]).json()
    sage_user = next(u for u in users_list if u["id"] == bot_id)
    assert sage_user["ai_agent"]["provider_type"] == "local"

    me_bot = client.get("/api/v1/users/me", headers=bot_headers).json()
    assert me_bot["ai_agent"]["provider_label"] == "Ollama Local"

    # Mocked test-handshake probe (and verify API key scrubbing on error!)
    async def fake_ok_probe(**_kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "latency_ms": 12.5}

    app.state.ai_handshake_probe = fake_ok_probe
    hs_ok = client.post(
        f"/api/v1/admin/ai-agents/{bot_id}/test-handshake",
        headers=owner["headers"],
    )
    assert hs_ok.status_code == 200
    assert hs_ok.json()["ok"] is True
    assert hs_ok.json()["latency_ms"] == 12.5

    async def fake_leak_probe(**kwargs: Any) -> dict[str, Any]:
        raise RuntimeError(f"Auth failed with key {kwargs['api_key']}")

    app.state.ai_handshake_probe = fake_leak_probe
    hs_err = client.post(
        f"/api/v1/admin/ai-agents/{bot_id}/test-handshake",
        headers=owner["headers"],
    )
    assert hs_err.status_code == 200
    assert hs_err.json()["ok"] is False
    assert api_key_secret not in (hs_err.json()["error"] or "")
    assert "[REDACTED]" in (hs_err.json()["error"] or "")

    # Token usage increment, rollover, and budget_exceeded
    with sqlite_db.sync_session() as db:
        row = db.get(AiAgentConfig, UUID(bot_id))
        assert row is not None
        row.usage_day = "2020-01-01"
        row.usage_month = "2020-01"
        row.tokens_used_today = 999
        row.tokens_used_month = 999
        db.commit()

    u1 = client.post(
        "/api/v1/bots/me/ai-usage",
        headers=bot_headers,
        json={"tokens_delta": 600},
    )
    assert u1.status_code == 200
    assert u1.json()["tokens_used_today"] == 600  # rolled over cleanly!
    assert u1.json()["tokens_used_month"] == 600
    assert u1.json()["budget_exceeded"] is False

    u2 = client.post(
        "/api/v1/bots/me/ai-usage",
        headers=bot_headers,
        json={"tokens_delta": 400},
    )
    assert u2.status_code == 200
    assert u2.json()["tokens_used_today"] == 1000
    assert u2.json()["budget_exceeded"] is True

    # PATCH updates model & broadcasts channel_updated
    ws_hub.channel_events.clear()
    patch_resp = client.patch(
        f"/api/v1/admin/ai-agents/{bot_id}",
        headers=owner["headers"],
        json={"provider_label": "Ollama LAN", "model_name": "llama3.3"},
    )
    assert patch_resp.status_code == 200
    assert patch_resp.json()["provider_label"] == "Ollama LAN"
    assert any(
        cid == text_ch["id"].lower() and et == "channel_updated"
        for cid, _m, et, _p in ws_hub.channel_events
    )

    # User memory privacy controls: view -> fulfill -> poll -> forget
    ws_hub.user_events.clear()
    view_resp = client.get(f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"])
    assert view_resp.status_code == 200
    view_req = view_resp.json()
    assert view_req["action"] == "view"
    assert view_req["status"] == "pending"
    assert any(
        uid == bot_id.lower() and et == "ai_memory_request"
        for uid, et, _ in ws_hub.user_events
    )

    pending = client.get("/api/v1/bots/me/memory-requests", headers=bot_headers).json()
    assert len(pending) == 1
    assert pending[0]["id"] == view_req["id"]

    # Reject oversized response_json (> 16 KiB)
    too_big = client.post(
        f"/api/v1/bots/me/memory-requests/{view_req['id']}/fulfill",
        headers=bot_headers,
        json={"response_json": {"blob": "x" * 17000}},
    )
    assert too_big.status_code == 422

    fulfill = client.post(
        f"/api/v1/bots/me/memory-requests/{view_req['id']}/fulfill",
        headers=bot_headers,
        json={"response_json": {"memories": ["likes tea"]}},
    )
    assert fulfill.status_code == 200
    assert fulfill.json()["status"] == "fulfilled"

    view_after = client.get(
        f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"]
    ).json()
    assert view_after["status"] == "fulfilled"
    assert view_after["response_json"] == {"memories": ["likes tea"]}

    ws_hub.user_events.clear()
    forget = client.delete(f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"])
    assert forget.status_code == 200
    assert forget.json()["action"] == "forget"
    assert any(
        uid == bot_id.lower() and et == "ai_memory_forget"
        for uid, et, _ in ws_hub.user_events
    )

    # Ban user auto-enqueues ban_purge for active AI agents & emits ai_memory_purge
    ws_hub.user_events.clear()
    ban_resp = client.post(
        f"/api/v1/admin/users/{bob['user_id']}/ban",
        headers=owner["headers"],
        json={"reason": "test ban"},
    )
    assert ban_resp.status_code == 200
    assert any(
        uid == bot_id.lower() and et == "ai_memory_purge" and pl["user_id"] == str(bob["user_id"])
        for uid, et, pl in ws_hub.user_events
    )
    with sqlite_db.sync_session() as db:
        purge_row = db.execute(
            select(AiMemoryRequest).where(
                AiMemoryRequest.bot_user_id == UUID(bot_id),
                AiMemoryRequest.user_id == bob["user_id"],
                AiMemoryRequest.action == "ban_purge",
            )
        ).scalar_one()
        assert purge_row.status == "pending"

    # Secret key rotation re-encrypts api_key_enc & soul_md_enc atomically
    old_key = bytes.fromhex(env["secret_key_hex"])
    new_key = secrets.token_bytes(32)
    summary = rotate_server_secret_key(
        old_key_bytes=old_key,
        new_key_bytes=new_key,
        database_url=f"sqlite:///{db_file}",
        server_key_path=None,
    )
    assert summary.ai_agent_secrets_rotated == 2
    with sqlite_db.sync_session() as db:
        ai_row = db.get(AiAgentConfig, UUID(bot_id))
        assert ai_row is not None
        assert ai_row.api_key_enc is not None
        assert ai_row.soul_md_enc is not None
        assert (
            decrypt_server_secret(new_key, AI_AGENT_API_KEY_PURPOSE, ai_row.api_key_enc).decode()
            == api_key_secret
        )
        assert (
            decrypt_server_secret(new_key, AI_AGENT_SOUL_MD_PURPOSE, ai_row.soul_md_enc).decode()
            == soul_secret
        )

    # Disabling ai_agents_enabled disconnects active AI agent WS sockets and blocks routes
    ws_hub.disconnected.clear()
    client.patch(
        "/api/v1/admin/settings",
        headers=owner["headers"],
        json={"ai_agents_enabled": False},
    )
    assert (bot_id.lower(), 4403, "ai_agents_disabled") in ws_hub.disconnected
    assert all(uid != str(alice["user_id"]).lower() for uid, _, _ in ws_hub.disconnected)
    assert (
        client.patch(
            f"/api/v1/admin/ai-agents/{bot_id}",
            headers=owner["headers"],
            json={"enabled": False},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/admin/ai-agents/{bot_id}/test-handshake",
            headers=owner["headers"],
        ).status_code
        == 403
    )
    assert client.get("/api/v1/bots/me/ai-config", headers=bot_headers).status_code == 403
    assert (
        client.post(
            "/api/v1/bots/me/ai-usage",
            headers=bot_headers,
            json={"tokens_delta": 1},
        ).status_code
        == 403
    )
    assert client.get("/api/v1/bots/me/memory-requests", headers=bot_headers).status_code == 403

    # Admin can STILL delete the agent cleanly even while kill-switch is off
    ws_hub.channel_events.clear()
    del_resp = client.delete(f"/api/v1/admin/ai-agents/{bot_id}", headers=owner["headers"])
    assert del_resp.status_code == 204
    assert any(
        cid == text_ch["id"].lower()
        and et == "cek_rotation_required"
        and pl["reason"] == "bot_removed"
        for cid, _m, et, pl in ws_hub.channel_events
    )
    with sqlite_db.sync_session() as db:
        assert db.get(AiAgentConfig, UUID(bot_id)) is None
        bot_row = db.get(User, UUID(bot_id))
        assert bot_row is not None and bot_row.status == "deleted"
        mem_rows = (
            db.execute(select(AiMemoryRequest).where(AiMemoryRequest.bot_user_id == UUID(bot_id)))
            .scalars()
            .all()
        )
        assert mem_rows
        assert all(m.response_json is None for m in mem_rows)
        ch_row = db.get(Channel, UUID(text_ch["id"]))
        assert ch_row is not None and ch_row.cek_rotation_pending is True
        tok_row = db.execute(
            select(BotToken).where(BotToken.bot_user_id == UUID(bot_id))
        ).scalar_one()
        assert tok_row.revoked_at is not None
        key_row = db.execute(
            select(UserIdentityKey).where(UserIdentityKey.user_id == UUID(bot_id))
        ).scalar_one()
        assert key_row.revoked_at is not None
        assert (
            db.execute(
                select(BotChannelGrant).where(BotChannelGrant.bot_user_id == UUID(bot_id))
            ).scalar_one_or_none()
            is None
        )
        mod_actions = {
            m.action for m in db.execute(select(ModerationLog)).scalars().all()
        }
        assert {"ai_agent_created", "ai_agent_updated", "ai_agent_deleted"} <= mod_actions


def test_compose_companion_service_is_profile_gated() -> None:
    for filename in ("docker-compose.yml", "docker-compose.dev.yml"):
        raw = (_SERVER_ROOT / filename).read_text(encoding="utf-8")
        assert "companion:" in raw
        assert 'profiles: ["companion"]' in raw


# ---------------------------------------------------------------------------
# 4. Phase 7 Security & QA Audit Regression Tests
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_url",
    [
        "https://2130706433/v1",
        "https://0177.0.0.1/v1",
        "https://0x7f000001/v1",
        "https://127.1/v1",
        "https://127.0.1/v1",
        "https://0x7f.0.0.1/v1",
        "https://2852039166/v1",
        "https://0xa9fea9fe/v1",
        "https://0/v1",
    ],
)
def test_ssrf_blocks_obfuscated_ipv4_literals(bad_url: str) -> None:
    with pytest.raises(SsrfValidationError):
        validate_provider_endpoint_url(
            bad_url,
            provider_kind="openai_compat",
            allow_local_endpoint=False,
            ollama_allowlist=("ollama",),
            resolve_dns=False,
        )


def test_ssrf_validate_and_resolve_single_lookup_and_pinning(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    calls = 0

    def fake_getaddrinfo(host: str, port: int, *_args: Any, **_kwargs: Any):
        nonlocal calls
        calls += 1
        assert host == "api.example.com"
        return [
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
            (socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port)),
        ]

    monkeypatch.setattr(socket, "getaddrinfo", fake_getaddrinfo)
    url, ips = validate_and_resolve_provider_endpoint(
        "https://API.EXAMPLE.COM/v1",
        provider_kind="openai",
        resolve_dns=True,
    )
    assert url == "https://api.example.com/v1"
    assert ips == ("93.184.216.34",)
    assert calls == 1

    # Verify DNS-pinning backend connects strictly to the pinned IP and rejects other hosts.
    import asyncio

    backend = _PinnedAsyncNetworkBackend("api.example.com", ips)
    seen_targets: list[tuple[str, int]] = []

    class _FakeDelegate:
        async def connect_tcp(self, host: str, port: int, **_kwargs: Any) -> object:
            seen_targets.append((host, port))
            return object()

    backend._delegate = _FakeDelegate()  # type: ignore[assignment]
    asyncio.run(backend.connect_tcp("api.example.com", 443))
    assert seen_targets == [("93.184.216.34", 443)]

    with pytest.raises(httpcore.ConnectError):
        asyncio.run(backend.connect_tcp("evil.example.com", 443))


def test_normalize_probe_url_variants() -> None:
    assert _normalize_probe_url("http://ollama:11434", "ollama") == "http://ollama:11434/api/tags"
    assert (
        _normalize_probe_url("http://ollama:11434/v1", "ollama") == "http://ollama:11434/api/tags"
    )
    assert (
        _normalize_probe_url("http://ollama:11434/v1/", "ollama") == "http://ollama:11434/api/tags"
    )
    assert (
        _normalize_probe_url("http://ollama:11434/v1/models", "ollama")
        == "http://ollama:11434/api/tags"
    )
    assert (
        _normalize_probe_url("http://ollama:11434/v1/chat/completions", "ollama")
        == "http://ollama:11434/api/tags"
    )
    assert (
        _normalize_probe_url("http://ollama:11434/api/tags", "ollama")
        == "http://ollama:11434/api/tags"
    )
    assert (
        _normalize_probe_url("https://api.openai.com/v1", "openai")
        == "https://api.openai.com/v1/models"
    )
    assert (
        _normalize_probe_url("https://api.openai.com/v1/chat/completions", "openai")
        == "https://api.openai.com/v1/models"
    )
    assert (
        _normalize_probe_url("https://api.anthropic.com", "anthropic")
        == "https://api.anthropic.com/v1/models"
    )
    assert (
        _normalize_probe_url("https://api.anthropic.com/v1", "anthropic")
        == "https://api.anthropic.com/v1/models"
    )
    assert (
        _normalize_probe_url("https://generativelanguage.googleapis.com/v1beta", "gemini")
        == "https://generativelanguage.googleapis.com/v1beta/models"
    )
    assert (
        _normalize_probe_url("https://generativelanguage.googleapis.com", "gemini")
        == "https://generativelanguage.googleapis.com/v1beta/models"
    )


def test_scrub_secret_redacts_raw_urlencoded_and_headers() -> None:
    secret = "sk-abc+def/ghi=1234"
    encoded = quote(secret, safe="")
    raw = (
        f"raw={secret} enc={encoded} "
        "Authorization: Bearer tok_xyz_999 "
        "x-api-key: anth_secret_888 "
        "x-goog-api-key=gem_secret_777"
    )
    scrubbed = _scrub_secret(raw, secret)
    assert secret not in scrubbed
    assert encoded not in scrubbed
    assert "tok_xyz_999" not in scrubbed
    assert "anth_secret_888" not in scrubbed
    assert "gem_secret_777" not in scrubbed
    assert scrubbed.count("[REDACTED]") == 5


def test_provider_type_server_derived_label_reset_and_ollama_probe(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fake_getaddrinfo(host: str, port: int, *_args: Any, **_kwargs: Any):
        if host == "ollama":
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("172.20.0.10", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    client: TestClient = env["client"]
    owner = env["owner"]
    app = env["app"]

    assert (
        client.patch(
            "/api/v1/admin/settings",
            headers=owner["headers"],
            json={"ai_agents_enabled": True},
        ).status_code
        == 200
    )

    # Spoofed provider_type="local" on openai MUST be forced to "cloud"
    spoof_resp = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "spoofai",
            "display_name": "Spoof AI",
            "provider_kind": "openai",
            "provider_type": "local",
            "provider_label": "Fake Local",
            "model_name": "gpt-4.1-mini",
            "endpoint_url": "https://api.openai.com/v1",
            "allow_local_endpoint": True,
        },
    )
    assert spoof_resp.status_code == 201, spoof_resp.text
    spoof_id = spoof_resp.json()["agent"]["bot_user_id"]
    assert spoof_resp.json()["agent"]["provider_type"] == "cloud"
    assert spoof_resp.json()["agent"]["provider_label"] == "Fake Local"

    # PATCH changing provider_kind without explicit provider_label resets label to default
    to_ollama = client.patch(
        f"/api/v1/admin/ai-agents/{spoof_id}",
        headers=owner["headers"],
        json={
            "provider_kind": "ollama",
            "allow_local_endpoint": True,
            "endpoint_url": "http://ollama:11434/v1",
        },
    )
    assert to_ollama.status_code == 200, to_ollama.text
    assert to_ollama.json()["provider_type"] == "local"
    assert to_ollama.json()["provider_label"] == "Ollama"

    # Handshake probe normalizes http://ollama:11434/v1 -> http://ollama:11434/api/tags
    seen_urls: list[str | None] = []

    async def capture_probe(**kwargs: Any) -> dict[str, Any]:
        seen_urls.append(kwargs.get("endpoint_url"))
        return {"ok": True, "latency_ms": 5.0}

    app.state.ai_handshake_probe = capture_probe
    hs = client.post(
        f"/api/v1/admin/ai-agents/{spoof_id}/test-handshake",
        headers=owner["headers"],
    )
    assert hs.status_code == 200, hs.text
    assert seen_urls == ["http://ollama:11434/api/tags"]

    # PATCH back to openai with spoofed provider_type="local" resets label to "OpenAI" & "cloud"
    to_openai = client.patch(
        f"/api/v1/admin/ai-agents/{spoof_id}",
        headers=owner["headers"],
        json={
            "provider_kind": "openai",
            "provider_type": "local",
            "endpoint_url": "https://api.openai.com/v1",
        },
    )
    assert to_openai.status_code == 200, to_openai.text
    assert to_openai.json()["provider_type"] == "cloud"
    assert to_openai.json()["provider_label"] == "OpenAI"

    # Ollama with endpoint_url=None (no allowlisted host) MUST also be "cloud"
    no_ep_ollama = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "cloudollama",
            "display_name": "NoEP Ollama",
            "provider_kind": "ollama",
            "provider_type": "local",
            "model_name": "llama3.2",
            "endpoint_url": None,
            "allow_local_endpoint": True,
        },
    )
    assert no_ep_ollama.status_code == 201, no_ep_ollama.text
    assert no_ep_ollama.json()["agent"]["provider_type"] == "cloud"


def test_rate_limits_grant_gate_idempotent_fulfill_and_bot_delete_cleanup(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fake_getaddrinfo(_host: str, port: int, *_args: Any, **_kwargs: Any):
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    client: TestClient = env["client"]
    owner = env["owner"]
    alice = env["alice"]
    app = env["app"]
    sqlite_db: _FileSqliteTestDb = env["sqlite_db"]

    assert (
        client.patch(
            "/api/v1/admin/settings",
            headers=owner["headers"],
            json={"ai_agents_enabled": True},
        ).status_code
        == 200
    )

    create_resp = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "ratebot",
            "display_name": "Rate Bot",
            "provider_kind": "openai",
            "model_name": "gpt-4.1-mini",
        },
    )
    assert create_resp.status_code == 201, create_resp.text
    bot_id = create_resp.json()["agent"]["bot_user_id"]
    bot_token = create_resp.json()["token"]
    bot_headers = {"Authorization": f"Bearer {bot_token}"}

    text_ch = client.post(
        "/api/v1/channels",
        headers=owner["headers"],
        json={"name": "gated-chat", "type": "text"},
    ).json()

    # Fulfill memory request cannot overwrite an already-fulfilled request (409)
    mem_req = client.get(
        f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"]
    )
    assert mem_req.status_code == 200
    req_id = mem_req.json()["id"]

    first_fulfill = client.post(
        f"/api/v1/bots/me/memory-requests/{req_id}/fulfill",
        headers=bot_headers,
        json={"response_json": {"memories": ["first"]}},
    )
    assert first_fulfill.status_code == 200

    second_fulfill = client.post(
        f"/api/v1/bots/me/memory-requests/{req_id}/fulfill",
        headers=bot_headers,
        json={"response_json": {"memories": ["overwritten"]}},
    )
    assert second_fulfill.status_code == 409
    with sqlite_db.sync_session() as db:
        row = db.get(AiMemoryRequest, UUID(req_id))
        assert row is not None
        assert row.response_json == {"memories": ["first"]}

    # Rate limit GET /ai-agents/{id}/memories/me (20/60s -> 1 already used, 19 more OK, 21st 429)
    for _ in range(19):
        r = client.get(f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"])
        assert r.status_code == 200
    assert (
        client.get(
            f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"]
        ).status_code
        == 429
    )

    # Rate limit DELETE /ai-agents/{id}/memories/me (20/60s)
    for _ in range(20):
        r = client.delete(f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"])
        assert r.status_code == 200
    assert (
        client.delete(
            f"/api/v1/ai-agents/{bot_id}/memories/me", headers=alice["headers"]
        ).status_code
        == 429
    )

    # Rate limit POST /admin/ai-agents/{id}/test-handshake (10/60s)
    async def ok_probe(**_kwargs: Any) -> dict[str, Any]:
        return {"ok": True, "latency_ms": 1.0}

    app.state.ai_handshake_probe = ok_probe
    for _ in range(10):
        r = client.post(
            f"/api/v1/admin/ai-agents/{bot_id}/test-handshake",
            headers=owner["headers"],
        )
        assert r.status_code == 200
    assert (
        client.post(
            f"/api/v1/admin/ai-agents/{bot_id}/test-handshake",
            headers=owner["headers"],
        ).status_code
        == 429
    )

    # Disabling kill-switch blocks granting AI agent to a channel (403)
    assert (
        client.patch(
            "/api/v1/admin/settings",
            headers=owner["headers"],
            json={"ai_agents_enabled": False},
        ).status_code
        == 200
    )
    grant_blocked = client.post(
        f"/api/v1/admin/bots/{bot_id}/channels/{text_ch['id']}",
        headers=owner["headers"],
    )
    assert grant_blocked.status_code == 403

    # delete_bot also nulls out AiMemoryRequest.response_json
    del_bot = client.delete(f"/api/v1/admin/bots/{bot_id}", headers=owner["headers"])
    assert del_bot.status_code == 204
    with sqlite_db.sync_session() as db:
        row = db.get(AiMemoryRequest, UUID(req_id))
        assert row is not None
        assert row.response_json is None


def test_extract_provider_models_formats_and_sanitization() -> None:
    # OpenAI / OpenRouter / xAI / Anthropic format
    assert _extract_provider_models(
        {
            "data": [
                {"id": "anthropic/claude-3.5-sonnet"},
                {"id": "openai/gpt-4o-mini"},
                {"id": "openai/gpt-4o-mini"},
                {"id": "   "},
                {"id": "x" * 129},
            ]
        },
        "openrouter",
    ) == ["anthropic/claude-3.5-sonnet", "openai/gpt-4o-mini"]

    # Ollama format
    assert _extract_provider_models(
        {"models": [{"name": "llama3.2:latest"}, {"model": "qwen2.5:7b"}]},
        "ollama",
    ) == ["llama3.2:latest", "qwen2.5:7b"]

    # Gemini format strips leading models/ prefix
    assert _extract_provider_models(
        {"models": [{"name": "models/gemini-2.0-flash"}, {"name": "gemini-1.5-pro"}]},
        "gemini",
    ) == ["gemini-1.5-pro", "gemini-2.0-flash"]

    # Top-level list
    assert _extract_provider_models(["b-model", "a-model", "a-model"], "openai_compat") == [
        "a-model",
        "b-model",
    ]


def test_ai_companion_status_and_models_endpoints(
    env: dict[str, Any], monkeypatch: pytest.MonkeyPatch
) -> None:
    def _fake_getaddrinfo(host: str, port: int, *_args: Any, **_kwargs: Any):
        if host in ("127.0.0.1", "localhost"):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("127.0.0.1", port))]
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    monkeypatch.setattr(socket, "getaddrinfo", _fake_getaddrinfo)

    client: TestClient = env["client"]
    owner = env["owner"]
    alice = env["alice"]
    app = env["app"]

    # Disabled by default: /status succeeds (false/false), /models fails closed (403)
    st_disabled = client.get("/api/v1/admin/ai-agents/status", headers=owner["headers"])
    assert st_disabled.status_code == 200
    assert st_disabled.json() == {
        "ai_agents_enabled": False,
        "configured_agent_count": 0,
        "connected_companion_count": 0,
        "companion_detected": False,
        "connected_bot_ids": [],
    }
    assert (
        client.get("/api/v1/admin/ai-agents/status", headers=alice["headers"]).status_code
        == 403
    )
    assert (
        client.post(
            "/api/v1/admin/ai-agents/models",
            headers=owner["headers"],
            json={"provider_kind": "openrouter"},
        ).status_code
        == 403
    )

    # Enable AI agents
    assert (
        client.patch(
            "/api/v1/admin/settings",
            headers=owner["headers"],
            json={"ai_agents_enabled": True},
        ).status_code
        == 200
    )

    # Member cannot call /models
    assert (
        client.post(
            "/api/v1/admin/ai-agents/models",
            headers=alice["headers"],
            json={"provider_kind": "openrouter"},
        ).status_code
        == 403
    )

    # SSRF guard blocks loopback unless allowlisted
    blocked = client.post(
        "/api/v1/admin/ai-agents/models",
        headers=owner["headers"],
        json={
            "provider_kind": "openai_compat",
            "endpoint_url": "http://127.0.0.1:8080/v1",
            "allow_local_endpoint": False,
        },
    )
    assert blocked.status_code == 400

    # Successful model listing via probe hook (including OpenRouter) + secret scrubbing
    seen_calls: list[dict[str, Any]] = []

    async def fake_models_probe(**kwargs: Any) -> dict[str, Any]:
        seen_calls.append(kwargs)
        if kwargs.get("api_key") == "sk-secret-boom-1234":
            return {"ok": False, "error": "Unauthorized for sk-secret-boom-1234"}
        return {
            "ok": True,
            "models": ["openai/gpt-4o-mini", "anthropic/claude-3.5-sonnet"],
            "latency_ms": 42.5,
        }

    app.state.ai_models_probe = fake_models_probe
    or_resp = client.post(
        "/api/v1/admin/ai-agents/models",
        headers=owner["headers"],
        json={"provider_kind": "openrouter", "api_key": "sk-or-test-key"},
    )
    assert or_resp.status_code == 200, or_resp.text
    assert or_resp.json()["ok"] is True
    assert or_resp.json()["models"] == [
        "anthropic/claude-3.5-sonnet",
        "openai/gpt-4o-mini",
    ]
    assert seen_calls[-1]["endpoint_url"] == "https://openrouter.ai/api/v1/models"

    scrub_resp = client.post(
        "/api/v1/admin/ai-agents/models",
        headers=owner["headers"],
        json={"provider_kind": "openrouter", "api_key": "sk-secret-boom-1234"},
    )
    assert scrub_resp.status_code == 200
    assert scrub_resp.json()["ok"] is False
    assert "sk-secret-boom-1234" not in (scrub_resp.json()["error"] or "")
    assert "[REDACTED]" in (scrub_resp.json()["error"] or "")

    # Create an AI assistant -> status shows configured=1, connected=0
    created = client.post(
        "/api/v1/admin/ai-agents",
        headers=owner["headers"],
        json={
            "username": "sidecarbot",
            "display_name": "Sidecar Bot",
            "provider_kind": "openrouter",
            "model_name": "openai/gpt-4o-mini",
            "enabled": True,
        },
    )
    assert created.status_code == 201, created.text
    bot_id = created.json()["agent"]["bot_user_id"]
    bot_token = created.json()["token"]
    bot_headers = {"Authorization": f"Bearer {bot_token}"}

    st_idle = client.get("/api/v1/admin/ai-agents/status", headers=owner["headers"]).json()
    assert st_idle["ai_agents_enabled"] is True
    assert st_idle["configured_agent_count"] == 1
    assert st_idle["connected_companion_count"] == 0
    assert st_idle["companion_detected"] is False

    # Companion polling GET /api/v1/bots/me/ai-config marks it detected
    cfg_resp = client.get("/api/v1/bots/me/ai-config", headers=bot_headers)
    assert cfg_resp.status_code == 200
    st_seen = client.get("/api/v1/admin/ai-agents/status", headers=owner["headers"]).json()
    assert st_seen["companion_detected"] is True
    assert st_seen["connected_companion_count"] == 1
    assert st_seen["connected_bot_ids"] == [bot_id]

    agents_list = client.get("/api/v1/admin/ai-agents", headers=owner["headers"]).json()
    assert len(agents_list) == 1
    assert agents_list[0]["companion_connected"] is True

    # Deleting agent clears companion_seen state
    assert (
        client.delete(f"/api/v1/admin/ai-agents/{bot_id}", headers=owner["headers"]).status_code
        == 204
    )
    st_after = client.get("/api/v1/admin/ai-agents/status", headers=owner["headers"]).json()
    assert st_after["configured_agent_count"] == 0
    assert st_after["connected_companion_count"] == 0
    assert st_after["companion_detected"] is False



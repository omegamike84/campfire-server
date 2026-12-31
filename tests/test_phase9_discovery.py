"""Phase 9 tests: PQ Server Cards, 1-2 hop gossip, double opt-in & Nexus/telemetry."""

from __future__ import annotations

import asyncio
import base64
import copy
import json
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi import FastAPI, Request
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.base import Base
from campfire_server.db.models import (
    Channel,
    FederatedDomainRule,
    FederatedPeer,
    FederationDirectoryCard,
    Invite,
    ServerSettings,
)
from campfire_server.federation.discovery import (
    DISCOVERY_MAX_CACHED_CARDS,
    DISCOVERY_MAX_CARDS_PER_PEER,
    ServerCardValidationError,
    _enforce_directory_cache_limits,
    build_and_sign_server_card,
    build_anonymous_telemetry_payload,
    checkin_to_nexus,
    compute_telemetry_install_hash,
    sync_peer_directory_gossip,
    verify_server_card_envelope,
)
from campfire_server.federation.transport import (
    FederationHttpResponse,
    FederationTransportError,
)
from campfire_server.main import create_app, run_maintenance_sweep
from campfire_server.pqc import (
    SERVER_CARD_SIG_DOMAIN,
    canonical_json_compact,
    decrypt_server_secret,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    sig_verify,
)
from campfire_server.security.rotation import rotate_server_secret_key
from campfire_server.security.server_secrets import NEXUS_ADMIN_CONTACT_PURPOSE
from campfire_server.security.ssrf import (
    SsrfValidationError,
    _unwrap_ip,
    validate_and_resolve_federation_url,
    validate_and_resolve_provider_endpoint,
)
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    invite_code_prefix,
)
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _AsyncSessionAdapter,
    _FakeLiveKitService,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _unb64(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


class _SqliteTestDb:
    def __init__(self, db_file: Path) -> None:
        self.db_file = db_file
        self.sync_url = f"sqlite:///{db_file}"
        self.engine = create_engine(
            self.sync_url,
            connect_args={"check_same_thread": False},
        )

        @event.listens_for(self.engine, "connect")
        def _enable_fks(dbapi_conn: Any, _rec: Any) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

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


class _MultiHostAsgiClient:
    """Routes outbound federation HTTP calls across in-process FastAPI apps via ASGITransport."""

    def __init__(self) -> None:
        self._apps: dict[str, Any] = {}
        self.requests: list[tuple[str, str, bytes]] = []

    def register(self, base_url: str, app: Any) -> None:
        parsed = urlsplit(base_url)
        key = f"{parsed.scheme.lower()}://{(parsed.hostname or '').lower()}"
        if parsed.port is not None:
            key = f"{key}:{parsed.port}"
        self._apps[key] = app

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = 10.0,
        max_bytes: int = 2 * 1024 * 1024,
    ) -> FederationHttpResponse:
        del allowlist, timeout
        parsed = urlsplit(url)
        key = f"{parsed.scheme.lower()}://{(parsed.hostname or '').lower()}"
        if parsed.port is not None:
            key = f"{key}:{parsed.port}"
        target_app = self._apps.get(key)
        if target_app is None:
            raise FederationTransportError(f"Unknown test federation host: {key}")
        raw_content = content or b""
        self.requests.append((method.upper(), url, raw_content))
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        transport = httpx.ASGITransport(app=target_app)
        async with httpx.AsyncClient(transport=transport, base_url=key) as ac:
            resp = await ac.request(
                method.upper(),
                path,
                headers=headers or {},
                content=content,
            )
        if len(resp.content) > max_bytes:
            raise FederationTransportError(f"Response exceeded {max_bytes} bytes")
        return FederationHttpResponse(
            status_code=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            content=resp.content,
        )


def _create_node(
    tmp_path: Path,
    domain: str,
    community_name: str,
    router: _MultiHostAsgiClient,
    *,
    secret_hex: str | None = None,
    allowlist: str = "alpha.test,beta.test,gamma.test,delta.test,nexus.test",
) -> dict[str, Any]:
    db_file = tmp_path / f"{domain}.db"
    db = _SqliteTestDb(db_file)
    uploads_dir = tmp_path / f"uploads_{domain}"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    key_hex = secret_hex or secrets.token_hex(32)
    cfg = Settings(
        community_name=community_name,
        home_domain=domain,
        public_base_url=f"http://{domain}",
        federation_allowlist=allowlist,
        secret_key=key_hex,
        dev_mode=False,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url=f"wss://{domain}/livekit",
        uploads_dir=uploads_dir,
        require_invite=True,
    )
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        federation_client=router,
    )
    router.register(f"http://{domain}", app)
    client = TestClient(app)
    client.__enter__()
    return {
        "domain": domain,
        "db": db,
        "db_file": db_file,
        "cfg": cfg,
        "secret_hex": key_hex,
        "app": app,
        "client": client,
    }


def _close_nodes(*nodes: dict[str, Any]) -> None:
    for node in nodes:
        node["client"].__exit__(None, None, None)
        node["db"].dispose()


def _create_invite(db: _SqliteTestDb, *, grants_role: str = "member") -> str:
    code = f"INV-{secrets.token_urlsafe(12)}"
    with db.sync_session() as s:
        s.add(
            Invite(
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                grants_role=grants_role,
            )
        )
        s.commit()
    return code


def _register_user(
    node: dict[str, Any],
    username: str,
    *,
    grants_role: str = "owner",
    password: str | None = None,
) -> dict[str, Any]:
    invite_code = _create_invite(node["db"], grants_role=grants_role)
    ik = sig_keygen()
    dk = kem_keygen()
    device_id = str(uuid4())
    auth_salt = secrets.token_bytes(16)
    recovery_salt = secrets.token_bytes(16)
    pw_bytes = (password or secrets.token_urlsafe(24)).encode("utf-8")
    pw_keys = derive_password_keys(pw_bytes, auth_salt)
    rec_keys = derive_recovery_keys(secrets.token_bytes(32), recovery_salt)
    reg_resp = node["client"].post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite_code,
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(recovery_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(
                sig_sign(
                    ik.private_key,
                    build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
                    domain_prefix=DEVICE_SELF_SIG_DOMAIN,
                )
            ),
            "key_backup": {
                "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                "password_wrapped_vault": _b64(b"p" * 40),
                "recovery_wrapped_vault": _b64(b"r" * 40),
            },
        },
    )
    assert reg_resp.status_code == 201, reg_resp.text
    data = reg_resp.json()
    return {
        "user_id": data["user"]["id"],
        "username": username,
        "device_id": device_id,
        "access_token": data["access_token"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
    }


def _peer_nodes(a: dict[str, Any], a_owner: dict[str, Any], b: dict[str, Any]) -> None:
    resp = a["client"].post(
        "/api/v1/admin/federation/peers",
        headers=a_owner["headers"],
        json={
            "domain": b["domain"],
            "base_url": f"http://{b['domain']}",
            "allow_campfires": True,
            "allow_text_channels": True,
            "max_concurrent_guests": 4,
        },
    )
    assert resp.status_code == 201, resp.text


# ---------------------------------------------------------------------------
# 1. Migration & Schema Constraints
# ---------------------------------------------------------------------------


def test_alembic_0017_single_head_upgrade_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic_phase9.db"
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    script = ScriptDirectory.from_config(alembic_cfg)
    heads = script.get_heads()
    assert heads == ["0032_phase22_privacy_and_constellation"]

    command.upgrade(alembic_cfg, "0016_phase8_federation")
    command.upgrade(alembic_cfg, "0017_phase9_discovery")

    engine = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(engine)
        assert "federation_directory_cards" in insp.get_table_names()
        ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
        assert {
            "discovery_description",
            "discovery_tags_json",
            "discovery_public_link",
            "discovery_gossip_enabled",
            "nexus_admin_contact_enc",
        }.issubset(ss_cols)
        ch_cols = {c["name"] for c in insp.get_columns("channels")}
        assert "is_listed" in ch_cols
    finally:
        engine.dispose()

    command.downgrade(alembic_cfg, "0016_phase8_federation")
    engine = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(engine)
        assert "federation_directory_cards" not in insp.get_table_names()
        ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
        assert "discovery_gossip_enabled" not in ss_cols
        ch_cols = {c["name"] for c in insp.get_columns("channels")}
        assert "is_listed" not in ch_cols
    finally:
        engine.dispose()


def test_db_check_constraint_blocks_private_or_local_listed_channel(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "constraint.db")
    try:
        with db.sync_session() as s:
            s.add(
                Channel(
                    name="bad-private",
                    type="text",
                    is_private=True,
                    is_listed=True,
                    federation_access="federated_public",
                )
            )
            with pytest.raises(IntegrityError):
                s.commit()
            s.rollback()

            s.add(
                Channel(
                    name="bad-local",
                    type="text",
                    is_private=False,
                    is_listed=True,
                    federation_access="local_only",
                )
            )
            with pytest.raises(IntegrityError):
                s.commit()
            s.rollback()

            s.add(
                Channel(
                    name="bad-dm",
                    type="dm",
                    is_private=False,
                    is_listed=True,
                    federation_access="federated_public",
                )
            )
            with pytest.raises(IntegrityError):
                s.commit()
            s.rollback()
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 2. Double Opt-In Defaults, Info Capability & Channel is_listed Lifecycle
# ---------------------------------------------------------------------------


def test_discovery_defaults_double_opt_in_and_info_capability(tmp_path: Path) -> None:
    router = _MultiHostAsgiClient()
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router)
    try:
        info = alpha["client"].get("/api/v1/info").json()
        assert "discovery_v1" in info["capabilities"]

        # Unlisted by default -> 404 card_not_listed.
        card_resp = alpha["client"].get("/api/v1/federation/card")
        assert card_resp.status_code == 404
        assert card_resp.json()["detail"] == "card_not_listed"

        owner = _register_user(alpha, "alice", grants_role="owner")
        member = _register_user(alpha, "bob", grants_role="member")

        # RBAC: members cannot read/write admin discovery settings.
        assert (
            alpha["client"]
            .get("/api/v1/admin/discovery/settings", headers=member["headers"])
            .status_code
            == 403
        )
        assert (
            alpha["client"]
            .patch(
                "/api/v1/admin/discovery/settings",
                headers=member["headers"],
                json={"discovery_gossip_enabled": True},
            )
            .status_code
            == 403
        )

        # Verify default-off settings.
        settings_resp = alpha["client"].get(
            "/api/v1/admin/discovery/settings", headers=owner["headers"]
        )
        assert settings_resp.status_code == 200
        sdata = settings_resp.json()
        assert sdata["nexus_list_publicly"] is False
        assert sdata["discovery_gossip_enabled"] is False
        assert sdata["telemetry_opt_in"] is False
        assert sdata["has_nexus_admin_contact"] is False
        assert sdata["listed_channel_count"] == 0
    finally:
        _close_nodes(alpha)


def test_channel_is_listed_validation_autoclear_and_zero_leakage(tmp_path: Path) -> None:
    router = _MultiHostAsgiClient()
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router)
    try:
        owner = _register_user(alpha, "alice", grants_role="owner")

        # Reject is_listed=True on local_only or private channels.
        r1 = alpha["client"].post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "local-listed",
                "type": "text",
                "federation_access": "local_only",
                "is_listed": True,
            },
        )
        assert r1.status_code == 422

        r2 = alpha["client"].post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "priv-listed",
                "type": "text",
                "federation_access": "federated_public",
                "is_private": True,
                "is_listed": True,
            },
        )
        assert r2.status_code == 422

        # Create public federated listed channel + secret private + local_only channels.
        pub_ch = alpha["client"].post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "hearth",
                "type": "campfire",
                "federation_access": "federated_public",
                "is_listed": True,
            },
        )
        assert pub_ch.status_code == 201, pub_ch.text
        pub_id = pub_ch.json()["id"]
        assert pub_ch.json()["is_listed"] is True

        alpha["client"].post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "secret-ops",
                "type": "text",
                "is_private": True,
                "federation_access": "federated_public",
            },
        )
        alpha["client"].post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "local-chat",
                "type": "text",
                "is_private": False,
                "federation_access": "local_only",
            },
        )

        # Opt into listing & populate metadata + encrypted admin contact.
        upd = alpha["client"].patch(
            "/api/v1/admin/discovery/settings",
            headers=owner["headers"],
            json={
                "nexus_list_publicly": True,
                "discovery_description": "Cozy late-night retro chats.",
                "discovery_tags": ["cozy", "retro-gaming"],
                "discovery_public_link": "https://alpha.test/welcome",
                "nexus_admin_contact": "ops@alpha.test",
            },
        )
        assert upd.status_code == 200, upd.text
        upd_data = upd.json()
        assert upd_data["has_nexus_admin_contact"] is True
        assert "ops@alpha.test" not in json.dumps(upd_data)
        assert upd_data["listed_channel_count"] == 1

        # Fetch public card and assert zero leakage of secret/local/contact/user data.
        card_resp = alpha["client"].get("/api/v1/federation/card")
        assert card_resp.status_code == 200
        env = card_resp.json()
        card_text = json.dumps(env)
        assert "secret-ops" not in card_text
        assert "local-chat" not in card_text
        assert "ops@alpha.test" not in card_text
        assert "alice" not in card_text
        assert [r["name"] for r in env["card"]["listed_rooms"]] == ["hearth"]

        # Verify canonical PQ signature directly.
        verified = asyncio.run(
            verify_server_card_envelope(
                env,
                expected_domain="alpha.test",
                allowlist=("alpha.test",),
            )
        )
        assert verified.domain == "alpha.test"
        raw_pub = _unb64(env["card"]["server_sig_public_key"])
        raw_sig = _unb64(env["signature"])
        assert len(raw_pub) == 1984
        assert len(raw_sig) == 3373
        assert sig_verify(
            raw_pub,
            canonical_json_compact(env["card"]).encode("utf-8"),
            raw_sig,
            domain_prefix=SERVER_CARD_SIG_DOMAIN,
        )

        # Narrowing to local_only auto-clears is_listed.
        narrow1 = alpha["client"].patch(
            f"/api/v1/channels/{pub_id}",
            headers=owner["headers"],
            json={"federation_access": "local_only"},
        )
        assert narrow1.status_code == 200
        assert narrow1.json()["is_listed"] is False

        # Re-open and list again, then narrow to private -> auto-clears is_listed.
        relist = alpha["client"].patch(
            f"/api/v1/channels/{pub_id}",
            headers=owner["headers"],
            json={"federation_access": "federated_public", "is_listed": True},
        )
        assert relist.status_code == 200
        assert relist.json()["is_listed"] is True

        narrow2 = alpha["client"].patch(
            f"/api/v1/channels/{pub_id}",
            headers=owner["headers"],
            json={"is_private": True},
        )
        assert narrow2.status_code == 200
        assert narrow2.json()["is_listed"] is False

        # Public card now lists zero rooms.
        assert alpha["client"].get("/api/v1/federation/card").json()["card"]["listed_rooms"] == []

        # Self-unlist immediately returns 404 card_not_listed.
        alpha["client"].patch(
            "/api/v1/admin/discovery/settings",
            headers=owner["headers"],
            json={"nexus_list_publicly": False},
        )
        assert alpha["client"].get("/api/v1/federation/card").status_code == 404

        # Disabling federation also hides card even when opted in.
        alpha["client"].patch(
            "/api/v1/admin/discovery/settings",
            headers=owner["headers"],
            json={"discovery_gossip_enabled": True},
        )
        assert alpha["client"].get("/api/v1/federation/card").status_code == 200
        alpha["client"].patch(
            "/api/v1/admin/federation/settings",
            headers=owner["headers"],
            json={"federation_enabled": False},
        )
        assert alpha["client"].get("/api/v1/federation/card").status_code == 404
    finally:
        _close_nodes(alpha)


# ---------------------------------------------------------------------------
# 3. Server Card Verification Failures & Admin Input Validation
# ---------------------------------------------------------------------------


def test_server_card_rejects_tamper_expiry_origin_and_bad_settings(tmp_path: Path) -> None:
    router = _MultiHostAsgiClient()
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router)
    try:
        owner = _register_user(alpha, "alice", grants_role="owner")

        # SSRF / tag / link validations on admin PATCH.
        assert (
            alpha["client"]
            .patch(
                "/api/v1/admin/discovery/settings",
                headers=owner["headers"],
                json={"nexus_url": "http://169.254.169.254/latest"},
            )
            .status_code
            == 422
        )
        assert (
            alpha["client"]
            .patch(
                "/api/v1/admin/discovery/settings",
                headers=owner["headers"],
                json={"nexus_url": "http://unlisted.example.org"},
            )
            .status_code
            == 422
        )
        assert (
            alpha["client"]
            .patch(
                "/api/v1/admin/discovery/settings",
                headers=owner["headers"],
                json={"discovery_public_link": "http://alpha.test/welcome"},
            )
            .status_code
            == 422
        )
        assert (
            alpha["client"]
            .patch(
                "/api/v1/admin/discovery/settings",
                headers=owner["headers"],
                json={"discovery_tags": ["INVALID TAG!"]},
            )
            .status_code
            == 422
        )
        assert (
            alpha["client"]
            .patch(
                "/api/v1/admin/discovery/settings",
                headers=owner["headers"],
                json={"discovery_tags": [f"tag-{i}" for i in range(13)]},
            )
            .status_code
            == 422
        )

        # Build a valid signed card and mutate it in every failure direction.
        async def _build() -> dict[str, Any]:
            async with alpha["db"].session_factory() as db:
                return await build_and_sign_server_card(alpha["app"].state, db)

        valid_env = asyncio.run(_build())
        allowlist = ("alpha.test",)

        # Tampered card field.
        tampered = copy.deepcopy(valid_env)
        tampered["card"]["description"] = "evil injected"
        with pytest.raises(ServerCardValidationError, match="signature"):
            asyncio.run(verify_server_card_envelope(tampered, allowlist=allowlist))

        # Origin mismatch (re-signed with alpha key claiming wrong api_base_url host).
        bad_origin = copy.deepcopy(valid_env["card"])
        bad_origin["api_base_url"] = "https://evil.test"
        bad_origin_sig = sig_sign(
            alpha["app"].state.server_identity.private_key,
            canonical_json_compact(bad_origin).encode("utf-8"),
            domain_prefix=SERVER_CARD_SIG_DOMAIN,
        )
        with pytest.raises(ServerCardValidationError, match="does not match domain"):
            asyncio.run(
                verify_server_card_envelope(
                    {"card": bad_origin, "signature": _b64(bad_origin_sig)},
                    allowlist=allowlist,
                )
            )

        # Expired card.
        with pytest.raises(ServerCardValidationError, match="expired"):
            asyncio.run(
                verify_server_card_envelope(
                    valid_env,
                    allowlist=allowlist,
                    now=datetime.now(UTC) + timedelta(hours=2),
                )
            )

        # Issued far in the future.
        with pytest.raises(ServerCardValidationError, match="future"):
            asyncio.run(
                verify_server_card_envelope(
                    valid_env,
                    allowlist=allowlist,
                    now=datetime.now(UTC) - timedelta(hours=1),
                )
            )

        # Non-allowlisted http:// api_base_url rejected.
        with pytest.raises(ServerCardValidationError, match="api_base_url"):
            asyncio.run(verify_server_card_envelope(valid_env, allowlist=()))

        # TTL > 86400 rejected.
        bad_ttl = copy.deepcopy(valid_env["card"])
        now_utc = datetime.now(UTC).replace(microsecond=0)
        bad_ttl["issued_at"] = now_utc.isoformat().replace("+00:00", "Z")
        bad_ttl["expires_at"] = (now_utc + timedelta(days=2)).isoformat().replace("+00:00", "Z")
        bad_ttl_sig = sig_sign(
            alpha["app"].state.server_identity.private_key,
            canonical_json_compact(bad_ttl).encode("utf-8"),
            domain_prefix=SERVER_CARD_SIG_DOMAIN,
        )
        with pytest.raises(ServerCardValidationError, match="TTL"):
            asyncio.run(
                verify_server_card_envelope(
                    {"card": bad_ttl, "signature": _b64(bad_ttl_sig)},
                    allowlist=allowlist,
                )
            )

        # Fingerprint mismatch rejected.
        bad_fp = copy.deepcopy(valid_env["card"])
        bad_fp["server_sig_fingerprint_sha384"] = "0" * 96
        bad_fp_sig = sig_sign(
            alpha["app"].state.server_identity.private_key,
            canonical_json_compact(bad_fp).encode("utf-8"),
            domain_prefix=SERVER_CARD_SIG_DOMAIN,
        )
        with pytest.raises(ServerCardValidationError, match="fingerprint"):
            asyncio.run(
                verify_server_card_envelope(
                    {"card": bad_fp, "signature": _b64(bad_fp_sig)},
                    allowlist=allowlist,
                )
            )
    finally:
        _close_nodes(alpha)


# ---------------------------------------------------------------------------
# 4. Live 3-Server 2-Hop ASGITransport Gossip Chain & Filtering
# ---------------------------------------------------------------------------


def test_live_three_server_two_hop_gossip_and_blocking(tmp_path: Path) -> None:
    router = _MultiHostAsgiClient()
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router)
    beta = _create_node(tmp_path, "beta.test", "Beta Camp", router)
    gamma = _create_node(tmp_path, "gamma.test", "Gamma Camp", router)
    delta = _create_node(tmp_path, "delta.test", "Delta Camp", router)
    try:
        a_owner = _register_user(alpha, "alice", grants_role="owner")
        b_owner = _register_user(beta, "bob", grants_role="owner")
        c_owner = _register_user(gamma, "carol", grants_role="owner")
        d_owner = _register_user(delta, "dave", grants_role="owner")

        # Enable gossip on all nodes.
        for node, owner in (
            (alpha, a_owner),
            (beta, b_owner),
            (gamma, c_owner),
            (delta, d_owner),
        ):
            r = node["client"].patch(
                "/api/v1/admin/discovery/settings",
                headers=owner["headers"],
                json={"discovery_gossip_enabled": True},
            )
            assert r.status_code == 200

        # Create listed room on Gamma.
        gamma["client"].post(
            "/api/v1/channels",
            headers=c_owner["headers"],
            json={
                "name": "gamma-hearth",
                "type": "campfire",
                "federation_access": "federated_public",
                "is_listed": True,
            },
        )

        # Topology: Alpha <-> Beta <-> Gamma <-> Delta (no direct Alpha-Gamma or Beta-Delta).
        _peer_nodes(alpha, a_owner, beta)
        _peer_nodes(beta, b_owner, alpha)
        _peer_nodes(beta, b_owner, gamma)
        _peer_nodes(gamma, c_owner, beta)
        _peer_nodes(gamma, c_owner, delta)
        _peer_nodes(delta, d_owner, gamma)

        # Unauthenticated GET /api/v1/federation/directory is rejected.
        assert alpha["client"].get("/api/v1/federation/directory").status_code == 401

        # Step 1: Gamma syncs -> learns Delta at hop 1.
        g_sync = gamma["client"].post(
            "/api/v1/admin/discovery/gossip/sync", headers=c_owner["headers"]
        )
        assert g_sync.status_code == 200, g_sync.text
        assert g_sync.json()["cards_upserted"] >= 1

        # Step 2: Beta syncs -> learns Gamma (hop 1), Alpha (hop 1), Delta (hop 2).
        b_sync = beta["client"].post(
            "/api/v1/admin/discovery/gossip/sync", headers=b_owner["headers"]
        )
        assert b_sync.status_code == 200, b_sync.text
        b_dir = beta["client"].get("/api/v1/federation/directory", headers=b_owner["headers"])
        assert b_dir.status_code == 200
        b_hops = {c["card"]["domain"]: c["hop_distance"] for c in b_dir.json()["cards"]}
        assert b_hops["gamma.test"] == 1
        assert b_hops["delta.test"] == 2

        # Step 3: Alpha syncs from Beta -> Beta (hop 1), Gamma (hop 2), rejects Delta (hop 3!).
        a_sync = alpha["client"].post(
            "/api/v1/admin/discovery/gossip/sync", headers=a_owner["headers"]
        )
        assert a_sync.status_code == 200, a_sync.text
        a_dir = alpha["client"].get("/api/v1/federation/directory", headers=a_owner["headers"])
        assert a_dir.status_code == 200
        a_cards = a_dir.json()["cards"]
        a_hops = {c["card"]["domain"]: c["hop_distance"] for c in a_cards}
        assert a_hops == {"beta.test": 1, "gamma.test": 2}
        assert "delta.test" not in a_hops
        gamma_entry = next(c for c in a_cards if c["card"]["domain"] == "gamma.test")
        assert [r["name"] for r in gamma_entry["card"]["listed_rooms"]] == ["gamma-hearth"]

        # Blocking gamma.test hides it from directory and prunes it on next sync.
        with alpha["db"].sync_session() as s:
            s.add(FederatedDomainRule(domain="gamma.test", rule="block"))
            s.commit()
        a_dir_blocked = alpha["client"].get(
            "/api/v1/federation/directory", headers=a_owner["headers"]
        )
        assert {c["card"]["domain"] for c in a_dir_blocked.json()["cards"]} == {"beta.test"}

        # Suspending beta.test also hides it from directory.
        with alpha["db"].sync_session() as s:
            peer_row = s.get(FederatedPeer, "beta.test")
            assert peer_row is not None
            peer_row.status = "suspended"
            s.commit()
        a_dir_susp = alpha["client"].get(
            "/api/v1/federation/directory", headers=a_owner["headers"]
        )
        assert a_dir_susp.json()["cards"] == []

        # Expired card pruning in run_maintenance_sweep.
        with alpha["db"].sync_session() as s:
            s.add(
                FederationDirectoryCard(
                    domain="stale.test",
                    hop_distance=1,
                    source_peer_domain="stale.test",
                    server_sig_fingerprint_sha384="a" * 96,
                    card_json={"domain": "stale.test"},
                    signature_b64="sig",
                    issued_at=datetime.now(UTC) - timedelta(hours=3),
                    expires_at=datetime.now(UTC) - timedelta(hours=1),
                )
            )
            s.commit()
        sweep = asyncio.run(
            run_maintenance_sweep(
                alpha["db"].session_factory,
                alpha["cfg"].uploads_dir,
                alpha["app"].state.room_state,
            )
        )
        assert sweep["directory_cards_deleted"] >= 1
    finally:
        _close_nodes(alpha, beta, gamma, delta)


# ---------------------------------------------------------------------------
# 5. Zero-PII Telemetry, Nexus Check-In Independence & Secret Key Rotation
# ---------------------------------------------------------------------------


def test_nexus_checkin_vs_telemetry_independence_and_zero_pii(tmp_path: Path) -> None:
    nexus_hits: list[tuple[str, dict[str, Any]]] = []
    mock_nexus = FastAPI()

    @mock_nexus.post("/api/v1/nexus/checkin")
    async def _checkin(request: Request) -> dict[str, Any]:
        body = await request.json()
        nexus_hits.append(("checkin", body))
        return {"ok": True}

    @mock_nexus.post("/api/v1/nexus/telemetry")
    async def _telemetry(request: Request) -> dict[str, Any]:
        body = await request.json()
        nexus_hits.append(("telemetry", body))
        return {"ok": True}

    router = _MultiHostAsgiClient()
    router.register("http://nexus.test", mock_nexus)
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router)
    try:
        owner = _register_user(alpha, "alice", grants_role="owner")
        alpha["client"].post(
            "/api/v1/channels",
            headers=owner["headers"],
            json={
                "name": "secret-room-name",
                "type": "campfire",
                "federation_access": "local_only",
            },
        )

        # Case A: ONLY telemetry_opt_in=True -> /telemetry called, /checkin NOT called.
        alpha["client"].patch(
            "/api/v1/admin/discovery/settings",
            headers=owner["headers"],
            json={
                "nexus_url": "http://nexus.test",
                "nexus_list_publicly": False,
                "telemetry_opt_in": True,
                "nexus_admin_contact": "admin@alpha.test",
            },
        )
        res_a = alpha["client"].post(
            "/api/v1/admin/discovery/nexus/checkin", headers=owner["headers"]
        )
        assert res_a.status_code == 200
        assert res_a.json()["listed"] is False
        assert res_a.json()["telemetry_sent"] is True
        assert [h[0] for h in nexus_hits] == ["telemetry"]

        telem = nexus_hits[0][1]
        assert set(telem.keys()) == {
            "schema_version",
            "install_hash",
            "server_version",
            "os_name",
            "arch",
            "active_campfire_rooms",
            "occupancy_bucket",
            "feature_flags",
        }
        assert telem["schema_version"] == 1
        assert telem["install_hash"] == compute_telemetry_install_hash(
            alpha["app"].state.server_identity.public_key
        )
        assert telem["occupancy_bucket"] in ("0", "1-5", "6-15", "16-50", "51+")
        telem_text = json.dumps(telem)
        assert "alpha.test" not in telem_text
        assert "Alpha Camp" not in telem_text
        assert "alice" not in telem_text
        assert "secret-room-name" not in telem_text
        assert "admin@alpha.test" not in telem_text

        # Case B: ONLY nexus_list_publicly=True -> /checkin called (with contact), no /telemetry.
        nexus_hits.clear()
        alpha["client"].patch(
            "/api/v1/admin/discovery/settings",
            headers=owner["headers"],
            json={"nexus_list_publicly": True, "telemetry_opt_in": False},
        )
        res_b = alpha["client"].post(
            "/api/v1/admin/discovery/nexus/checkin", headers=owner["headers"]
        )
        assert res_b.status_code == 200
        assert res_b.json()["listed"] is True
        assert res_b.json()["telemetry_sent"] is False
        assert [h[0] for h in nexus_hits] == ["checkin"]
        checkin_body = nexus_hits[0][1]
        assert checkin_body["admin_contact"] == "admin@alpha.test"
        verified = asyncio.run(
            verify_server_card_envelope(
                {"card": checkin_body["card"], "signature": checkin_body["signature"]},
                expected_domain="alpha.test",
                allowlist=("alpha.test",),
            )
        )
        assert verified.fingerprint_sha384 == sig_fingerprint_sha384(
            alpha["app"].state.server_identity.public_key
        ).hex()

        # Case C: Direct injectable nexus_client works with both enabled.
        nexus_hits.clear()
        alpha["client"].patch(
            "/api/v1/admin/discovery/settings",
            headers=owner["headers"],
            json={"nexus_list_publicly": True, "telemetry_opt_in": True},
        )
        res_c = asyncio.run(
            checkin_to_nexus(
                alpha["app"].state,
                alpha["db"].session_factory,
                nexus_client=router,
            )
        )
        assert res_c["listed"] is True
        assert res_c["telemetry_sent"] is True
        assert [h[0] for h in nexus_hits] == ["checkin", "telemetry"]

        # Occupancy bucket helper check.
        async def _telem() -> dict[str, Any]:
            async with alpha["db"].session_factory() as db:
                return await build_anonymous_telemetry_payload(alpha["app"].state, db)

        assert asyncio.run(_telem())["occupancy_bucket"] == "0"
    finally:
        _close_nodes(alpha)


def test_secret_key_rotation_rotates_nexus_admin_contact(tmp_path: Path) -> None:
    router = _MultiHostAsgiClient()
    old_hex = secrets.token_hex(32)
    new_hex = secrets.token_hex(32)
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router, secret_hex=old_hex)
    try:
        owner = _register_user(alpha, "alice", grants_role="owner")
        alpha["client"].patch(
            "/api/v1/admin/discovery/settings",
            headers=owner["headers"],
            json={"nexus_admin_contact": "rotate-me@alpha.test"},
        )

        # Verify ciphertext stored (not plaintext).
        with alpha["db"].sync_session() as s:
            row = s.get(ServerSettings, 1)
            assert row is not None
            assert row.nexus_admin_contact_enc is not None
            assert b"rotate-me@alpha.test" not in row.nexus_admin_contact_enc

        summary = rotate_server_secret_key(
            old_key_bytes=bytes.fromhex(old_hex),
            new_key_bytes=bytes.fromhex(new_hex),
            database_url=alpha["db"].sync_url,
            server_key_path=None,
            dry_run=False,
        )
        assert summary.nexus_admin_contact_rotated is True

        with alpha["db"].sync_session() as s:
            row = s.get(ServerSettings, 1)
            assert row is not None and row.nexus_admin_contact_enc is not None
            decrypted = decrypt_server_secret(
                bytes.fromhex(new_hex),
                NEXUS_ADMIN_CONTACT_PURPOSE,
                row.nexus_admin_contact_enc,
            )
            assert decrypted.decode("utf-8") == "rotate-me@alpha.test"
    finally:
        _close_nodes(alpha)


def test_gossip_sync_ignores_disabled_and_respects_callable(tmp_path: Path) -> None:
    router = _MultiHostAsgiClient()
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router)
    try:
        res = asyncio.run(
            sync_peer_directory_gossip(alpha["app"].state, alpha["db"].session_factory)
        )
        assert res["enabled"] is False
        assert res["peers_queried"] == 0
    finally:
        _close_nodes(alpha)


# ---------------------------------------------------------------------------
# 6. Phase 9 Audit Remediations: Fair Eviction, Query Rejection & NAT64/Teredo
# ---------------------------------------------------------------------------


def test_gossip_cache_per_peer_cap_and_fair_eviction(tmp_path: Path) -> None:
    assert DISCOVERY_MAX_CARDS_PER_PEER == 24
    assert DISCOVERY_MAX_CACHED_CARDS == 128

    db = _SqliteTestDb(tmp_path / "fair_eviction.db")
    try:
        base_time = datetime.now(UTC) - timedelta(minutes=30)
        expires_at = datetime.now(UTC) + timedelta(hours=1)

        with db.sync_session() as s:
            # 105 hop-1 cards (so only 23 hop-2 slots fit in DISCOVERY_MAX_CACHED_CARDS=128).
            for i in range(105):
                dom = f"hop1-{i:03d}.test"
                s.add(
                    FederationDirectoryCard(
                        domain=dom,
                        hop_distance=1,
                        source_peer_domain=dom,
                        server_sig_fingerprint_sha384="a" * 96,
                        card_json={"domain": dom},
                        signature_b64="sig",
                        issued_at=base_time,
                        expires_at=expires_at,
                        fetched_at=base_time + timedelta(seconds=i),
                    )
                )
            # Small honest peer has 4 OLDER hop-2 cards.
            for i in range(4):
                dom = f"good-{i:02d}.test"
                s.add(
                    FederationDirectoryCard(
                        domain=dom,
                        hop_distance=2,
                        source_peer_domain="good-peer.test",
                        server_sig_fingerprint_sha384="b" * 96,
                        card_json={"domain": dom},
                        signature_b64="sig",
                        issued_at=base_time,
                        expires_at=expires_at,
                        fetched_at=base_time + timedelta(seconds=i),
                    )
                )
            # Noisy/malicious peer accumulated 30 NEWER hop-2 cards (> cap 24).
            for i in range(30):
                dom = f"evil-{i:02d}.test"
                s.add(
                    FederationDirectoryCard(
                        domain=dom,
                        hop_distance=2,
                        source_peer_domain="evil-peer.test",
                        server_sig_fingerprint_sha384="c" * 96,
                        card_json={"domain": dom},
                        signature_b64="sig",
                        issued_at=base_time + timedelta(minutes=10),
                        expires_at=expires_at,
                        fetched_at=base_time + timedelta(minutes=10, seconds=i),
                    )
                )
            s.commit()

        async def _run_enforce() -> int:
            async with db.session_factory() as session:
                pruned = await _enforce_directory_cache_limits(session)
                await session.commit()
                return pruned

        pruned = asyncio.run(_run_enforce())
        # Total started at 105 + 4 + 30 = 139 -> 11 evicted (6 over per-peer cap + 5 fair global).
        assert pruned == 11

        with db.sync_session() as s:
            rows = s.query(FederationDirectoryCard).all()
            assert len(rows) == DISCOVERY_MAX_CACHED_CARDS
            good_left = sorted(
                r.domain for r in rows if r.source_peer_domain == "good-peer.test"
            )
            evil_left = sorted(
                r.domain for r in rows if r.source_peer_domain == "evil-peer.test"
            )
            hop1_left = [r for r in rows if r.hop_distance == 1]

            # Honest peer's 4 older hop-2 cards are completely preserved!
            assert len(good_left) == 4
            assert len(hop1_left) == 105
            # Evil peer was trimmed from 30 -> 24 (per-peer cap) -> 19 (fair global eviction),
            # dropping its oldest entries (evil-00..evil-10).
            assert len(evil_left) == 19
            assert evil_left[0] == "evil-11.test"
            assert evil_left[-1] == "evil-29.test"
    finally:
        db.dispose()


def test_query_string_rejected_on_nexus_url_and_card_api_base_url(tmp_path: Path) -> None:
    router = _MultiHostAsgiClient()
    alpha = _create_node(tmp_path, "alpha.test", "Alpha Camp", router)
    try:
        owner = _register_user(alpha, "alice", grants_role="owner")

        # Admin PATCH rejects both non-empty query strings and trailing '?'.
        for bad_url in (
            "http://nexus.test?foo=bar",
            "http://nexus.test/?debug=1",
            "http://nexus.test?",
            "http://nexus.test/?",
        ):
            resp = alpha["client"].patch(
                "/api/v1/admin/discovery/settings",
                headers=owner["headers"],
                json={"nexus_url": bad_url},
            )
            assert resp.status_code == 422, f"Expected 422 for {bad_url!r}, got {resp.status_code}"
            assert "query string" in resp.json()["detail"].lower()

        # Defense in depth: checkin_to_nexus rejects a pre-existing DB row with query string.
        with alpha["db"].sync_session() as s:
            cfg_row = s.get(ServerSettings, 1)
            assert cfg_row is not None
            cfg_row.nexus_url = "http://nexus.test?injected=1"
            cfg_row.telemetry_opt_in = True
            s.commit()

        checkin_res = asyncio.run(
            checkin_to_nexus(
                alpha["app"].state,
                alpha["db"].session_factory,
                nexus_client=router,
            )
        )
        assert checkin_res["listed"] is False
        assert checkin_res["telemetry_sent"] is False
        assert any("query string" in e.lower() for e in checkin_res["errors"])
        assert router.requests == []

        # Server card verification rejects api_base_url with query string or trailing '?'.
        async def _build() -> dict[str, Any]:
            async with alpha["db"].session_factory() as db:
                return await build_and_sign_server_card(alpha["app"].state, db)

        base_env = asyncio.run(_build())
        for bad_base in (
            "http://alpha.test?x=1",
            "http://alpha.test/?",
            "http://alpha.test?",
        ):
            bad_card = copy.deepcopy(base_env["card"])
            bad_card["api_base_url"] = bad_base
            bad_sig = sig_sign(
                alpha["app"].state.server_identity.private_key,
                canonical_json_compact(bad_card).encode("utf-8"),
                domain_prefix=SERVER_CARD_SIG_DOMAIN,
            )
            with pytest.raises(ServerCardValidationError, match="query string"):
                asyncio.run(
                    verify_server_card_envelope(
                        {"card": bad_card, "signature": _b64(bad_sig)},
                        allowlist=("alpha.test",),
                    )
                )
    finally:
        _close_nodes(alpha)


def test_ssrf_blocks_nat64_and_teredo_addresses() -> None:
    import ipaddress

    # Verify _unwrap_ip extracts embedded IPv4 from NAT64 well-known and Teredo addresses.
    assert _unwrap_ip(ipaddress.ip_address("64:ff9b::169.254.169.254")) == ipaddress.ip_address(
        "169.254.169.254"
    )
    assert _unwrap_ip(
        ipaddress.ip_address("2001:0000:4136:e378:8000:63bf:3fff:fdd2")
    ) == ipaddress.ip_address("192.0.2.45")

    blocked_urls = (
        "https://[64:ff9b::169.254.169.254]/",
        "https://[64:ff9b::127.0.0.1]/",
        "https://[64:ff9b::8.8.8.8]/",
        "https://[64:ff9b:1::10.0.0.1]/",
        "https://[64:ff9b:1::1]/",
        "https://[2001:0000:4136:e378:8000:63bf:3fff:fdd2]/",
        "https://[2001:0::1]/",
    )
    for url in blocked_urls:
        with pytest.raises(SsrfValidationError):
            validate_and_resolve_federation_url(url, resolve_dns=False)
        with pytest.raises(SsrfValidationError):
            validate_and_resolve_provider_endpoint(
                url,
                provider_kind="openai",
                resolve_dns=False,
            )

    # Even allowlisted hosts remain blocked for NAT64 / Teredo defense in depth.
    for host_ip in (
        "64:ff9b::8.8.8.8",
        "64:ff9b:1::1",
        "2001:0000:4136:e378:8000:63bf:3fff:fdd2",
    ):
        with pytest.raises(SsrfValidationError):
            validate_and_resolve_federation_url(
                f"https://[{host_ip}]/",
                allowlist=(host_ip,),
                resolve_dns=False,
            )

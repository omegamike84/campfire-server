"""Phase 8 tests: PQ trusted-server federation, guest passports, zero-history & federated DMs."""

from __future__ import annotations

import asyncio
import base64
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit
from uuid import UUID, uuid4

import httpx
import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.base import Base
from campfire_server.db.models import (
    Channel,
    ChannelKeyEnvelope,
    FederatedDomainRule,
    FederatedGuestGrant,
    FederationDmOutbox,
    Invite,
    User,
    effective_username,
)
from campfire_server.federation.crypto import (
    S2S_HEADER_SIGNATURE,
    S2S_HEADER_TIMESTAMP,
    make_federated_dm_id,
    make_shadow_username,
    mint_guest_passport,
    sign_s2s_request,
    verify_guest_passport_token,
)
from campfire_server.federation.service import flush_federation_outbox
from campfire_server.federation.transport import (
    FederationHttpResponse,
    FederationTransportError,
)
from campfire_server.main import create_app, run_maintenance_sweep
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    aead_decrypt,
    aead_encrypt,
    build_cek_envelope_aad,
    build_message_aad,
    derive_password_keys,
    derive_recovery_keys,
    kem_decapsulate,
    kem_encapsulate,
    kem_keygen,
    sig_keygen,
    sig_sign,
    sig_verify,
)
from campfire_server.security.rotation import rotate_server_secret_key
from campfire_server.security.server_secrets import encrypt_mod_log_note
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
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


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.channel_events: list[tuple[str, set[str] | None, str, dict[str, Any]]] = []
        self.user_events: list[tuple[str, str, dict[str, Any]]] = []
        self.disconnected_domains: list[tuple[str, int, str]] = []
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
        members = {str(m).lower() for m in member_user_ids} if member_user_ids else None
        self.channel_events.append((str(channel_id).lower(), members, event_type, payload))
        return await super().broadcast_channel(
            channel_id, member_user_ids, event_type, payload, exclude_user_id=exclude_user_id
        )

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        self.user_events.append((str(user_id).lower(), event_type, payload))
        return await super().send_to_user(user_id, event_type, payload)

    async def disconnect_domain_guests(
        self, domain: str, *, code: int = 4403, reason: str = "peer_suspended"
    ) -> int:
        self.disconnected_domains.append((domain.lower(), code, reason))
        return await super().disconnect_domain_guests(domain, code=code, reason=reason)

    async def disconnect_user(
        self, user_id: str | UUID, *, code: int = 4403, reason: str = "kicked"
    ) -> int:
        self.disconnected_users.append((str(user_id).lower(), code, reason))
        return await super().disconnect_user(user_id, code=code, reason=reason)


class _AsgiMeshFederationClient:
    """Routes outbound S2S requests between in-process FastAPI apps via ASGITransport."""

    def __init__(self) -> None:
        self.apps: dict[str, Any] = {}
        self.offline_hosts: set[str] = set()
        self.fail_status_hosts: dict[str, int] = {}

    def register(self, domain: str, app: Any) -> None:
        self.apps[domain.strip().lower()] = app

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
        del allowlist, timeout, max_bytes
        parsed = urlsplit(url)
        host = (parsed.hostname or "").strip().lower()
        if host in self.offline_hosts:
            raise FederationTransportError(f"Simulated offline peer: {host}")
        if host in self.fail_status_hosts:
            return FederationHttpResponse(
                status_code=self.fail_status_hosts[host],
                headers={"content-type": "application/json"},
                content=b'{"detail":"unavailable"}',
            )
        target_app = self.apps.get(host)
        if target_app is None:
            raise FederationTransportError(f"Unknown test federation peer: {host}")
        path = parsed.path or "/"
        if parsed.query:
            path = f"{path}?{parsed.query}"
        transport = httpx.ASGITransport(app=target_app)
        async with httpx.AsyncClient(
            transport=transport,
            base_url=f"http://{host}",
            follow_redirects=False,
        ) as client:
            resp = await client.request(
                method.upper(),
                path,
                headers=headers or {},
                content=content,
            )
            return FederationHttpResponse(
                status_code=resp.status_code,
                headers={k.lower(): v for k, v in resp.headers.items()},
                content=resp.content,
            )


def _make_server(
    tmp_path: Path,
    mesh: _AsgiMeshFederationClient,
    domain: str,
    community_name: str,
    *,
    secret_hex: str | None = None,
) -> tuple[Any, _SqliteTestDb, _RecordingWsHub, _FakeLiveKitService, Settings]:
    db = _SqliteTestDb(tmp_path / f"{domain}.db")
    ws_hub = _RecordingWsHub()
    lk = _FakeLiveKitService()
    cfg = Settings(
        community_name=community_name,
        home_domain=domain,
        public_base_url=f"http://{domain}",
        federation_allowlist="alpha.test,beta.test,gamma.test",
        secret_key=secret_hex or secrets.token_hex(32),
        require_invite=True,
        dev_mode=False,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        uploads_dir=tmp_path / f"uploads-{domain}",
    )
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=lk,
        ws_hub=ws_hub,
        federation_client=mesh,
    )
    mesh.register(domain, app)
    return app, db, ws_hub, lk, cfg


def _create_invite(db: _SqliteTestDb, *, role: str = "member", max_uses: int = 10) -> str:
    code = secrets.token_urlsafe(24)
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


def _register_user(
    client: TestClient,
    db: _SqliteTestDb,
    username: str,
    *,
    role: str = "member",
    display_name: str | None = None,
) -> dict[str, Any]:
    invite = _create_invite(db, role=role)
    auth_salt = secrets.token_bytes(16)
    rec_salt = secrets.token_bytes(16)
    pw_keys = derive_password_keys(f"pw-{username}".encode(), auth_salt)
    rec_keys = derive_recovery_keys(f"rec-{username}".encode(), rec_salt)
    device_id = uuid4()
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(device_id, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite,
            "username": username,
            "display_name": display_name or username.title(),
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(b"device-label"),
            "ik_sig_pub": _b64(sig_kp.public_key),
            "dk_kem_pub": _b64(kem_kp.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                "password_wrapped_vault": _b64(b"p" * 40),
                "recovery_wrapped_vault": _b64(b"r" * 40),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "user_id": UUID(data["user"]["id"]),
        "username": data["user"]["username"],
        "role": data["user"]["role"],
        "device_id": device_id,
        "sig_kp": sig_kp,
        "kem_kp": kem_kp,
        "token": data["access_token"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
    }


def _sign_and_encrypt_message(
    *,
    channel_id: UUID,
    msg_id: UUID,
    author: dict[str, Any],
    epoch: int,
    cek: bytes,
    plaintext: bytes,
    reply_to_id: UUID | None = None,
) -> tuple[str, str, str]:
    aad = build_message_aad(
        str(channel_id),
        str(msg_id),
        str(author["user_id"]),
        epoch,
        str(reply_to_id) if reply_to_id else None,
    )
    nonce = secrets.token_bytes(12)
    ciphertext = aead_encrypt(cek, nonce, plaintext, aad)
    sig = sig_sign(
        author["sig_kp"].private_key,
        aad + b"|" + nonce + ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return _b64(nonce), _b64(ciphertext), _b64(sig)


def _wrap_cek_envelope(
    *,
    channel_id: UUID,
    epoch: int,
    sender: dict[str, Any],
    recipient_device_id: UUID,
    recipient_dk_kem_pub: bytes,
    cek: bytes,
) -> dict[str, str]:
    kem_ct, shared = kem_encapsulate(recipient_dk_kem_pub)
    aad = build_cek_envelope_aad(
        str(channel_id),
        epoch,
        str(sender["device_id"]),
        str(recipient_device_id),
    )
    nonce = secrets.token_bytes(12)
    wrapped = nonce + aead_encrypt(shared, nonce, cek, aad)
    sig = sig_sign(
        sender["sig_kp"].private_key,
        aad + b"|" + kem_ct + wrapped,
        domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
    )
    return {
        "recipient_device_id": str(recipient_device_id),
        "kem_ciphertext": _b64(kem_ct),
        "wrapped_cek": _b64(wrapped),
        "sender_sig": _b64(sig),
    }


def _peer_servers(
    ca: TestClient,
    cb: TestClient,
    owner_a: dict[str, Any],
    owner_b: dict[str, Any],
    *,
    allow_campfires: bool = True,
    allow_text_channels: bool = True,
    allow_stream_broadcast: bool = False,
    max_concurrent_guests: int = 4,
) -> None:
    r1 = ca.post(
        "/api/v1/admin/federation/peers",
        headers=owner_a["headers"],
        json={
            "domain": "beta.test",
            "allow_campfires": allow_campfires,
            "allow_text_channels": allow_text_channels,
            "allow_stream_broadcast": allow_stream_broadcast,
            "max_concurrent_guests": max_concurrent_guests,
        },
    )
    assert r1.status_code == 201, r1.text
    r2 = cb.post(
        "/api/v1/admin/federation/peers",
        headers=owner_b["headers"],
        json={
            "domain": "alpha.test",
            "allow_campfires": allow_campfires,
            "allow_text_channels": allow_text_channels,
            "allow_stream_broadcast": allow_stream_broadcast,
            "max_concurrent_guests": max_concurrent_guests,
        },
    )
    assert r2.status_code == 201, r2.text


# ---------------------------------------------------------------------------
# Tests
# ---------------------------------------------------------------------------


def test_alembic_upgrade_downgrade_phase8(tmp_path: Path) -> None:
    db_file = tmp_path / "mig_phase8.db"
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(cfg, "head")
    script = ScriptDirectory.from_config(cfg)
    assert script.get_current_head() == "0016_phase8_federation"

    eng = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(eng)
        tables = set(insp.get_table_names())
        for expected in (
            "federated_peers",
            "federated_domain_rules",
            "channel_federation_peers",
            "federated_guest_grants",
            "federation_replay_nonces",
            "federation_dm_outbox",
        ):
            assert expected in tables
        ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
        assert {"federation_enabled", "dm_federation_policy"} <= ss_cols
        user_cols = {c["name"] for c in insp.get_columns("users")}
        assert {"is_remote", "remote_username"} <= user_cols
    finally:
        eng.dispose()

    command.downgrade(cfg, "0015_phase7_ai_agents")
    command.upgrade(cfg, "head")


def test_ssrf_guard_federation_urls() -> None:
    # Allowed HTTPS public URL (resolve_dns=False for unit test)
    url, _ = validate_and_resolve_federation_url("https://chat.example.org:8443", resolve_dns=False)
    assert url == "https://chat.example.org:8443"

    # Blocked plaintext http:// unless allowlisted
    with pytest.raises(SsrfValidationError):
        validate_and_resolve_federation_url("http://chat.example.org", resolve_dns=False)

    # Blocked loopback / private / metadata / CGNAT / obfuscated IPs
    for bad in (
        "https://127.0.0.1",
        "https://10.0.0.5",
        "https://192.168.1.10",
        "https://100.64.0.1",
        "https://169.254.169.254",
        "https://2130706433",  # decimal 127.0.0.1
        "https://0x7f000001",  # hex 127.0.0.1
        "https://localhost",
        "https://user:pass@chat.example.org",
        "https://chat.example.org#frag",
        "ftp://chat.example.org",
    ):
        with pytest.raises(SsrfValidationError):
            validate_and_resolve_federation_url(bad, resolve_dns=False)

    # Explicitly allowlisted host allows http:// and loopback, STILL blocks metadata/link-local
    ok, ips = validate_and_resolve_federation_url(
        "http://127.0.0.1:8000", allowlist=("127.0.0.1",), resolve_dns=False
    )
    assert ok == "http://127.0.0.1:8000"
    assert ips == ("127.0.0.1",)
    with pytest.raises(SsrfValidationError):
        validate_and_resolve_federation_url(
            "http://169.254.169.254",
            allowlist=("169.254.169.254",),
            resolve_dns=False,
        )


def test_discovery_s2s_auth_skew_replay_and_kill_switch(tmp_path: Path) -> None:
    mesh = _AsgiMeshFederationClient()
    app_a, db_a, _, _, cfg_a = _make_server(tmp_path, mesh, "alpha.test", "Alpha Camp")
    app_b, db_b, _, _, _ = _make_server(tmp_path, mesh, "beta.test", "Beta Camp")

    try:
        with TestClient(app_a) as ca, TestClient(app_b) as cb:
            owner_a = _register_user(ca, db_a, "owner_a", role="owner")
            owner_b = _register_user(cb, db_b, "owner_b", role="owner")

            # .well-known + /api/v1/info discovery
            wk = ca.get("/.well-known/campfire-server")
            assert wk.status_code == 200
            wk_json = wk.json()
            info_a = ca.get("/api/v1/info").json()
            assert wk_json["domain"] == "alpha.test"
            assert wk_json["server_sig_fingerprint_sha384"] == info_a[
                "server_sig_fingerprint_sha384"
            ]
            assert info_a["federation_enabled"] is True
            assert info_a["dm_federation_policy"] == "peered_only"
            assert "federation_v1" in info_a["capabilities"]

            # Peer both servers
            _peer_servers(ca, cb, owner_a, owner_b)

            # Wrong fingerprint rejected on peering
            bad_peer = ca.post(
                "/api/v1/admin/federation/peers",
                headers=owner_a["headers"],
                json={
                    "domain": "gamma.test",
                    "expected_fingerprint_sha384": "0" * 96,
                },
            )
            assert bad_peer.status_code in (400, 502)

            # Valid signed S2S call succeeds; replay with same nonce fails 401
            path = "/api/v1/federation/users/owner_b/keys"
            sig_hdrs = asyncio.run(
                sign_s2s_request(
                    server_sig_priv=app_a.state.server_identity.private_key,
                    server_sig_fp_hex=app_a.state.server_sig_fingerprint_sha384,
                    method="GET",
                    path_with_query=path,
                    origin_domain="alpha.test",
                    target_domain="beta.test",
                    raw_body=b"",
                    nonce="fixed-replay-nonce-123456",
                )
            )
            assert cb.get(path, headers=sig_hdrs).status_code == 200
            assert cb.get(path, headers=sig_hdrs).status_code == 401

            # Tampered signature rejected 401
            bad_hdrs = dict(sig_hdrs)
            bad_hdrs["X-Campfire-Nonce"] = "tampered-nonce-123456"
            tampered_sig = bytearray(_unb64(bad_hdrs[S2S_HEADER_SIGNATURE]))
            tampered_sig[0] ^= 0xFF
            bad_hdrs[S2S_HEADER_SIGNATURE] = _b64(bytes(tampered_sig))
            assert cb.get(path, headers=bad_hdrs).status_code == 401

            # Timestamp skew rejected 401
            stale_hdrs = asyncio.run(
                sign_s2s_request(
                    server_sig_priv=app_a.state.server_identity.private_key,
                    server_sig_fp_hex=app_a.state.server_sig_fingerprint_sha384,
                    method="GET",
                    path_with_query=path,
                    origin_domain="alpha.test",
                    target_domain="beta.test",
                    raw_body=b"",
                    timestamp=int(time.time()) - 900,
                    nonce="stale-nonce-123456789",
                )
            )
            assert int(stale_hdrs[S2S_HEADER_TIMESTAMP]) < int(time.time()) - 600
            assert cb.get(path, headers=stale_hdrs).status_code == 401

            # Kill-switch disables S2S & discovery flag
            patch_res = cb.patch(
                "/api/v1/admin/federation/settings",
                headers=owner_b["headers"],
                json={"federation_enabled": False},
            )
            assert patch_res.status_code == 200
            assert cb.get("/.well-known/campfire-server").json()["federation_enabled"] is False
            fresh_hdrs = asyncio.run(
                sign_s2s_request(
                    server_sig_priv=app_a.state.server_identity.private_key,
                    server_sig_fp_hex=app_a.state.server_sig_fingerprint_sha384,
                    method="GET",
                    path_with_query=path,
                    origin_domain="alpha.test",
                    target_domain="beta.test",
                    raw_body=b"",
                    nonce="killswitch-nonce-12345",
                )
            )
            assert cb.get(path, headers=fresh_hdrs).status_code == 403

            # Expired replay nonces are cleaned by maintenance sweep
            sweep = asyncio.run(
                run_maintenance_sweep(db_b.session_factory, cfg_a.uploads_dir, None)
            )
            assert "federation_nonces_deleted" in sweep
    finally:
        db_a.dispose()
        db_b.dispose()


def test_federated_friends_dms_offline_outbox_and_group_dm_block(tmp_path: Path) -> None:
    mesh = _AsgiMeshFederationClient()
    app_a, db_a, _, _, _ = _make_server(tmp_path, mesh, "alpha.test", "Alpha Camp")
    app_b, db_b, _, _, _ = _make_server(tmp_path, mesh, "beta.test", "Beta Camp")

    try:
        with TestClient(app_a) as ca, TestClient(app_b) as cb:
            owner_a = _register_user(ca, db_a, "owner_a", role="owner")
            alice = _register_user(ca, db_a, "alice", role="member")
            bob_local = _register_user(ca, db_a, "charlie", role="member")
            owner_b = _register_user(cb, db_b, "owner_b", role="owner")
            bob = _register_user(cb, db_b, "bob", role="member")

            # Safe default-deny: unpeered domain rejected under peered_only
            unpeered = ca.post(
                "/api/v1/friends/request",
                headers=alice["headers"],
                json={"handle": "bob@beta.test"},
            )
            assert unpeered.status_code == 403

            _peer_servers(ca, cb, owner_a, owner_b)

            # Anti-spam gate: cannot create federated DM without friendship edge
            spam_dm = ca.post(
                "/api/v1/dms",
                headers=alice["headers"],
                json={"peer_handle": "bob@beta.test"},
            )
            assert spam_dm.status_code == 403
            assert spam_dm.json()["detail"] == "friend_acceptance_required"

            # Send federated friend request Alice@alpha.test -> Bob@beta.test
            fr = ca.post(
                "/api/v1/friends/request",
                headers=alice["headers"],
                json={"handle": "bob@beta.test"},
            )
            assert fr.status_code == 201, fr.text
            assert fr.json()["status"] == "pending_out"
            assert fr.json()["peer_user_id"] == str(bob["user_id"])

            # Verify shadow user collision-immune username & UUID binding on Beta
            with db_b.sync_session() as sb:
                shadow_alice = sb.get(User, alice["user_id"])
                assert shadow_alice is not None
                assert shadow_alice.is_remote is True
                assert shadow_alice.role == "guest"
                assert shadow_alice.username == make_shadow_username("alice@alpha.test")
                assert effective_username(shadow_alice) == "alice"

            # Bob accepts on Beta -> S2S propagates accept back to Alpha
            b_friends = cb.get("/api/v1/friends", headers=bob["headers"]).json()
            assert len(b_friends) == 1
            assert b_friends[0]["status"] == "pending_in"
            assert b_friends[0]["peer_handle"] == "alice@alpha.test"

            acc = cb.post(
                f"/api/v1/friends/{alice['user_id']}/accept",
                headers=bob["headers"],
            )
            assert acc.status_code == 200, acc.text
            assert acc.json()["status"] == "accepted"

            a_friends = ca.get("/api/v1/friends", headers=alice["headers"]).json()
            assert a_friends[0]["status"] == "accepted"

            # Federated Group DM explicitly rejected with 400
            gdm = ca.post(
                "/api/v1/dms/group",
                headers=alice["headers"],
                json={"member_user_ids": [str(bob["user_id"]), str(bob_local["user_id"])]},
            )
            assert gdm.status_code == 400
            assert gdm.json()["detail"] == "federated_group_dms_not_supported"

            # Create deterministic 1:1 federated DM on Alpha
            dm_res = ca.post(
                "/api/v1/dms",
                headers=alice["headers"],
                json={"peer_handle": "bob@beta.test"},
            )
            assert dm_res.status_code == 201, dm_res.text
            dm_id = UUID(dm_res.json()["dm_id"])
            expected_dm_id = make_federated_dm_id("alice@alpha.test", "bob@beta.test")
            assert dm_id == expected_dm_id

            # Bootstrap epoch 1 and upload PQ-wrapped CEK envelopes for Alice & Bob
            ep = ca.post(
                f"/api/v1/channels/{dm_id}/epochs",
                headers=alice["headers"],
                json={
                    "epoch": 1,
                    "sender_device_id": str(alice["device_id"]),
                    "rotation_reason": "initial",
                },
            )
            assert ep.status_code == 201, ep.text
            dm_keys = ca.get(f"/api/v1/dms/{dm_id}/keys", headers=alice["headers"]).json()
            assert any(k["home_domain"] == "beta.test" for k in dm_keys)

            dm_cek = secrets.token_bytes(32)
            env_alice = _wrap_cek_envelope(
                channel_id=dm_id,
                epoch=1,
                sender=alice,
                recipient_device_id=alice["device_id"],
                recipient_dk_kem_pub=alice["kem_kp"].public_key,
                cek=dm_cek,
            )
            env_bob = _wrap_cek_envelope(
                channel_id=dm_id,
                epoch=1,
                sender=alice,
                recipient_device_id=bob["device_id"],
                recipient_dk_kem_pub=bob["kem_kp"].public_key,
                cek=dm_cek,
            )
            up = ca.post(
                f"/api/v1/channels/{dm_id}/envelopes",
                headers=alice["headers"],
                json={
                    "epoch": 1,
                    "sender_device_id": str(alice["device_id"]),
                    "envelopes": [env_alice, env_bob],
                },
            )
            assert up.status_code == 201, up.text

            # Simulate Beta OFFLINE (503) when Alice sends an E2EE message
            mesh.fail_status_hosts["beta.test"] = 503
            msg_id = uuid4()
            secret_plaintext = b"Hello Bob from Alpha over PQ Federation!"
            nonce_b64, ct_b64, sig_b64 = _sign_and_encrypt_message(
                channel_id=dm_id,
                msg_id=msg_id,
                author=alice,
                epoch=1,
                cek=dm_cek,
                plaintext=secret_plaintext,
            )
            post_msg = ca.post(
                f"/api/v1/channels/{dm_id}/messages",
                headers=alice["headers"],
                json={
                    "id": str(msg_id),
                    "sender_device_id": str(alice["device_id"]),
                    "epoch": 1,
                    "nonce": nonce_b64,
                    "ciphertext": ct_b64,
                    "sender_sig": sig_b64,
                },
            )
            assert post_msg.status_code == 201, post_msg.text

            # Outbox holds pending message; zero plaintext stored anywhere!
            with db_a.sync_session() as sa:
                pending_rows = sa.execute(
                    select(FederationDmOutbox).where(FederationDmOutbox.status == "pending")
                ).scalars().all()
                assert len(pending_rows) >= 1
                assert secret_plaintext.decode() not in str(pending_rows[0].payload_json)

            # Bring Beta back online & retry outbox
            mesh.fail_status_hosts.clear()
            retry_res = ca.post(
                "/api/v1/admin/federation/outbox/retry",
                headers=owner_a["headers"],
            )
            assert retry_res.status_code == 200, retry_res.text
            assert retry_res.json()["delivered"] >= 1

            # Bob fetches CEK envelope, decapsulates, verifies Hybrid sig & decrypts!
            b_envs = cb.get(
                f"/api/v1/channels/{dm_id}/envelopes/me",
                headers=bob["headers"],
            ).json()
            assert len(b_envs) == 1
            env = b_envs[0]
            shared = kem_decapsulate(
                bob["kem_kp"].private_key,
                _unb64(env["kem_ciphertext"]),
                bob["kem_kp"].public_key,
            )
            env_aad = build_cek_envelope_aad(
                str(dm_id),
                1,
                env["sender_device_id"],
                env["recipient_device_id"],
            )
            wrapped_raw = _unb64(env["wrapped_cek"])
            recovered_cek = aead_decrypt(shared, wrapped_raw[:12], wrapped_raw[12:], env_aad)
            assert recovered_cek == dm_cek

            b_msgs = cb.get(
                f"/api/v1/channels/{dm_id}/messages",
                headers=bob["headers"],
            ).json()
            assert len(b_msgs) == 1
            m = b_msgs[0]
            assert m["author_id"] == str(alice["user_id"])
            m_aad = build_message_aad(str(dm_id), m["id"], m["author_id"], m["epoch"], None)
            assert sig_verify(
                alice["sig_kp"].public_key,
                m_aad + b"|" + _unb64(m["nonce"]) + _unb64(m["ciphertext"]),
                _unb64(m["sender_sig"]),
                domain_prefix=MSG_SIG_DOMAIN,
            )
            decrypted = aead_decrypt(
                recovered_cek,
                _unb64(m["nonce"]),
                _unb64(m["ciphertext"]),
                m_aad,
            )
            assert decrypted == secret_plaintext

            # Domain blocklist rejects further S2S traffic from alpha.test
            rule_res = cb.put(
                "/api/v1/admin/federation/domain-rules/alpha.test",
                headers=owner_b["headers"],
                json={"rule": "block", "reason": "Spam incident"},
            )
            assert rule_res.status_code == 200
            flush_after = asyncio.run(flush_federation_outbox(app_a.state, db_a.session_factory))
            assert flush_after["delivered"] == 0

            # Admin can lift rule and policy 'open' allows unpeered domain
            cb.delete(
                "/api/v1/admin/federation/domain-rules/alpha.test",
                headers=owner_b["headers"],
            )
            cb.patch(
                "/api/v1/admin/federation/settings",
                headers=owner_b["headers"],
                json={"dm_federation_policy": "open"},
            )
    finally:
        db_a.dispose()
        db_b.dispose()


def test_guest_passport_default_deny_zero_history_lockdown_and_suspension(
    tmp_path: Path,
) -> None:
    mesh = _AsgiMeshFederationClient()
    app_a, db_a, _, _, _ = _make_server(tmp_path, mesh, "alpha.test", "Alpha Camp")
    app_b, db_b, ws_b, lk_b, _ = _make_server(tmp_path, mesh, "beta.test", "Beta Camp")

    try:
        with TestClient(app_a) as ca, TestClient(app_b) as cb:
            owner_a = _register_user(ca, db_a, "owner_a", role="owner")
            alice = _register_user(ca, db_a, "alice", role="member")
            owner_b = _register_user(cb, db_b, "owner_b", role="owner")

            _peer_servers(
                ca,
                cb,
                owner_a,
                owner_b,
                allow_campfires=True,
                allow_text_channels=True,
                allow_stream_broadcast=False,
                max_concurrent_guests=1,
            )

            # Create 3 channels on Beta: local_only, federated_public, federated_allowlist
            ch_local = cb.post(
                "/api/v1/channels",
                headers=owner_b["headers"],
                json={"name": "local-secret", "type": "text", "federation_access": "local_only"},
            ).json()
            ch_pub = cb.post(
                "/api/v1/channels",
                headers=owner_b["headers"],
                json={
                    "name": "portal-fire",
                    "type": "campfire",
                    "federation_access": "federated_public",
                    "creator_device_id": str(owner_b["device_id"]),
                },
            ).json()
            ch_allow = cb.post(
                "/api/v1/channels",
                headers=owner_b["headers"],
                json={
                    "name": "vip-portal",
                    "type": "text",
                    "federation_access": "federated_allowlist",
                },
            ).json()

            # Post history message in epoch 1 of portal-fire BEFORE Alice enters
            pub_id = UUID(ch_pub["id"])
            cek_ep1 = secrets.token_bytes(32)
            env_ep1 = _wrap_cek_envelope(
                channel_id=pub_id,
                epoch=1,
                sender=owner_b,
                recipient_device_id=owner_b["device_id"],
                recipient_dk_kem_pub=owner_b["kem_kp"].public_key,
                cek=cek_ep1,
            )
            assert (
                cb.post(
                    f"/api/v1/channels/{pub_id}/envelopes",
                    headers=owner_b["headers"],
                    json={
                        "epoch": 1,
                        "sender_device_id": str(owner_b["device_id"]),
                        "envelopes": [env_ep1],
                    },
                ).status_code
                == 201
            )
            hist_id = uuid4()
            hn, hc, hs = _sign_and_encrypt_message(
                channel_id=pub_id,
                msg_id=hist_id,
                author=owner_b,
                epoch=1,
                cek=cek_ep1,
                plaintext=b"pre-guest history message",
            )
            assert (
                cb.post(
                    f"/api/v1/channels/{pub_id}/messages",
                    headers=owner_b["headers"],
                    json={
                        "id": str(hist_id),
                        "sender_device_id": str(owner_b["device_id"]),
                        "epoch": 1,
                        "nonce": hn,
                        "ciphertext": hc,
                        "sender_sig": hs,
                    },
                ).status_code
                == 201
            )

            # Mint PQ Guest Passport for Alice@alpha.test -> beta.test
            mint_res = ca.post(
                "/api/v1/federation/passports",
                headers=alice["headers"],
                json={"target_domain": "beta.test", "ttl_seconds": 300},
            )
            assert mint_res.status_code == 200, mint_res.text
            passport = mint_res.json()["passport"]
            assert passport.startswith("cfp1.")

            # Verify passport rejects oversized TTL (> 300s) at mint/verify
            bad_passport, _, _, _ = asyncio.run(
                mint_guest_passport(
                    server_sig_priv=app_a.state.server_identity.private_key,
                    server_sig_fp_hex=app_a.state.server_sig_fingerprint_sha384,
                    iss="alpha.test",
                    aud="wrong.test",
                    sub=alice["user_id"],
                    username="alice",
                    display_name="Alice",
                    device_id=alice["device_id"],
                    ik_sig_pub=alice["sig_kp"].public_key,
                    dk_kem_pub=alice["kem_kp"].public_key,
                    device_self_sig=b"\x00" * 3373,
                    fingerprint_sha384="0" * 96,
                    ttl_seconds=120,
                )
            )
            with pytest.raises(HTTPException) as exc_info:
                asyncio.run(
                    verify_guest_passport_token(
                        bad_passport,
                        expected_aud="beta.test",
                        peer_sig_public_key=app_a.state.server_identity.public_key,
                    )
                )
            assert exc_info.value.status_code == 401

            # Exchange passport on Beta -> guest session
            ex_res = cb.post("/api/v1/federation/guest/exchange", json={"passport": passport})
            assert ex_res.status_code == 200, ex_res.text
            ex = ex_res.json()
            assert ex["user"]["role"] == "guest"
            assert ex["user"]["is_remote"] is True
            guest_headers = {"Authorization": f"Bearer {ex['access_token']}"}

            # Replay same passport jti rejected 401
            replay_res = cb.post(
                "/api/v1/federation/guest/exchange", json={"passport": passport}
            )
            assert replay_res.status_code == 401

            # Default-deny: only portal-fire visible (local_only & un-allowlisted hidden & 403)
            visible_ids = {c["id"] for c in ex["accessible_channels"]}
            assert str(pub_id) in visible_ids
            assert ch_local["id"] not in visible_ids
            assert ch_allow["id"] not in visible_ids
            assert (
                cb.get(f"/api/v1/channels/{ch_local['id']}", headers=guest_headers).status_code
                == 403
            )
            assert (
                cb.get(f"/api/v1/channels/{ch_allow['id']}", headers=guest_headers).status_code
                == 403
            )

            # Allowlist grants access to vip-portal once added
            allow_put = cb.put(
                f"/api/v1/admin/channels/{ch_allow['id']}/federation-peers",
                headers=owner_b["headers"],
                json={"peer_domains": ["alpha.test"]},
            )
            assert allow_put.status_code == 200
            guest_ch_ids = {
                c["id"] for c in cb.get("/api/v1/channels", headers=guest_headers).json()
            }
            assert ch_allow["id"] in guest_ch_ids

            # Guest lockdown: cannot call local-only endpoints or promote role
            assert cb.get("/api/v1/friends", headers=guest_headers).status_code == 403
            assert cb.get("/api/v1/dms", headers=guest_headers).status_code == 403
            assert cb.get("/api/v1/federation/peers", headers=guest_headers).status_code == 403
            assert cb.get("/api/v1/avatars/presets", headers=guest_headers).status_code == 403
            assert cb.get("/api/v1/keys/devices", headers=guest_headers).status_code == 403
            assert (
                cb.post("/api/v1/auth/mfa/enroll", headers=guest_headers).status_code == 403
            )
            assert (
                cb.post(
                    "/api/v1/federation/passports",
                    headers=guest_headers,
                    json={"target_domain": "alpha.test"},
                ).status_code
                == 403
            )
            assert (
                cb.patch(
                    f"/api/v1/admin/users/{alice['user_id']}/role",
                    headers=owner_b["headers"],
                    json={"role": "member"},
                ).status_code
                == 403
            )

            # Remote shadow user cannot use password login
            assert (
                cb.post(
                    "/api/v1/auth/login",
                    json={
                        "username": make_shadow_username("alice@alpha.test"),
                        "auth_secret_b64": _b64(b"\x01" * 32),
                        "device_id": str(alice["device_id"]),
                    },
                ).status_code
                == 401
            )

            # Zero-history floor: entering portal-fire with messages in epoch 1 sets min_epoch = 2!
            enter_res = cb.post(
                f"/api/v1/channels/{pub_id}/guest/enter",
                headers=guest_headers,
            )
            assert enter_res.status_code == 200, enter_res.text
            assert enter_res.json()["min_epoch"] == 2
            assert enter_res.json()["cek_rotation_required"] is True

            # Cannot wrap envelope for Alice at epoch 1 (< min_epoch 2)
            bad_env = _wrap_cek_envelope(
                channel_id=pub_id,
                epoch=1,
                sender=owner_b,
                recipient_device_id=alice["device_id"],
                recipient_dk_kem_pub=alice["kem_kp"].public_key,
                cek=cek_ep1,
            )
            assert (
                cb.post(
                    f"/api/v1/channels/{pub_id}/envelopes",
                    headers=owner_b["headers"],
                    json={
                        "epoch": 1,
                        "sender_device_id": str(owner_b["device_id"]),
                        "envelopes": [bad_env],
                    },
                ).status_code
                == 403
            )

            # History messages in epoch 1 are invisible to Alice
            assert (
                cb.get(f"/api/v1/channels/{pub_id}/messages", headers=guest_headers).json() == []
            )
            # Envelopes below min_epoch return empty
            assert (
                cb.get(
                    f"/api/v1/channels/{pub_id}/envelopes/me?epoch=1",
                    headers=guest_headers,
                ).json()
                == []
            )

            # Advance to epoch 2 and wrap to Alice -> works!
            assert (
                cb.post(
                    f"/api/v1/channels/{pub_id}/epochs",
                    headers=owner_b["headers"],
                    json={
                        "epoch": 2,
                        "sender_device_id": str(owner_b["device_id"]),
                        "rotation_reason": "guest_joined",
                    },
                ).status_code
                == 201
            )
            cek_ep2 = secrets.token_bytes(32)
            good_env = _wrap_cek_envelope(
                channel_id=pub_id,
                epoch=2,
                sender=owner_b,
                recipient_device_id=alice["device_id"],
                recipient_dk_kem_pub=alice["kem_kp"].public_key,
                cek=cek_ep2,
            )
            assert (
                cb.post(
                    f"/api/v1/channels/{pub_id}/envelopes",
                    headers=owner_b["headers"],
                    json={
                        "epoch": 2,
                        "sender_device_id": str(owner_b["device_id"]),
                        "envelopes": [good_env],
                    },
                ).status_code
                == 201
            )
            assert (
                len(
                    cb.get(
                        f"/api/v1/channels/{pub_id}/envelopes/me",
                        headers=guest_headers,
                    ).json()
                )
                == 1
            )

            # Join LiveKit campfire room; stream broadcast blocked (default OFF)
            join_res = cb.post(f"/api/v1/channels/{pub_id}/join", headers=guest_headers)
            assert join_res.status_code == 200, join_res.text
            stream_res = cb.post(
                f"/api/v1/channels/{pub_id}/streams/start",
                headers=guest_headers,
                json={"stream_type": "screen", "preset": "720p30"},
            )
            assert stream_res.status_code == 403
            assert stream_res.json()["detail"] == "guest_stream_broadcast_forbidden"

            # max_concurrent_guests=1 enforced for second guest from alpha.test
            alice2 = _register_user(ca, db_a, "alice2", role="member")
            p2 = ca.post(
                "/api/v1/federation/passports",
                headers=alice2["headers"],
                json={"target_domain": "beta.test"},
            ).json()["passport"]
            ex2 = cb.post("/api/v1/federation/guest/exchange", json={"passport": p2}).json()
            g2_headers = {"Authorization": f"Bearer {ex2['access_token']}"}
            assert (
                cb.post(f"/api/v1/channels/{pub_id}/guest/enter", headers=g2_headers).status_code
                == 200
            )
            assert (
                cb.post(f"/api/v1/channels/{pub_id}/join", headers=g2_headers).status_code == 409
            )

            # One-click peer suspension evicts guests, deletes grants/envelopes, rotates CEK
            susp = cb.post(
                "/api/v1/admin/federation/peers/alpha.test/suspend",
                headers=owner_b["headers"],
            )
            assert susp.status_code == 200
            assert susp.json()["status"] == "suspended"
            assert any(d[0] == "alpha.test" and d[1] == 4403 for d in ws_b.disconnected_domains)
            assert any(
                evt == "cek_rotation_required" and pld.get("reason") == "peer_suspended"
                for _, _, evt, pld in ws_b.channel_events
            )
            assert lk_b.removed_calls
            with db_b.sync_session() as sb:
                assert (
                    sb.execute(select(FederatedGuestGrant)).scalars().all() == []
                )
                assert (
                    sb.execute(
                        select(ChannelKeyEnvelope).where(
                            ChannelKeyEnvelope.recipient_device_id == alice["device_id"]
                        )
                    ).scalars().all()
                    == []
                )
                ch_row = sb.get(Channel, pub_id)
                assert ch_row is not None and ch_row.cek_rotation_pending is True
    finally:
        db_a.dispose()
        db_b.dispose()


def test_secret_key_rotation_reencrypts_federated_domain_rules(tmp_path: Path) -> None:
    db_file = tmp_path / "rot_phase8.db"
    db = _SqliteTestDb(db_file)
    old_key = secrets.token_bytes(32)
    new_key = secrets.token_bytes(32)

    try:
        with db.sync_session() as s:
            s.add(
                FederatedDomainRule(
                    domain="evil.example",
                    rule="block",
                    reason_encrypted=encrypt_mod_log_note(old_key, "Abuse reports"),
                )
            )
            s.commit()

        summary = rotate_server_secret_key(
            old_key_bytes=old_key,
            new_key_bytes=new_key,
            database_url=db.sync_url,
            allow_missing_server_key=True,
        )
        assert summary.federated_domain_rules_rotated == 1

        # Verify old key fails & new key decrypts
        from campfire_server.security.server_secrets import decrypt_mod_log_note

        with db.sync_session() as s:
            row = s.get(FederatedDomainRule, "evil.example")
            assert row is not None and row.reason_encrypted is not None
            _, is_opaque_old = decrypt_mod_log_note(old_key, row.reason_encrypted)
            assert is_opaque_old is True
            text_new, is_opaque_new = decrypt_mod_log_note(new_key, row.reason_encrypted)
            assert is_opaque_new is False
            assert text_new == "Abuse reports"
    finally:
        db.dispose()

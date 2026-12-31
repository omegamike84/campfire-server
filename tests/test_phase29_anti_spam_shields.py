"""Phase 29 (CF-6, CF-7, CF-8) tests: anti-enum, probation, PoW, quarantine & spam breaker."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import secrets
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from campfire_server.config import Settings
from campfire_server.db.models import (
    FederatedDmLease,
    FederatedDomainRule,
    FederationConstellation,
    FederationSpamSignal,
    ModerationLog,
    ServerSettings,
    User,
    UserContactCard,
)
from campfire_server.federation.constellation import (
    CONSTELLATION_VOUCHER_HEADER,
    encode_constellation_voucher_v2,
)
from campfire_server.federation.crypto import sign_s2s_request
from campfire_server.federation.pow import (
    INTRO_POW_DIFFICULTY_HEADER,
    INTRO_POW_HEADER,
    get_cold_intro_load_tracker,
    solve_intro_pow,
)
from campfire_server.federation.service import flush_federation_outbox, signed_s2s_call
from campfire_server.federation.transport import FederationHttpResponse
from campfire_server.main import create_app
from campfire_server.pqc import (
    CONSTELLATION_VOUCHER_SIG_DOMAIN,
    PQC_SUITE_VERSION,
    canonical_json_compact,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import LiveKitService
from campfire_server.security.rate_limit import reset_rate_limits
from campfire_server.security.tokens import (
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from tests.test_phase16_scale_pq_and_workers import (
    _make_sqlite_async_factory,
    _register_user_with_device,
)


class _NoopLk(LiveKitService):
    def __init__(self, cfg: Settings) -> None:
        super().__init__(cfg)


def _make_voucher_hdr(
    *,
    issuer_pub: bytes,
    issuer_priv: bytes,
    issuer_url: str,
    domain: str,
    server_fp: str,
    now: int,
    domain_first_seen_at: int | None = None,
    admission_tier: str | None = None,
) -> str:
    issuer_id = sig_fingerprint_sha384(issuer_pub).hex().lower()
    voucher: dict[str, Any] = {
        "v": 1,
        "issuer_nexus_id": issuer_id,
        "issuer_nexus_url": issuer_url,
        "domain": domain,
        "community_id": None,
        "api_base_url": f"https://{domain}",
        "server_sig_fingerprint_sha384": server_fp,
        "issued_at": now - 10,
        "expires_at": now + 21600,
    }
    if domain_first_seen_at is not None:
        voucher["domain_first_seen_at"] = domain_first_seen_at
    if admission_tier is not None:
        voucher["admission_tier"] = admission_tier
    sig = sig_sign(
        issuer_priv,
        canonical_json_compact(voucher).encode("utf-8"),
        domain_prefix=CONSTELLATION_VOUCHER_SIG_DOMAIN,
    )
    env = {"voucher": voucher, "signature": base64.b64encode(sig).decode("ascii")}
    return encode_constellation_voucher_v2(env)


def _make_device_entry(username: str, uid: str) -> list[dict[str, Any]]:
    kp = sig_keygen()
    kem_kp = sig_keygen()  # placeholder bytes only used for length? Wait: use real lengths.
    from campfire_server.pqc import kem_keygen

    real_kem = kem_keygen()
    dev_id = uuid4()
    _ = kem_kp
    msg = build_device_self_sig_message(
        str(dev_id),
        kp.public_key,
        real_kem.public_key,
    )
    self_sig = sig_sign(kp.private_key, msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    return [
        {
            "device_id": str(dev_id),
            "ik_sig_pub": base64.b64encode(kp.public_key).decode("ascii"),
            "dk_kem_pub": base64.b64encode(real_kem.public_key).decode("ascii"),
            "device_self_sig": base64.b64encode(self_sig).decode("ascii"),
            "fingerprint_sha384": sig_fingerprint_sha384(kp.public_key).hex().lower(),
        }
    ]


class _FakeFedClient:
    def __init__(self, handler: Any) -> None:
        self._handler = handler
        self.calls: list[tuple[str, str, dict[str, str], bytes | None]] = []

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        allowlist: tuple[str, ...] = (),
        max_bytes: int | None = None,
    ) -> FederationHttpResponse:
        hdrs = dict(headers or {})
        self.calls.append((method, url, hdrs, content))
        return await self._handler(method, url, hdrs, content)


def _setup_app(
    tmp_path: Path,
    *,
    domain: str = "beta.example",
    db_name: str = "p29.db",
    policy: str = "constellation",
    fed_client: Any = None,
):
    reset_rate_limits()
    engine, sync_sf, async_sf = _make_sqlite_async_factory(tmp_path, db_name)
    cfg = Settings(
        environment="test",
        database_url=f"sqlite+aiosqlite:///{tmp_path / db_name}",
        secret_key=secrets.token_hex(32),
        home_domain=domain,
        federation_allowlist="alpha.example,beta.example,nexus.example,spam.example",
        livekit_api_key="k" * 16,
        livekit_api_secret="s" * 32,
        livekit_url="ws://127.0.0.1:7880",
    )
    app = create_app(
        cfg,
        session_factory=async_sf,
        livekit_service=_NoopLk(cfg),
        federation_client=fed_client,
    )
    return engine, sync_sf, async_sf, cfg, app


def _make_info_handler(alpha_domain: str, alpha_pub: bytes, alpha_fp: str):
    async def _handler(method: str, url: str, headers: dict[str, str], content: bytes | None):
        if url.endswith("/.well-known/campfire-server"):
            return FederationHttpResponse(status_code=404, headers={}, content=b"")
        if url.endswith("/api/v1/info"):
            info = {
                "home_domain": alpha_domain,
                "federation_enabled": True,
                "pqc_suite_version": PQC_SUITE_VERSION,
                "server_sig_public_key": base64.b64encode(alpha_pub).decode("ascii"),
                "server_sig_fingerprint_sha384": alpha_fp,
                "community_name": alpha_domain,
            }
            return FederationHttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                content=json.dumps(info).encode("utf-8"),
            )
        return FederationHttpResponse(status_code=404, headers={}, content=b"{}")

    return _handler


def test_server_alembic_0034_head_and_tables(tmp_path: Path) -> None:
    db_file = tmp_path / "alembic34.db"
    server_root = Path(__file__).resolve().parents[1]
    alembic_cfg = Config(str(server_root / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(server_root / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")
    command.upgrade(alembic_cfg, "head")

    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    assert "federation_spam_signals" in insp.get_table_names()
    ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
    assert "min_constellation_domain_age_hours" in ss_cols
    assert "s2s_intro_pow_difficulty_bits" in ss_cols
    assert "s2s_intro_pow_mode" in ss_cols
    assert "spam_circuit_breaker_unique_users" in ss_cols
    u_cols = {c["name"] for c in insp.get_columns("users")}
    assert "quarantine_unpeered_requests" in u_cols
    fr_cols = {c["name"] for c in insp.get_columns("friendships")}
    assert {"intro_trust_tier", "is_quarantined", "issuer_nexus_id"}.issubset(fr_cols)
    dr_cols = {c["name"] for c in insp.get_columns("federated_domain_rules")}
    assert "expires_at" in dr_cols
    eng.dispose()


def test_cf6_anti_enumeration_uniform_403_and_neg_budget(tmp_path: Path) -> None:
    alpha_kp = sig_keygen()
    alpha_fp = sig_fingerprint_sha384(alpha_kp.public_key).hex().lower()
    nexus_kp = sig_keygen()
    nexus_id = sig_fingerprint_sha384(nexus_kp.public_key).hex().lower()

    engine, sync_sf, sf, cfg, app = _setup_app(
        tmp_path,
        db_name="cf6.db",
        fed_client=_FakeFedClient(
            _make_info_handler("alpha.example", alpha_kp.public_key, alpha_fp)
        ),
    )
    now = int(time.time())
    with TestClient(app) as client:
        # Register users: private, banned.
        alice = _register_user_with_device(client, sync_sf, username="alice_p29")
        banned = _register_user_with_device(client, sync_sf, username="banned_p29")

        async def _seed() -> None:
            async with sf() as db:
                sc = await db.get(ServerSettings, 1)
                assert sc is not None
                sc.dm_federation_policy = "constellation"
                sc.allow_contact_card_dms = True
                db.add(
                    FederationConstellation(
                        id=uuid4(),
                        nexus_url="https://nexus.example",
                        nexus_id=nexus_id,
                        pinned_nexus_sig_pub=nexus_kp.public_key,
                        enable_constellation_dms=True,
                    )
                )
                u_a = await db.get(User, alice["user_id"])
                u_a.inbound_reachability = "friends_only"
                u_b = await db.get(User, banned["user_id"])
                u_b.is_banned = True
                u_b.status = "banned"
                await db.commit()

        asyncio.run(_seed())
        voucher = _make_voucher_hdr(
            issuer_pub=nexus_kp.public_key,
            issuer_priv=nexus_kp.private_key,
            issuer_url="https://nexus.example",
            domain="alpha.example",
            server_fp=alpha_fp,
            now=now,
            domain_first_seen_at=now - 100000,
            admission_tier="curated",
        )
        sender_uid = str(uuid4())
        devs = _make_device_entry("mallory", sender_uid)

        async def _send(
            to_user: str, action: str = "request", hdr_extra: dict[str, str] | None = None
        ):
            payload = {
                "action": action,
                "from_user_id": sender_uid,
                "from_username": "mallory",
                "from_domain": "alpha.example",
                "to_username": to_user,
                "devices": devs,
            }
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            hdrs = await sign_s2s_request(
                server_sig_priv=alpha_kp.private_key,
                server_sig_fp_hex=alpha_fp,
                method="POST",
                path_with_query="/api/v1/federation/friend-requests",
                origin_domain="alpha.example",
                target_domain="beta.example",
                raw_body=raw,
            )
            hdrs["Content-Type"] = "application/json"
            if hdr_extra:
                hdrs.update(hdr_extra)
            return client.post("/api/v1/federation/friend-requests", headers=hdrs, content=raw)

        # Missing, banned, and unreachable ALL return identical 403 reachability_denied.
        for uname in ("nonexistent_xyz", "banned_p29", "alice_p29"):
            r = asyncio.run(_send(uname, hdr_extra={CONSTELLATION_VOUCHER_HEADER: voucher}))
            assert r.status_code == 403, f"{uname}: {r.status_code} {r.text}"
            assert r.json()["detail"] == "reachability_denied"

        # Negative lookup budget triggers 429 after 10 denials.
        hit_429 = False
        for i in range(10):
            r = asyncio.run(_send(f"probe_{i}", hdr_extra={CONSTELLATION_VOUCHER_HEADER: voucher}))
            if r.status_code == 429:
                hit_429 = True
                break
        assert hit_429
    engine.dispose()


def test_cf7_probation_cold_intro_budgets_and_pow_autosolve(tmp_path: Path) -> None:
    alpha_kp = sig_keygen()
    alpha_fp = sig_fingerprint_sha384(alpha_kp.public_key).hex().lower()
    nexus_kp = sig_keygen()
    nexus_id = sig_fingerprint_sha384(nexus_kp.public_key).hex().lower()

    engine, sync_sf, sf, cfg, app = _setup_app(
        tmp_path,
        db_name="cf7.db",
        fed_client=_FakeFedClient(
            _make_info_handler("alpha.example", alpha_kp.public_key, alpha_fp)
        ),
    )
    now = int(time.time())
    with TestClient(app) as client:
        alice = _register_user_with_device(client, sync_sf, username="alice_cf7")
        bob = _register_user_with_device(client, sync_sf, username="bob_cf7")
        raw_cc = f"cfc_{secrets.token_urlsafe(16)}"

        async def _seed() -> None:
            async with sf() as db:
                sc = await db.get(ServerSettings, 1)
                assert sc is not None
                sc.dm_federation_policy = "constellation"
                sc.allow_contact_card_dms = True
                sc.min_constellation_domain_age_hours = 24
                sc.s2s_intro_pow_difficulty_bits = 0
                sc.s2s_cold_intro_sender_limit_per_hour = 2
                sc.s2s_cold_intro_origin_limit_per_hour = 10
                sc.max_pending_inbound_requests_per_origin = 2
                db.add(
                    FederationConstellation(
                        id=uuid4(),
                        nexus_url="https://nexus.example",
                        nexus_id=nexus_id,
                        pinned_nexus_sig_pub=nexus_kp.public_key,
                        enable_constellation_dms=True,
                    )
                )
                u_a = await db.get(User, alice["user_id"])
                u_a.inbound_reachability = "constellation_servers"
                u_b = await db.get(User, bob["user_id"])
                u_b.inbound_reachability = "constellation_servers"
                db.add(
                    UserContactCard(
                        id=uuid4(),
                        user_id=alice["user_id"],
                        label="test",
                        intro_token_hash=hashlib.sha384(raw_cc.encode("utf-8")).hexdigest().lower(),
                        max_uses=5,
                        uses_count=0,
                    )
                )
                # Pre-existing active DM lease for leased sender check.
                db.add(
                    FederatedDmLease(
                        id=uuid4(),
                        local_user_id=alice["user_id"],
                        peer_handle="friend@alpha.example",
                        peer_domain="alpha.example",
                        source="mutual_friend",
                    )
                )
                await db.commit()

        asyncio.run(_seed())

        async def _post_fr(
            voucher: str,
            *,
            from_u: str = "cold",
            to_u: str = "alice_cf7",
            intro: str | None = None,
            pow_hdr: str | None = None,
            uid_override: str | None = None,
        ):
            u_id = uid_override or str(uuid4())
            payload: dict[str, Any] = {
                "action": "request",
                "from_user_id": u_id,
                "from_username": from_u,
                "from_domain": "alpha.example",
                "to_username": to_u,
                "devices": _make_device_entry(from_u, u_id),
            }
            if intro:
                payload["intro_token"] = intro
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            hdrs = await sign_s2s_request(
                server_sig_priv=alpha_kp.private_key,
                server_sig_fp_hex=alpha_fp,
                method="POST",
                path_with_query="/api/v1/federation/friend-requests",
                origin_domain="alpha.example",
                target_domain="beta.example",
                raw_body=raw,
            )
            hdrs["Content-Type"] = "application/json"
            hdrs[CONSTELLATION_VOUCHER_HEADER] = voucher
            if pow_hdr:
                hdrs[INTRO_POW_HEADER] = pow_hdr
            return (
                client.post("/api/v1/federation/friend-requests", headers=hdrs, content=raw),
                hdrs,
            )

        # Immature automated voucher rejected with 403 domain_in_probation.
        v_young = _make_voucher_hdr(
            issuer_pub=nexus_kp.public_key,
            issuer_priv=nexus_kp.private_key,
            issuer_url="https://nexus.example",
            domain="alpha.example",
            server_fp=alpha_fp,
            now=now,
            domain_first_seen_at=now - 3600,
            admission_tier="automated",
        )
        r_prob, _ = asyncio.run(_post_fr(v_young))
        assert r_prob.status_code == 403
        assert r_prob.json()["detail"] == "domain_in_probation"

        # Contact card bypasses probation.
        r_cc, _ = asyncio.run(_post_fr(v_young, from_u="ccsender", intro=raw_cc))
        assert r_cc.status_code == 200

        # Curated voucher bypasses probation.
        v_curated = _make_voucher_hdr(
            issuer_pub=nexus_kp.public_key,
            issuer_priv=nexus_kp.private_key,
            issuer_url="https://nexus.example",
            domain="alpha.example",
            server_fp=alpha_fp,
            now=now,
            domain_first_seen_at=now - 60,
            admission_tier="curated",
        )
        r_cur, _ = asyncio.run(_post_fr(v_curated, from_u="cursender", to_u="bob_cf7"))
        assert r_cur.status_code == 200

        # PoW fixed difficulty 16 enforced on automated vouchers, bypassed on curated.
        async def _enable_pow() -> None:
            async with sf() as db:
                sc = await db.get(ServerSettings, 1)
                assert sc is not None
                sc.min_constellation_domain_age_hours = 0
                sc.s2s_intro_pow_difficulty_bits = 16
                sc.s2s_intro_pow_mode = "fixed"
                sc.max_pending_inbound_requests_per_origin = 25
                sc.s2s_cold_intro_sender_limit_per_hour = 20
                await db.commit()
            from campfire_server.info_cache import invalidate_info_cache

            invalidate_info_cache(app.state)

        asyncio.run(_enable_pow())
        info = client.get("/api/v1/info").json()
        assert info["s2s_intro_pow_difficulty_bits"] == 16

        r_428, _ = asyncio.run(_post_fr(v_young, from_u="powsender", to_u="bob_cf7"))
        assert r_428.status_code == 428
        assert r_428.headers.get(INTRO_POW_DIFFICULTY_HEADER) == "16"

        # Valid PoW succeeds.
        pow_sender_uid = str(uuid4())
        payload_p = {
            "action": "request",
            "from_user_id": pow_sender_uid,
            "from_username": "powsender2",
            "from_domain": "alpha.example",
            "to_username": "bob_cf7",
            "devices": _make_device_entry("powsender2", pow_sender_uid),
        }
        raw_p = json.dumps(payload_p, separators=(",", ":")).encode("utf-8")
        hdrs_p = asyncio.run(
            sign_s2s_request(
                server_sig_priv=alpha_kp.private_key,
                server_sig_fp_hex=alpha_fp,
                method="POST",
                path_with_query="/api/v1/federation/friend-requests",
                origin_domain="alpha.example",
                target_domain="beta.example",
                raw_body=raw_p,
            )
        )
        hdrs_p["Content-Type"] = "application/json"
        hdrs_p[CONSTELLATION_VOUCHER_HEADER] = v_young
        hdrs_p[INTRO_POW_HEADER] = solve_intro_pow(
            difficulty_bits=16,
            origin_domain="alpha.example",
            target_domain="beta.example",
            from_handle="powsender2@alpha.example",
            to_username="bob_cf7",
            timestamp=hdrs_p["X-Campfire-Timestamp"],
            s2s_nonce=hdrs_p["X-Campfire-Nonce"],
        )
        r_pow_ok = client.post("/api/v1/federation/friend-requests", headers=hdrs_p, content=raw_p)
        assert r_pow_ok.status_code == 200

        # Auto-mode stays 0 under low load and activates under high load.
        async def _set_auto() -> None:
            async with sf() as db:
                sc = await db.get(ServerSettings, 1)
                assert sc is not None
                sc.s2s_intro_pow_mode = "auto"
                sc.s2s_intro_pow_difficulty_bits = 16
                await db.commit()
            from campfire_server.info_cache import invalidate_info_cache

            invalidate_info_cache(app.state)

        tracker = get_cold_intro_load_tracker(app.state)
        tracker.reset()
        asyncio.run(_set_auto())
        assert client.get("/api/v1/info").json()["s2s_intro_pow_difficulty_bits"] == 0
        for _ in range(45):
            tracker.record()
        from campfire_server.info_cache import invalidate_info_cache

        invalidate_info_cache(app.state)
        assert client.get("/api/v1/info").json()["s2s_intro_pow_difficulty_bits"] == 16
        tracker.reset()

        # Verify signed_s2s_call transparent PoW retry on 428.
        attempt = [0]

        async def _pow_428_handler(
            method: str, url: str, hdrs: dict[str, str], content: bytes | None
        ):
            attempt[0] += 1
            if attempt[0] == 1:
                body_428 = {"detail": {"error": "intro_pow_required", "difficulty_bits": 16}}
                return FederationHttpResponse(
                    status_code=428,
                    headers={INTRO_POW_DIFFICULTY_HEADER.lower(): "16"},
                    content=json.dumps(body_428).encode("utf-8"),
                )
            assert INTRO_POW_HEADER in hdrs and hdrs[INTRO_POW_HEADER].startswith("v1:")
            return FederationHttpResponse(status_code=200, headers={}, content=b'{"ok":true}')

        app.state.federation_client = _FakeFedClient(_pow_428_handler)
        r_retry = asyncio.run(
            signed_s2s_call(
                app.state,
                None,  # type: ignore[arg-type]
                target_domain="alpha.example",
                method="POST",
                endpoint_path="/api/v1/federation/friend-requests",
                body_bytes=b'{"action":"request"}',
                base_url_override="https://alpha.example",
                intro_pow_context={
                    "from_handle": "alice@beta.example",
                    "to_username": "bob",
                    "difficulty_bits": 0,
                },
            )
        )
        assert r_retry.status_code == 200
        assert attempt[0] == 2
        _ = flush_federation_outbox
    engine.dispose()


def test_cf8_quarantine_spam_circuit_breaker_and_nexus_report_proxy(tmp_path: Path) -> None:
    spam_kp = sig_keygen()
    spam_fp = sig_fingerprint_sha384(spam_kp.public_key).hex().lower()
    nexus_kp = sig_keygen()
    nexus_id = sig_fingerprint_sha384(nexus_kp.public_key).hex().lower()
    nexus_reports: list[dict[str, Any]] = []

    async def _handler(method: str, url: str, hdrs: dict[str, str], content: bytes | None):
        if url.endswith("/api/v1/nexus/reports") and method == "POST":
            body = json.loads((content or b"{}").decode("utf-8"))
            nexus_reports.append(body)
            return FederationHttpResponse(
                status_code=201,
                headers={"content-type": "application/json"},
                content=json.dumps({"id": "rep-123", "status": "open"}).encode("utf-8"),
            )
        return await _make_info_handler("spam.example", spam_kp.public_key, spam_fp)(
            method, url, hdrs, content
        )

    engine, sync_sf, sf, cfg, app = _setup_app(
        tmp_path, db_name="cf8.db", fed_client=_FakeFedClient(_handler)
    )
    now = int(time.time())
    with TestClient(app) as client:
        u1 = _register_user_with_device(client, sync_sf, username="admin_cf8", role="admin")
        u2 = _register_user_with_device(client, sync_sf, username="user2_cf8")
        u3 = _register_user_with_device(client, sync_sf, username="user3_cf8")
        u4 = _register_user_with_device(client, sync_sf, username="user4_cf8")

        async def _seed() -> None:
            async with sf() as db:
                sc = await db.get(ServerSettings, 1)
                assert sc is not None
                sc.dm_federation_policy = "constellation"
                sc.spam_circuit_breaker_unique_users = 3
                sc.spam_circuit_breaker_cooldown_days = 7
                db.add(
                    FederationConstellation(
                        id=uuid4(),
                        nexus_url="https://nexus.example",
                        nexus_id=nexus_id,
                        pinned_nexus_sig_pub=nexus_kp.public_key,
                        enable_constellation_dms=True,
                    )
                )
                for u in (u1, u2, u3, u4):
                    obj = await db.get(User, u["user_id"])
                    obj.inbound_reachability = "constellation_servers"
                admin_obj = await db.get(User, u1["user_id"])
                admin_obj.role = "admin"
                await db.commit()

        asyncio.run(_seed())
        voucher = _make_voucher_hdr(
            issuer_pub=nexus_kp.public_key,
            issuer_priv=nexus_kp.private_key,
            issuer_url="https://nexus.example",
            domain="spam.example",
            server_fp=spam_fp,
            now=now,
            domain_first_seen_at=now - 100000,
            admission_tier="automated",
        )
        sender_uid = str(uuid4())
        devs = _make_device_entry("spammer", sender_uid)

        async def _send_to(to_name: str):
            payload = {
                "action": "request",
                "from_user_id": sender_uid,
                "from_username": "spammer",
                "from_domain": "spam.example",
                "to_username": to_name,
                "devices": devs,
            }
            raw = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            hdrs = await sign_s2s_request(
                server_sig_priv=spam_kp.private_key,
                server_sig_fp_hex=spam_fp,
                method="POST",
                path_with_query="/api/v1/federation/friend-requests",
                origin_domain="spam.example",
                target_domain="beta.example",
                raw_body=raw,
            )
            hdrs["Content-Type"] = "application/json"
            hdrs[CONSTELLATION_VOUCHER_HEADER] = voucher
            return client.post("/api/v1/federation/friend-requests", headers=hdrs, content=raw)

        for uname in ("admin_cf8", "user2_cf8", "user3_cf8", "user4_cf8"):
            r = asyncio.run(_send_to(uname))
            assert r.status_code == 200

        # Verify quarantined metadata on GET /api/v1/friends.
        friends_u1 = client.get("/api/v1/friends", headers=u1["headers"]).json()
        assert len(friends_u1) == 1
        assert friends_u1[0]["is_quarantined"] is True
        assert friends_u1[0]["intro_trust_tier"] == "constellation"
        assert friends_u1[0]["issuer_nexus_id"] == nexus_id
        spam_peer_id = friends_u1[0]["peer_user_id"]

        # Legacy empty-body block still works (no spam signal).
        r_u4_block = client.post(
            f"/api/v1/friends/{spam_peer_id}/block",
            headers=u4["headers"],
        )
        assert r_u4_block.status_code == 200

        # 3 distinct users flag spam -> circuit breaker auto-blocks spam.example for 7 days.
        for usr in (u1, u2, u3):
            rb = client.post(
                f"/api/v1/friends/{spam_peer_id}/block",
                headers=usr["headers"],
                json={"report_spam": True},
            )
            assert rb.status_code == 200

        async def _check_breaker() -> None:
            async with sf() as db:
                rule = await db.get(FederatedDomainRule, "spam.example")
                assert rule is not None and rule.rule == "block"
                assert rule.expires_at is not None
                sigs = list((await db.execute(select(FederationSpamSignal))).scalars().all())
                assert len(sigs) == 3
                logs = list(
                    (
                        await db.execute(
                            select(ModerationLog).where(
                                ModerationLog.action == "federation_spam_circuit_breaker"
                            )
                        )
                    )
                    .scalars()
                    .all()
                )
                assert len(logs) == 1

        asyncio.run(_check_breaker())

        # Subsequent inbound S2S from spam.example blocked while cooldown active.
        assert asyncio.run(_send_to("user4_cf8")).status_code == 403

        # Admin spam signals summary + 1-click Nexus abuse report proxy.
        adm_hdr = u1["headers"]
        sums = client.get("/api/v1/admin/federation/spam-signals", headers=adm_hdr).json()
        assert len(sums) == 1
        assert sums[0]["origin_domain"] == "spam.example"
        assert sums[0]["unique_reporters_24h"] == 3
        assert sums[0]["is_blocked"] is True
        assert sums[0]["issuer_nexus_url"] == "https://nexus.example"

        r_rep = client.post(
            "/api/v1/admin/federation/spam-signals/spam.example/report-nexus",
            headers=adm_hdr,
            json={"reason": "spam"},
        )
        assert r_rep.status_code == 200
        assert r_rep.json()["report_id"] == "rep-123"
        assert len(nexus_reports) == 1
        assert nexus_reports[0]["domain"] == "spam.example"

        # Once cooldown expires, traffic is allowed again.
        async def _expire_rule() -> None:
            async with sf() as db:
                rule = await db.get(FederatedDomainRule, "spam.example")
                assert rule is not None
                rule.expires_at = datetime.now(UTC) - timedelta(seconds=10)
                await db.commit()

        asyncio.run(_expire_rule())
        assert asyncio.run(_send_to("user4_cf8")).status_code == 200

        # User can disable quarantine preference.
        r_pref = client.put(
            "/api/v1/users/me/reachability",
            headers=u4["headers"],
            json={
                "inbound_reachability": "constellation_servers",
                "quarantine_unpeered_requests": False,
            },
        )
        assert r_pref.status_code == 200
        assert r_pref.json()["quarantine_unpeered_requests"] is False
    engine.dispose()

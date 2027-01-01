"""Phase 19 tests: Constellation hubs, cross-Nexus 1-hop trust, failover, leases & Alembic 0031."""

from __future__ import annotations

import base64
import json
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import sessionmaker

from campfire_server import pqc
from campfire_server.config import Settings
from campfire_server.db.models import (
    Base,
    FederatedDmLease,
    FederatedDomainRule,
    FederatedPeer,
    FederationConstellation,
    ServerSettings,
    User,
    UserContactCard,
)
from campfire_server.federation.constellation import (
    CONSTELLATION_VOUCHER_HEADER,
    has_active_dm_lease,
    peek_valid_contact_card,
    sync_constellation_hubs,
    upsert_dm_lease,
    verify_inbound_constellation_voucher,
)
from campfire_server.federation.service import check_dm_domain_allowed
from campfire_server.federation.transport import (
    FederationHttpResponse,
    FederationTransportError,
)
from campfire_server.routers.portals_party import check_inbound_reachability
from tests.test_phase2_rbac_admin import _AsyncSessionAdapter

VECTORS_PATH = (
    Path(__file__).resolve().parents[2]
    / "campfire-sdk"
    / "vectors"
    / "pqc_constellation_v1_vectors.json"
)


def _sign_json(priv: bytes, payload: dict[str, Any], domain: bytes) -> str:
    msg = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode(
        "utf-8"
    )
    sig = pqc.sig_sign(priv, msg, domain_prefix=domain)
    return base64.b64encode(sig).decode("ascii")


def _make_voucher_env(
    *,
    issuer_pub: bytes,
    issuer_priv: bytes,
    issuer_url: str,
    domain: str,
    server_fp: str,
    now: int,
    ttl: int = 21600,
) -> dict[str, Any]:
    issuer_id = pqc.sig_fingerprint_sha384(issuer_pub).hex()
    voucher = {
        "v": 1,
        "issuer_nexus_id": issuer_id,
        "issuer_nexus_url": issuer_url,
        "domain": domain,
        "community_id": None,
        "api_base_url": f"https://{domain}",
        "server_sig_fingerprint_sha384": server_fp,
        "issued_at": now - 10,
        "expires_at": now + ttl,
    }
    return {
        "voucher": voucher,
        "signature": _sign_json(issuer_priv, voucher, pqc.CONSTELLATION_VOUCHER_SIG_DOMAIN),
    }


def _make_roster_env(
    *,
    issuer_pub: bytes,
    issuer_priv: bytes,
    issuer_url: str,
    peers: list[dict[str, Any]],
    now: int,
) -> dict[str, Any]:
    issuer_id = pqc.sig_fingerprint_sha384(issuer_pub).hex()
    roster = {
        "v": 1,
        "nexus_id": issuer_id,
        "nexus_url": issuer_url,
        "issued_at": now - 10,
        "expires_at": now + 3600,
        "peers": peers,
    }
    return {
        "roster": roster,
        "signature": _sign_json(issuer_priv, roster, pqc.CONSTELLATION_ROSTER_SIG_DOMAIN),
    }


def test_server_verifies_constellation_vectors() -> None:
    v = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    now = v["now"]
    issuer_pub = base64.b64decode(v["issuer"]["nexus_sig_pub_b64"])

    verified_v = pqc.verify_constellation_voucher(
        v["voucher_valid"]["envelope"], issuer_pub, now=now
    )
    assert verified_v["domain"] == "alpha.campfire.test"
    with pytest.raises(ValueError):
        pqc.verify_constellation_voucher(v["voucher_tampered"]["envelope"], issuer_pub, now=now)
    with pytest.raises(ValueError):
        pqc.verify_constellation_voucher(
            v["voucher_valid"]["envelope"], issuer_pub, now=now + 30000
        )

    verified_r = pqc.verify_constellation_mesh_roster(
        v["roster_valid"]["envelope"], issuer_pub, now=now
    )
    assert len(verified_r["peers"]) == 1
    with pytest.raises(ValueError):
        pqc.verify_constellation_mesh_roster(
            v["roster_tampered"]["envelope"], issuer_pub, now=now
        )


@pytest.fixture
def async_session_factory() -> Any:
    engine = create_engine("sqlite:///:memory:")
    Base.metadata.create_all(engine)
    sync_sf = sessionmaker(bind=engine, expire_on_commit=False)

    @asynccontextmanager
    async def _factory() -> Any:
        sync_sess = sync_sf()
        adapter = _AsyncSessionAdapter(sync_sess)
        try:
            yield adapter
        finally:
            await adapter.close()

    try:
        yield _factory
    finally:
        engine.dispose()


def test_alembic_0031_upgrade_data_migration_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "server_0031.db"
    db_url = f"sqlite:///{db_file}"
    srv_root = Path(__file__).resolve().parents[1]
    cfg = Config(str(srv_root / "alembic.ini"))
    cfg.set_main_option("script_location", str(srv_root / "alembic"))
    cfg.set_main_option("sqlalchemy.url", db_url)

    command.upgrade(cfg, "0030_phase166_indexes_and_cutover")
    eng = create_engine(db_url)
    with eng.begin() as conn:
        conn.execute(
            text(
                "INSERT INTO server_settings "
                "(id, community_name, max_upload_bytes, user_quota_bytes, "
                "max_stream_bitrate_kbps, max_concurrent_streams, require_invite, "
                "server_sig_public_key, nexus_url, telemetry_opt_in, nexus_list_publicly, "
                "updated_at) "
                "VALUES (1, 'Legacy Camp', 1000, 10000, 6000, 4, 1, X'0102', "
                "'https://legacy-nexus.example.org/', 1, 1, CURRENT_TIMESTAMP)"
            )
        )
    eng.dispose()

    command.upgrade(cfg, "head")
    eng2 = create_engine(db_url)
    tables = set(inspect(eng2).get_table_names())
    assert "federation_constellations" in tables
    assert "federated_dm_leases" in tables
    with eng2.connect() as conn:
        row = conn.execute(
            text(
                "SELECT nexus_url, send_telemetry, list_publicly, enable_constellation_dms "
                "FROM federation_constellations"
            )
        ).first()
        assert row is not None
        assert row[0] == "https://legacy-nexus.example.org"
        assert bool(row[1]) is True
        assert bool(row[2]) is True
        assert bool(row[3]) is False
    eng2.dispose()

    command.downgrade(cfg, "0030_phase166_indexes_and_cutover")
    eng3 = create_engine(db_url)
    tables3 = set(inspect(eng3).get_table_names())
    assert "federation_constellations" not in tables3
    assert "federated_dm_leases" not in tables3
    eng3.dispose()

    command.upgrade(cfg, "head")


class _StubFederationClient:
    def __init__(self) -> None:
        self.responses: dict[str, Any] = {}
        self.fail_prefixes: set[str] = set()
        self.status_overrides: dict[str, int | tuple[int, dict[str, Any]]] = {}

    async def request(self, method: str, url: str, **kwargs: Any) -> FederationHttpResponse:
        if any(url.startswith(p) for p in self.fail_prefixes):
            raise FederationTransportError("simulated_down")
        for prefix, override in self.status_overrides.items():
            if url.startswith(prefix):
                if isinstance(override, tuple):
                    code, body = override
                    return FederationHttpResponse(
                        status_code=code,
                        headers={"content-type": "application/json"},
                        content=json.dumps(body).encode("utf-8"),
                    )
                return FederationHttpResponse(status_code=override, headers={}, content=b"{}")
        if url in self.responses:
            data = self.responses[url]
            return FederationHttpResponse(
                status_code=200,
                headers={"content-type": "application/json"},
                content=json.dumps(data).encode("utf-8"),
            )
        return FederationHttpResponse(status_code=404, headers={}, content=b"{}")

    async def get(self, url: str, **kwargs: Any) -> FederationHttpResponse:
        return await self.request("GET", url, **kwargs)

    async def post(self, url: str, **kwargs: Any) -> FederationHttpResponse:
        return await self.request("POST", url, **kwargs)


@pytest.mark.asyncio
async def test_constellation_1hop_trust_failover_failback_and_tombstone(
    async_session_factory: Any,
) -> None:
    now = int(time.time())
    n1 = pqc.sig_keygen()
    n2 = pqc.sig_keygen()
    n99 = pqc.sig_keygen()  # unendorsed 2-hop
    n1_id = pqc.sig_fingerprint_sha384(n1.public_key).hex()
    n2_id = pqc.sig_fingerprint_sha384(n2.public_key).hex()

    srv_a = pqc.sig_keygen()
    srv_a_fp = pqc.sig_fingerprint_sha384(srv_a.public_key).hex()
    srv_b = pqc.sig_keygen()
    srv_b_fp = pqc.sig_fingerprint_sha384(srv_b.public_key).hex()

    n1_url = "https://nexus-1.example.org"
    n2_url = "https://nexus-2.example.org"
    peer_entry = {
        "nexus_id": n2_id,
        "url": n2_url,
        "nexus_sig_pub": base64.b64encode(n2.public_key).decode("ascii"),
        "accept_failover": True,
    }
    roster_n1 = _make_roster_env(
        issuer_pub=n1.public_key,
        issuer_priv=n1.private_key,
        issuer_url=n1_url,
        peers=[peer_entry],
        now=now,
    )
    voucher_n1_for_a = _make_voucher_env(
        issuer_pub=n1.public_key,
        issuer_priv=n1.private_key,
        issuer_url=n1_url,
        domain="alpha.example.test",
        server_fp=srv_a_fp,
        now=now,
    )
    voucher_n2_for_a = _make_voucher_env(
        issuer_pub=n2.public_key,
        issuer_priv=n2.private_key,
        issuer_url=n2_url,
        domain="alpha.example.test",
        server_fp=srv_a_fp,
        now=now,
    )
    voucher_n2_for_b = _make_voucher_env(
        issuer_pub=n2.public_key,
        issuer_priv=n2.private_key,
        issuer_url=n2_url,
        domain="beta.example.test",
        server_fp=srv_b_fp,
        now=now,
    )
    voucher_n99_for_b = _make_voucher_env(
        issuer_pub=n99.public_key,
        issuer_priv=n99.private_key,
        issuer_url="https://nexus-99.example.org",
        domain="beta.example.test",
        server_fp=srv_b_fp,
        now=now,
    )

    stub_http = _StubFederationClient()
    stub_http.responses[f"{n1_url}/api/v1/nexus/info"] = {
        "nexus_id": n1_id,
        "nexus_sig_public_key": base64.b64encode(n1.public_key).decode("ascii"),
        "mesh_roster": roster_n1,
    }
    stub_http.responses[f"{n1_url}/api/v1/nexus/checkin"] = {
        "status": "vouched",
        "voucher": voucher_n1_for_a,
        "mesh_roster": roster_n1,
    }
    stub_http.responses[f"{n2_url}/api/v1/nexus/checkin"] = {
        "status": "vouched",
        "voucher": voucher_n2_for_a,
    }

    class _FakeState:
        pass

    fake_state = _FakeState()
    fake_state.settings = Settings(
        home_domain="alpha.example.test",
        federation_allowlist="nexus-1.example.org,nexus-2.example.org",
        database_url="sqlite+aiosqlite:///:memory:",
    )
    fake_state.server_identity = srv_a
    fake_state.server_sig_fingerprint_sha384 = srv_a_fp
    fake_state.server_sig_public_key_b64 = base64.b64encode(srv_a.public_key).decode("ascii")
    fake_state.federation_client = stub_http

    async with async_session_factory() as db:
        s_cfg = await db.get(ServerSettings, 1)
        if s_cfg is None:
            s_cfg = ServerSettings(
                id=1,
                community_name="Alpha",
                server_sig_public_key=srv_a.public_key,
                federation_enabled=True,
                dm_federation_policy="constellation",
            )
            db.add(s_cfg)
        else:
            s_cfg.federation_enabled = True
            s_cfg.dm_federation_policy = "constellation"
        hub = FederationConstellation(
            id=uuid4(),
            nexus_url=n1_url,
            nexus_id=n1_id,
            pinned_nexus_sig_pub=n1.public_key,
            endorsed_mesh_peers_json=[peer_entry],
            send_telemetry=False,
            list_publicly=False,
            enable_constellation_dms=True,
        )
        db.add(hub)
        await db.commit()
        hub_id = hub.id

        # Strict 1-hop trust: accept voucher from endorsed Nexus 2
        b64_n2 = base64.b64encode(json.dumps(voucher_n2_for_b).encode("utf-8")).decode("ascii")
        verified = await verify_inbound_constellation_voucher(
            db, b64_n2, origin_domain="beta.example.test", expected_key_id=srv_b_fp, now=now
        )
        assert verified["issuer_nexus_id"] == n2_id

        # Strict 1-hop rejection: reject unendorsed 2-hop Nexus 99
        b64_n99 = base64.b64encode(json.dumps(voucher_n99_for_b).encode("utf-8")).decode("ascii")
        with pytest.raises(ValueError, match="neither pinned nor 1-hop endorsed"):
            await verify_inbound_constellation_voucher(
                db, b64_n99, origin_domain="beta.example.test", expected_key_id=srv_b_fp, now=now
            )

        # Outbound domain check allowed in constellation policy with enabled hub
        ok, err = await check_dm_domain_allowed(db, "beta.example.test")
        assert ok is True and err is None

        # Local domain block overrides valid constellation policy!
        db.add(FederatedDomainRule(domain="beta.example.test", rule="block"))
        await db.commit()
        ok_b, err_b = await check_dm_domain_allowed(
            db, "beta.example.test", trust_tier="constellation"
        )
        assert ok_b is False and err_b == "domain_blocked"
        await db.delete(await db.get(FederatedDomainRule, "beta.example.test"))

        # Local suspended peer overrides constellation policy!
        db.add(
            FederatedPeer(
                domain="beta.example.test",
                base_url="https://beta.example.test",
                community_name="Beta",
                server_sig_public_key=srv_b.public_key,
                fingerprint_sha384=srv_b_fp,
                status="suspended",
            )
        )
        await db.commit()
        ok_s, err_s = await check_dm_domain_allowed(
            db, "beta.example.test", trust_tier="constellation"
        )
        assert ok_s is False and err_s == "peer_suspended"
        await db.delete(await db.get(FederatedPeer, "beta.example.test"))
        await db.commit()

    # Auto-failover: take Nexus 1 offline -> Server A fails over to Nexus 2!
    stub_http.fail_prefixes.add(n1_url)
    res_fo = await sync_constellation_hubs(
        fake_state, async_session_factory, now=now, jitter_fn=lambda: 0.0
    )
    assert res_fo["failed_over"] == 1
    assert res_fo["synced"] == 1
    async with async_session_factory() as db:
        hub_row = await db.get(FederationConstellation, hub_id)
        assert hub_row is not None
        assert hub_row.active_failover_url == n2_url
        assert hub_row.active_failover_nexus_id == n2_id
        assert hub_row.cached_voucher_json["voucher"]["issuer_nexus_id"] == n2_id

    # Auto-failback: bring Nexus 1 back -> Server A clears failover cleanly!
    stub_http.fail_prefixes.clear()
    res_fb = await sync_constellation_hubs(
        fake_state, async_session_factory, now=now + 60, jitter_fn=lambda: 0.0
    )
    assert res_fb["failed_back"] == 1
    async with async_session_factory() as db:
        hub_row = await db.get(FederationConstellation, hub_id)
        assert hub_row is not None
        assert hub_row.active_failover_url is None
        assert hub_row.cached_voucher_json["voucher"]["issuer_nexus_id"] == n1_id

    # Non-delist 403 MUST preserve cached voucher and attempt failover (NOT delisted!).
    stub_http.status_overrides[f"{n1_url}/api/v1/nexus/checkin"] = (403, {"detail": "forbidden"})
    res_403 = await sync_constellation_hubs(
        fake_state, async_session_factory, now=now + 90, jitter_fn=lambda: 0.0
    )
    assert res_403["delisted"] == 0
    assert res_403["failed_over"] == 1
    async with async_session_factory() as db:
        hub_row = await db.get(FederationConstellation, hub_id)
        assert hub_row is not None
        assert hub_row.cached_voucher_json is not None
        assert hub_row.last_error != "domain_delisted"

    # Ban tombstone (403 with "delisted" in detail) MUST NOT fail over to Nexus 2!
    stub_http.status_overrides[f"{n1_url}/api/v1/nexus/checkin"] = (
        403,
        {"detail": "domain_delisted"},
    )
    res_ban = await sync_constellation_hubs(
        fake_state, async_session_factory, now=now + 120, jitter_fn=lambda: 0.0
    )
    assert res_ban["delisted"] == 1
    assert res_ban["failed_over"] == 0
    async with async_session_factory() as db:
        hub_row = await db.get(FederationConstellation, hub_id)
        assert hub_row is not None
        assert hub_row.cached_voucher_json is None
        assert hub_row.last_error == "domain_delisted"

    # Expired 1-hop peer (roster_expires_at < now) MUST be rejected and skipped during failover.
    async with async_session_factory() as db:
        hub_row = await db.get(FederationConstellation, hub_id)
        assert hub_row is not None
        hub_row.endorsed_mesh_peers_json = [{**peer_entry, "roster_expires_at": now - 1}]
        await db.commit()
        b64_n2 = base64.b64encode(json.dumps(voucher_n2_for_b).encode("utf-8")).decode("ascii")
        with pytest.raises(ValueError, match="neither pinned nor 1-hop endorsed"):
            await verify_inbound_constellation_voucher(
                db, b64_n2, origin_domain="beta.example.test", expected_key_id=srv_b_fp, now=now
            )
    stub_http.status_overrides.clear()
    stub_http.fail_prefixes.add(n1_url)
    res_exp = await sync_constellation_hubs(
        fake_state, async_session_factory, now=now + 150, jitter_fn=lambda: 0.0
    )
    assert res_exp["failed_over"] == 0

    # sync_constellation_hubs commits bootstrap_hub_identity for an unpinned hub.
    stub_http.fail_prefixes.clear()
    async with async_session_factory() as db:
        await db.delete(await db.get(FederationConstellation, hub_id))
        await db.flush()
        unpinned = FederationConstellation(
            id=uuid4(),
            nexus_url=n1_url,
            nexus_id=None,
            pinned_nexus_sig_pub=None,
            endorsed_mesh_peers_json=[],
            send_telemetry=False,
            list_publicly=False,
            enable_constellation_dms=True,
        )
        db.add(unpinned)
        await db.commit()
        unpinned_id = unpinned.id
    await sync_constellation_hubs(
        fake_state, async_session_factory, now=now + 180, jitter_fn=lambda: 0.0
    )
    async with async_session_factory() as db:
        row_u = await db.get(FederationConstellation, unpinned_id)
        assert row_u is not None
        assert row_u.nexus_id == n1_id
        assert row_u.pinned_nexus_sig_pub == n1.public_key

    # Keep header constant referenced cleanly.
    assert CONSTELLATION_VOUCHER_HEADER == "X-Campfire-Constellation-Voucher"


@pytest.mark.asyncio
async def test_contact_card_pair_lease_isolation_and_reachability(
    async_session_factory: Any,
) -> None:
    import hashlib

    srv_b = pqc.sig_keygen()
    raw_token = "cf-secret-intro-token-phase19"
    token_hash = hashlib.sha384(raw_token.encode("utf-8")).hexdigest().lower()

    async with async_session_factory() as db:
        s_cfg = await db.get(ServerSettings, 1)
        if s_cfg is None:
            s_cfg = ServerSettings(
                id=1,
                community_name="Private Beta",
                server_sig_public_key=srv_b.public_key,
                federation_enabled=True,
                dm_federation_policy="peered_only",
                allow_contact_card_dms=True,
            )
            db.add(s_cfg)
        else:
            s_cfg.federation_enabled = True
            s_cfg.dm_federation_policy = "peered_only"
            s_cfg.allow_contact_card_dms = True

        bob = User(
            id=uuid4(),
            username="bob",
            display_name="Bob",
            home_domain="beta.private",
            is_remote=False,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
            inbound_reachability="constellation_servers",
        )
        charlie = User(
            id=uuid4(),
            username="charlie",
            display_name="Charlie",
            home_domain="beta.private",
            is_remote=False,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
            inbound_reachability="peered_servers",
        )
        db.add_all([bob, charlie])
        await db.flush()

        card = UserContactCard(
            id=uuid4(),
            user_id=bob.id,
            label="Direct Intro",
            intro_token_hash=token_hash,
            max_uses=1,
            uses_count=0,
        )
        db.add(card)
        await db.commit()

        # Read-only peek does not consume uses_count.
        assert await peek_valid_contact_card(db, bob.id, raw_token) is True
        await db.refresh(card)
        assert card.uses_count == 0

        # Create pair-scoped lease ONLY for (bob, alice@alpha.private).
        await upsert_dm_lease(db, bob.id, "alice@alpha.private", "alpha.private")
        await db.commit()

        assert await has_active_dm_lease(db, bob.id, "alice@alpha.private", "alpha.private")
        assert not await has_active_dm_lease(db, bob.id, "eve@alpha.private", "alpha.private")
        assert not await has_active_dm_lease(db, charlie.id, "alice@alpha.private", "alpha.private")

        ok_alice, _ = await check_dm_domain_allowed(
            db,
            "alpha.private",
            trust_tier="lease",
            local_user_id=bob.id,
            peer_handle="alice@alpha.private",
        )
        ok_eve, reason_eve = await check_dm_domain_allowed(
            db,
            "alpha.private",
            trust_tier="lease",
            local_user_id=bob.id,
            peer_handle="eve@alpha.private",
        )
        ok_charlie, reason_charlie = await check_dm_domain_allowed(
            db,
            "alpha.private",
            trust_tier="lease",
            local_user_id=charlie.id,
            peer_handle="alice@alpha.private",
        )
        assert ok_alice is True
        assert ok_eve is False and reason_eve == "peer_not_trusted"
        assert ok_charlie is False and reason_charlie == "peer_not_trusted"

        # Reachability: constellation_servers accepts Constellation & peered, rejects open.
        assert (
            await check_inbound_reachability(
                db, bob, caller_is_remote=True, caller_is_peered=False, caller_is_constellation=True
            )
        ) == (True, None)
        assert (
            await check_inbound_reachability(
                db,
                bob,
                caller_is_remote=True,
                caller_is_peered=False,
                caller_is_constellation=False,
            )
        ) == (False, "constellation_servers_only")
        assert (
            await check_inbound_reachability(
                db,
                bob,
                caller_is_remote=True,
                caller_is_peered=False,
                caller_is_constellation=False,
                intro_token=raw_token,
            )
        ) == (True, None)
        await db.commit()
        await db.refresh(card)
        assert card.uses_count == 1
        assert await peek_valid_contact_card(db, bob.id, raw_token) is False

        # Ensure FederatedDmLease ORM roundtrips cleanly.
        assert (await db.get(ServerSettings, 1)).allow_contact_card_dms is True
        _ = FederatedDmLease


def test_http_admin_constellations_and_s2s_e2e(tmp_path: Path) -> None:
    """HTTP-level tests: Hub CRUD (max 5), settings, /info, 1-hop/2-hop S2S & leases."""
    import asyncio
    import hashlib
    import secrets
    from datetime import UTC, datetime

    from fastapi.testclient import TestClient
    from sqlalchemy.orm import Session as SyncSession

    from campfire_server.db.models import UserIdentityKey
    from campfire_server.federation.crypto import sign_s2s_request
    from campfire_server.main import create_app
    from campfire_server.security.deps import AuthContext, get_current_auth, get_db
    from tests.test_phase165_dm_privacy import (
        _FakeLiveKitService,
        _make_settings,
        _RecordingWsHub,
        _SqliteTestDb,
    )

    db_b = _SqliteTestDb(tmp_path / "beta.db")
    srv_a = pqc.sig_keygen()
    srv_a_fp = pqc.sig_fingerprint_sha384(srv_a.public_key).hex()
    n1 = pqc.sig_keygen()
    n2 = pqc.sig_keygen()
    n99 = pqc.sig_keygen()
    n1_id = pqc.sig_fingerprint_sha384(n1.public_key).hex()
    n2_id = pqc.sig_fingerprint_sha384(n2.public_key).hex()
    now = int(time.time())

    # Seed Server B users (owner/admin, bob, charlie) and ServerSettings.
    with SyncSession(bind=db_b.engine, expire_on_commit=False) as s:
        admin_user = User(
            id=uuid4(),
            username="owner",
            display_name="Owner",
            home_domain="ember.example",
            role="owner",
            is_remote=False,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
        )
        bob = User(
            id=uuid4(),
            username="bob",
            display_name="Bob",
            home_domain="ember.example",
            role="member",
            is_remote=False,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
            inbound_reachability="constellation_servers",
        )
        charlie = User(
            id=uuid4(),
            username="charlie",
            display_name="Charlie",
            home_domain="ember.example",
            role="member",
            is_remote=False,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
            inbound_reachability="peered_servers",
        )
        s.add_all([admin_user, bob, charlie])
        s.flush()
        # Give bob a device key so /users/bob/keys returns a non-empty device list.
        ik = pqc.sig_keygen()
        dk = pqc.kem_keygen()
        dev_id = uuid4()
        from campfire_server.security.tokens import (
            DEVICE_SELF_SIG_DOMAIN,
            build_device_self_sig_message,
        )

        self_sig = pqc.sig_sign(
            ik.private_key,
            build_device_self_sig_message(str(dev_id), ik.public_key, dk.public_key),
            domain_prefix=DEVICE_SELF_SIG_DOMAIN,
        )
        s.add(
            UserIdentityKey(
                user_id=bob.id,
                device_id=dev_id,
                device_label_ciphertext=b"0" * 28,
                ik_sig_pub=ik.public_key,
                dk_kem_pub=dk.public_key,
                device_self_sig=self_sig,
                fingerprint_sha384=pqc.sig_fingerprint_sha384(ik.public_key).hex(),
                created_at=datetime.now(UTC),
            )
        )
        raw_tok = "cf-http-e2e-intro-token-19"
        s.add(
            UserContactCard(
                id=uuid4(),
                user_id=bob.id,
                label="HTTP Intro",
                intro_token_hash=hashlib.sha384(raw_tok.encode("utf-8")).hexdigest().lower(),
                max_uses=2,
                uses_count=0,
            )
        )
        s.commit()

    settings_b = _make_settings(tmp_path, domain="ember.example", uploads_subdir="uploads_b")
    app = create_app(
        settings=settings_b,
        session_factory=db_b.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    app.state.ws_hub = _RecordingWsHub()
    app.state.server_identity = pqc.sig_keygen()
    app.state.server_sig_public_key_b64 = base64.b64encode(
        app.state.server_identity.public_key
    ).decode("ascii")
    app.state.server_sig_fingerprint_sha384 = pqc.sig_fingerprint_sha384(
        app.state.server_identity.public_key
    ).hex()

    # Stub origin discovery for hearth.example (Server A) + Nexus 2 info.
    stub_fed = _StubFederationClient()
    peer_n1_entry = {
        "nexus_id": n1_id,
        "url": "https://nexus-1.example.org",
        "nexus_sig_pub": base64.b64encode(n1.public_key).decode("ascii"),
        "accept_failover": True,
    }
    roster_n2 = _make_roster_env(
        issuer_pub=n2.public_key,
        issuer_priv=n2.private_key,
        issuer_url="https://nexus-2.example.org",
        peers=[peer_n1_entry],
        now=now,
    )
    stub_fed.responses["https://nexus-2.example.org/api/v1/nexus/info"] = {
        "nexus_id": n2_id,
        "nexus_sig_public_key": base64.b64encode(n2.public_key).decode("ascii"),
        "mesh_roster": roster_n2,
    }
    hearth_info = {
        "home_domain": "hearth.example",
        "federation_enabled": True,
        "pqc_suite_version": pqc.PQC_SUITE_VERSION,
        "server_sig_public_key": base64.b64encode(srv_a.public_key).decode("ascii"),
        "server_sig_fingerprint_sha384": srv_a_fp,
        "api_version": settings_b.api_version,
    }
    stub_fed.responses["http://hearth.example/.well-known/campfire"] = {
        "domain": "hearth.example",
        "api_base_url": "http://hearth.example",
        "api_version": settings_b.api_version,
        "pqc_suite_version": pqc.PQC_SUITE_VERSION,
        "server_sig_fingerprint_sha384": srv_a_fp,
        "federation_enabled": True,
    }
    stub_fed.responses["http://hearth.example/api/v1/info"] = hearth_info
    stub_fed.responses["https://hearth.example/.well-known/campfire"] = stub_fed.responses[
        "http://hearth.example/.well-known/campfire"
    ]
    stub_fed.responses["https://hearth.example/api/v1/info"] = hearth_info
    app.state.federation_client = stub_fed

    # Ensure ServerSettings singleton exists.
    with SyncSession(bind=db_b.engine, expire_on_commit=False) as s:
        if s.get(ServerSettings, 1) is None:
            s.add(
                ServerSettings(
                    id=1,
                    community_name="Ember",
                    server_sig_public_key=app.state.server_identity.public_key,
                    federation_enabled=True,
                    dm_federation_policy="peered_only",
                    allow_contact_card_dms=False,
                )
            )
            s.commit()

    admin_ctx = AuthContext(
        user=admin_user,
        session_id=uuid4(),
        device_id=uuid4(),
        role="owner",
        jti="test-jti-owner",
    )

    async def _override_db() -> Any:
        async with db_b.session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_auth] = lambda: admin_ctx

    def _signed_headers(
        method: str,
        path: str,
        body: bytes = b"",
        extra: dict[str, str] | None = None,
    ) -> dict[str, str]:
        hdrs = asyncio.run(
            sign_s2s_request(
                server_sig_priv=srv_a.private_key,
                server_sig_fp_hex=srv_a_fp,
                method=method,
                path_with_query=path,
                origin_domain="hearth.example",
                target_domain="ember.example",
                raw_body=body,
                nonce=secrets.token_urlsafe(18),
            )
        )
        if body:
            hdrs["Content-Type"] = "application/json"
        if extra:
            hdrs.update(extra)
        return hdrs

    try:
        with TestClient(app) as tc:
            # 1. Admin hub CRUD: SSRF reject, max 5 cap, duplicate 409, PATCH & DELETE.
            r_ssrf = tc.post(
                "/api/v1/admin/constellations",
                json={"nexus_url": "http://169.254.169.254/latest", "bootstrap": False},
            )
            assert r_ssrf.status_code == 422

            created_ids: list[str] = []
            for i in range(5):
                r_add = tc.post(
                    "/api/v1/admin/constellations",
                    json={
                        "nexus_url": f"https://hub-{i}.example.org",
                        "bootstrap": False,
                    },
                )
                assert r_add.status_code == 201, r_add.text
                body = r_add.json()
                assert body["send_telemetry"] is False
                assert body["list_publicly"] is False
                assert body["enable_constellation_dms"] is False
                created_ids.append(body["id"])

            r_dup = tc.post(
                "/api/v1/admin/constellations",
                json={"nexus_url": "https://hub-0.example.org", "bootstrap": False},
            )
            assert r_dup.status_code == 409

            r_cap = tc.post(
                "/api/v1/admin/constellations",
                json={"nexus_url": "https://hub-5.example.org", "bootstrap": False},
            )
            assert r_cap.status_code == 400

            for cid in created_ids:
                assert tc.delete(f"/api/v1/admin/constellations/{cid}").status_code == 204

            # 2. Zero-supernode Contact Card lease HTTP flow (NO Nexus configured!).
            r_fed = tc.patch(
                "/api/v1/admin/federation/settings",
                json={"dm_federation_policy": "peered_only", "allow_contact_card_dms": True},
            )
            assert r_fed.status_code == 200
            assert r_fed.json()["allow_contact_card_dms"] is True

            # Unpeered key lookup without intro token -> 403
            p_bob = "/api/v1/federation/users/bob/keys"
            assert tc.get(p_bob, headers=_signed_headers("GET", p_bob)).status_code == 403
            # Key lookup WITH valid intro token for bob -> 200, charlie -> 403
            assert (
                tc.get(
                    p_bob,
                    headers=_signed_headers(
                        "GET", p_bob, extra={"X-Campfire-Intro-Token": raw_tok}
                    ),
                ).status_code
                == 200
            )
            p_charlie = "/api/v1/federation/users/charlie/keys"
            assert (
                tc.get(
                    p_charlie,
                    headers=_signed_headers(
                        "GET", p_charlie, extra={"X-Campfire-Intro-Token": raw_tok}
                    ),
                ).status_code
                == 403
            )

            # Friend request with valid intro_token creates pair lease -> 200
            fr_payload = json.dumps(
                {
                    "action": "request",
                    "from_user_id": str(uuid4()),
                    "from_username": "alice",
                    "from_domain": "hearth.example",
                    "from_display_name": "Alice",
                    "to_username": "bob",
                    "intro_token": raw_tok,
                    "devices": [],
                }
            ).encode("utf-8")
            p_fr = "/api/v1/federation/friend-requests"
            r_fr = tc.post(
                p_fr,
                content=fr_payload,
                headers=_signed_headers("POST", p_fr, fr_payload),
            )
            assert r_fr.status_code == 200, r_fr.text

            # eve@hearth.example -> bob (no lease for eve!) -> 403
            eve_payload = json.dumps(
                {
                    "action": "request",
                    "from_user_id": str(uuid4()),
                    "from_username": "eve",
                    "from_domain": "hearth.example",
                    "from_display_name": "Eve",
                    "to_username": "bob",
                    "devices": [],
                }
            ).encode("utf-8")
            r_eve = tc.post(
                p_fr, content=eve_payload, headers=_signed_headers("POST", p_fr, eve_payload)
            )
            assert r_eve.status_code == 403

            # 3. Cross-Nexus 1-hop vs 2-hop voucher check + /info.
            r_n2 = tc.post(
                "/api/v1/admin/constellations",
                json={
                    "nexus_url": "https://nexus-2.example.org",
                    "enable_constellation_dms": True,
                    "bootstrap": True,
                },
            )
            assert r_n2.status_code == 201, r_n2.text
            assert r_n2.json()["nexus_id"] == n2_id
            assert r_n2.json()["endorsed_mesh_peers_count"] == 1

            r_pol = tc.patch(
                "/api/v1/admin/federation/settings",
                json={"dm_federation_policy": "constellation"},
            )
            assert r_pol.status_code == 200
            info_resp = tc.get("/api/v1/info").json()
            assert info_resp["dm_federation_policy"] == "constellation"
            assert info_resp["allow_contact_card_dms"] is True

            # Unendorsed 2-hop Nexus 99 voucher -> 403
            v99 = _make_voucher_env(
                issuer_pub=n99.public_key,
                issuer_priv=n99.private_key,
                issuer_url="https://nexus-99.example.org",
                domain="hearth.example",
                server_fp=srv_a_fp,
                now=now,
            )
            v99_b64 = base64.b64encode(json.dumps(v99).encode("utf-8")).decode("ascii")
            assert (
                tc.get(
                    p_bob,
                    headers=_signed_headers(
                        "GET", p_bob, extra={CONSTELLATION_VOUCHER_HEADER: v99_b64}
                    ),
                ).status_code
                == 403
            )

            # Endorsed 1-hop Nexus 1 voucher -> 200
            v1 = _make_voucher_env(
                issuer_pub=n1.public_key,
                issuer_priv=n1.private_key,
                issuer_url="https://nexus-1.example.org",
                domain="hearth.example",
                server_fp=srv_a_fp,
                now=now,
            )
            v1_b64 = base64.b64encode(json.dumps(v1).encode("utf-8")).decode("ascii")
            assert (
                tc.get(
                    p_bob,
                    headers=_signed_headers(
                        "GET", p_bob, extra={CONSTELLATION_VOUCHER_HEADER: v1_b64}
                    ),
                ).status_code
                == 200
            )
            # require_peered=True gossip endpoint rejects Constellation caller -> 403
            p_gossip = "/api/v1/federation/directory"
            assert (
                tc.get(
                    p_gossip,
                    headers=_signed_headers(
                        "GET", p_gossip, extra={CONSTELLATION_VOUCHER_HEADER: v1_b64}
                    ),
                ).status_code
                == 403
            )

            # Dual-key MITM guard: valid 1-hop voucher with attacker api_base_url whose key
            # disagrees with origin_domain's .well-known /api/v1/info MUST return 401.
            attacker = pqc.sig_keygen()
            attacker_fp = pqc.sig_fingerprint_sha384(attacker.public_key).hex()
            stub_fed.responses["https://evil-mitm.example/.well-known/campfire"] = {
                "domain": "hearth.example",
                "api_base_url": "https://evil-mitm.example",
                "api_version": settings_b.api_version,
                "pqc_suite_version": pqc.PQC_SUITE_VERSION,
                "server_sig_fingerprint_sha384": attacker_fp,
                "federation_enabled": True,
            }
            stub_fed.responses["https://evil-mitm.example/api/v1/info"] = {
                "home_domain": "hearth.example",
                "federation_enabled": True,
                "pqc_suite_version": pqc.PQC_SUITE_VERSION,
                "server_sig_public_key": base64.b64encode(attacker.public_key).decode("ascii"),
                "server_sig_fingerprint_sha384": attacker_fp,
                "api_version": settings_b.api_version,
            }
            mitm_voucher = {
                "v": 1,
                "issuer_nexus_id": n1_id,
                "issuer_nexus_url": "https://nexus-1.example.org",
                "domain": "hearth.example",
                "community_id": None,
                "api_base_url": "https://evil-mitm.example",
                "server_sig_fingerprint_sha384": attacker_fp,
                "issued_at": now - 10,
                "expires_at": now + 3600,
            }
            mitm_env = {
                "voucher": mitm_voucher,
                "signature": _sign_json(
                    n1.private_key, mitm_voucher, pqc.CONSTELLATION_VOUCHER_SIG_DOMAIN
                ),
            }
            mitm_b64 = base64.b64encode(json.dumps(mitm_env).encode("utf-8")).decode("ascii")
            mitm_hdrs = asyncio.run(
                sign_s2s_request(
                    server_sig_priv=attacker.private_key,
                    server_sig_fp_hex=attacker_fp,
                    method="GET",
                    path_with_query=p_bob,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    raw_body=b"",
                    nonce=secrets.token_urlsafe(18),
                )
            )
            mitm_hdrs[CONSTELLATION_VOUCHER_HEADER] = mitm_b64
            assert tc.get(p_bob, headers=mitm_hdrs).status_code == 401

            # Restore peered_only + allow_contact_card_dms for anti-enum & non-request 403 checks.
            assert (
                tc.patch(
                    "/api/v1/admin/federation/settings",
                    json={"dm_federation_policy": "peered_only", "allow_contact_card_dms": True},
                ).status_code
                == 200
            )
            p_missing = "/api/v1/federation/users/nobody_here/keys"
            # Under lease tier (bob has active lease from hearth.example), missing user -> 403.
            r_miss_lease = tc.get(p_missing, headers=_signed_headers("GET", p_missing))
            r_charlie_lease = tc.get(p_charlie, headers=_signed_headers("GET", p_charlie))
            assert r_miss_lease.status_code == 403
            assert r_charlie_lease.status_code == 403
            assert r_miss_lease.json()["detail"] == r_charlie_lease.json()["detail"]

            # contact_card_intro with non-request action returns 403 valid_contact_card_required.
            bad_action_payload = json.dumps(
                {
                    "action": "remove",
                    "from_user_id": str(uuid4()),
                    "from_username": "mallory",
                    "from_domain": "hearth.example",
                    "from_display_name": "Mallory",
                    "to_username": "bob",
                    "intro_token": raw_tok,
                    "devices": [],
                }
            ).encode("utf-8")
            with SyncSession(bind=db_b.engine, expire_on_commit=False) as s:
                s.query(FederatedDmLease).delete()
                s.commit()
            r_bad_act = tc.post(
                p_fr,
                content=bad_action_payload,
                headers=_signed_headers("POST", p_fr, bad_action_payload),
            )
            assert r_bad_act.status_code == 403
            assert r_bad_act.json()["detail"] == "valid_contact_card_required"
            # Under contact_card_intro, missing user returns uniform 403 peer_not_trusted (RM-4).
            r_miss_cc = tc.get(
                p_missing,
                headers=_signed_headers(
                    "GET", p_missing, extra={"X-Campfire-Intro-Token": raw_tok}
                ),
            )
            assert r_miss_cc.status_code == 403
            assert r_miss_cc.json()["detail"] == "peer_not_trusted"
    finally:
        db_b.dispose()


@pytest.mark.asyncio
async def test_dm_trust_info_lease_precedence_and_expiry(async_session_factory: Any) -> None:
    from datetime import UTC, datetime, timedelta

    from campfire_server.routers.dms import _resolve_dm_trust_info

    srv = pqc.sig_keygen()
    async with async_session_factory() as db:
        db.add(
            ServerSettings(
                id=1,
                community_name="Alpha",
                server_sig_public_key=srv.public_key,
                federation_enabled=True,
                dm_federation_policy="constellation",
                allow_contact_card_dms=True,
            )
        )
        alice = User(
            id=uuid4(),
            username="alice",
            display_name="Alice",
            home_domain="alpha.example",
            is_remote=False,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
        )
        bob = User(
            id=uuid4(),
            username="bob",
            display_name="Bob",
            home_domain="beta.example",
            is_remote=True,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
        )
        db.add_all([alice, bob])
        await db.flush()

        # Without lease under constellation policy -> ("constellation", False)
        assert await _resolve_dm_trust_info(db, alice.id, bob, is_group=False) == (
            "constellation",
            False,
        )
        # Active lease takes precedence over constellation policy -> ("lease", False)
        lease = FederatedDmLease(
            id=uuid4(),
            local_user_id=alice.id,
            peer_handle="bob@beta.example",
            peer_domain="beta.example",
            source="contact_card",
            expires_at=datetime.now(UTC) + timedelta(hours=1),
        )
        db.add(lease)
        await db.commit()
        assert await _resolve_dm_trust_info(db, alice.id, bob, is_group=False) == (
            "lease",
            False,
        )
        # Phase 28 (CF-1): Active lease stays reported even when allow_contact_card_dms is disabled.
        s_cfg = await db.get(ServerSettings, 1)
        s_cfg.allow_contact_card_dms = False
        await db.commit()
        assert await _resolve_dm_trust_info(db, alice.id, bob, is_group=False) == (
            "lease",
            False,
        )
        s_cfg.allow_contact_card_dms = True
        # Expired lease falls back to constellation policy -> ("constellation", False)
        lease.expires_at = datetime.now(UTC) - timedelta(seconds=5)
        await db.commit()
        assert await _resolve_dm_trust_info(db, alice.id, bob, is_group=False) == (
            "constellation",
            False,
        )


def test_h1_call_guard_stream_voucher_domain_mismatch_and_lease_revocation(
    tmp_path: Path,
) -> None:
    """Wave H1 regression: peered-only DM calls, signed_s2s_stream voucher,
    shadow-user domain mismatch 502, and two-sided Contact Card lease lifecycle."""
    import asyncio
    import hashlib
    import secrets
    from datetime import UTC, datetime

    from fastapi.testclient import TestClient
    from sqlalchemy.orm import Session as SyncSession

    from campfire_server.db.models import UserIdentityKey
    from campfire_server.federation.crypto import make_federated_dm_id, sign_s2s_request
    from campfire_server.federation.service import signed_s2s_stream
    from campfire_server.main import create_app
    from campfire_server.security.deps import AuthContext, get_current_auth, get_db
    from tests.test_phase165_dm_privacy import (
        _FakeLiveKitService,
        _make_settings,
        _RecordingWsHub,
        _SqliteTestDb,
    )

    db_b = _SqliteTestDb(tmp_path / "h1_beta.db")
    srv_a = pqc.sig_keygen()
    srv_a_fp = pqc.sig_fingerprint_sha384(srv_a.public_key).hex()
    n1 = pqc.sig_keygen()
    n1_id = pqc.sig_fingerprint_sha384(n1.public_key).hex()
    now = int(time.time())

    with SyncSession(bind=db_b.engine, expire_on_commit=False) as s:
        bob = User(
            id=uuid4(),
            username="bob",
            display_name="Bob",
            home_domain="ember.example",
            role="member",
            is_remote=False,
            is_bot=False,
            auth_salt=b"0" * 16,
            password_hash="x",
            recovery_salt=b"0" * 16,
            recovery_auth_hash="x",
            inbound_reachability="constellation_servers",
        )
        s.add(bob)
        s.flush()
        ik = pqc.sig_keygen()
        dk = pqc.kem_keygen()
        dev_id = uuid4()
        from campfire_server.security.tokens import (
            DEVICE_SELF_SIG_DOMAIN,
            build_device_self_sig_message,
        )

        self_sig = pqc.sig_sign(
            ik.private_key,
            build_device_self_sig_message(str(dev_id), ik.public_key, dk.public_key),
            domain_prefix=DEVICE_SELF_SIG_DOMAIN,
        )
        s.add(
            UserIdentityKey(
                user_id=bob.id,
                device_id=dev_id,
                device_label_ciphertext=b"0" * 28,
                ik_sig_pub=ik.public_key,
                dk_kem_pub=dk.public_key,
                device_self_sig=self_sig,
                fingerprint_sha384=pqc.sig_fingerprint_sha384(ik.public_key).hex(),
                created_at=datetime.now(UTC),
            )
        )
        raw_tok = "cf-h1-intro-token-secret"
        s.add(
            UserContactCard(
                id=uuid4(),
                user_id=bob.id,
                label="H1 Card",
                intro_token_hash=hashlib.sha384(raw_tok.encode("utf-8")).hexdigest().lower(),
                max_uses=5,
                uses_count=0,
            )
        )
        s.commit()
        bob_id = bob.id

    settings_b = _make_settings(tmp_path, domain="ember.example", uploads_subdir="uploads_h1")
    app = create_app(
        settings=settings_b,
        session_factory=db_b.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    app.state.ws_hub = _RecordingWsHub()
    app.state.server_identity = pqc.sig_keygen()
    app.state.server_sig_public_key_b64 = base64.b64encode(
        app.state.server_identity.public_key
    ).decode("ascii")
    app.state.server_sig_fingerprint_sha384 = pqc.sig_fingerprint_sha384(
        app.state.server_identity.public_key
    ).hex()

    captured_headers: list[dict[str, str]] = []

    class _CapturingClient(_StubFederationClient):
        async def request(self, method: str, url: str, **kwargs: Any) -> FederationHttpResponse:
            hdrs = kwargs.get("headers") or {}
            if hdrs:
                captured_headers.append(dict(hdrs))
            return await super().request(method, url, **kwargs)

    stub_fed = _CapturingClient()
    hearth_info = {
        "home_domain": "hearth.example",
        "federation_enabled": True,
        "pqc_suite_version": pqc.PQC_SUITE_VERSION,
        "server_sig_public_key": base64.b64encode(srv_a.public_key).decode("ascii"),
        "server_sig_fingerprint_sha384": srv_a_fp,
        "api_version": settings_b.api_version,
    }
    stub_fed.responses["http://hearth.example/.well-known/campfire"] = {
        "domain": "hearth.example",
        "api_base_url": "http://hearth.example",
        "api_version": settings_b.api_version,
        "pqc_suite_version": pqc.PQC_SUITE_VERSION,
        "server_sig_fingerprint_sha384": srv_a_fp,
        "federation_enabled": True,
    }
    stub_fed.responses["http://hearth.example/api/v1/info"] = hearth_info
    stub_fed.responses["https://hearth.example/.well-known/campfire"] = stub_fed.responses[
        "http://hearth.example/.well-known/campfire"
    ]
    stub_fed.responses["https://hearth.example/api/v1/info"] = hearth_info
    stub_fed.responses["http://hearth.example/api/v1/federation/dms/att-1"] = {"ok": True}
    stub_fed.responses["https://hearth.example/api/v1/federation/dms/att-1"] = {"ok": True}
    app.state.federation_client = stub_fed

    v_env = _make_voucher_env(
        issuer_pub=n1.public_key,
        issuer_priv=n1.private_key,
        issuer_url="https://nexus-1.example.org",
        domain="ember.example",
        server_fp=app.state.server_sig_fingerprint_sha384,
        now=now,
    )
    with SyncSession(bind=db_b.engine, expire_on_commit=False) as s:
        s.add(
            ServerSettings(
                id=1,
                community_name="Ember",
                server_sig_public_key=app.state.server_identity.public_key,
                federation_enabled=True,
                dm_federation_policy="constellation",
                allow_contact_card_dms=True,
            )
        )
        s.add(
            FederationConstellation(
                id=uuid4(),
                nexus_url="https://nexus-1.example.org",
                nexus_id=n1_id,
                pinned_nexus_sig_pub=n1.public_key,
                endorsed_mesh_peers_json=[],
                send_telemetry=False,
                list_publicly=False,
                enable_constellation_dms=True,
                cached_voucher_json=v_env,
            )
        )
        s.commit()

    def _signed_headers(
        method: str, path: str, body: bytes = b"", extra: dict[str, str] | None = None
    ) -> dict[str, str]:
        hdrs = asyncio.run(
            sign_s2s_request(
                server_sig_priv=srv_a.private_key,
                server_sig_fp_hex=srv_a_fp,
                method=method,
                path_with_query=path,
                origin_domain="hearth.example",
                target_domain="ember.example",
                raw_body=body,
                nonce=secrets.token_urlsafe(18),
            )
        )
        if body:
            hdrs["Content-Type"] = "application/json"
        if extra:
            hdrs.update(extra)
        return hdrs

    async def _override_db() -> Any:
        async with db_b.session_factory() as s:
            yield s

    app.dependency_overrides[get_db] = _override_db
    app.dependency_overrides[get_current_auth] = lambda: AuthContext(
        user=bob, session_id=uuid4(), device_id=uuid4(), role="member", jti="bob-h1"
    )

    try:
        with TestClient(app) as tc:
            # 1. Inbound non-peered DM call signal MUST be rejected (403 require_peered=True).
            v_a = _make_voucher_env(
                issuer_pub=n1.public_key,
                issuer_priv=n1.private_key,
                issuer_url="https://nexus-1.example.org",
                domain="hearth.example",
                server_fp=srv_a_fp,
                now=now,
            )
            v_a_b64 = base64.b64encode(json.dumps(v_a).encode("utf-8")).decode("ascii")
            call_body = json.dumps(
                {
                    "action": "ring",
                    "dm_id": str(make_federated_dm_id("alice@hearth.example", "bob@ember.example")),
                    "call_id": str(uuid4()),
                    "call_type": "audio",
                    "from_handle": "alice@hearth.example",
                    "to_username": "bob",
                    "host_domain": "hearth.example",
                }
            ).encode("utf-8")
            p_call = "/api/v1/federation/dm/call/signal"
            r_call = tc.post(
                p_call,
                content=call_body,
                headers=_signed_headers(
                    "POST", p_call, call_body, extra={CONSTELLATION_VOUCHER_HEADER: v_a_b64}
                ),
            )
            assert r_call.status_code == 403

            # 2. signed_s2s_stream attaches Constellation voucher for non-peered target.
            async def _check_stream() -> None:
                async with db_b.session_factory() as s:
                    await signed_s2s_stream(
                        app.state,
                        s,
                        target_domain="hearth.example",
                        method="GET",
                        endpoint_path="/api/v1/federation/dms/att-1",
                    )

            captured_headers.clear()
            asyncio.run(_check_stream())
            assert any(CONSTELLATION_VOUCHER_HEADER in h for h in captured_headers)

            # 3. Inbound friend remove revokes existing FederatedDmLease for pair.
            with SyncSession(bind=db_b.engine, expire_on_commit=False) as s:
                s.add(
                    FederatedDmLease(
                        id=uuid4(),
                        local_user_id=bob_id,
                        peer_handle="alice@hearth.example",
                        peer_domain="hearth.example",
                        source="contact_card",
                    )
                )
                s.commit()
            rm_body = json.dumps(
                {
                    "action": "remove",
                    "from_username": "alice",
                    "from_domain": "hearth.example",
                    "to_username": "bob",
                }
            ).encode("utf-8")
            r_rm = tc.post(
                "/api/v1/federation/friend-requests",
                content=rm_body,
                headers=_signed_headers(
                    "POST",
                    "/api/v1/federation/friend-requests",
                    rm_body,
                    extra={CONSTELLATION_VOUCHER_HEADER: v_a_b64},
                ),
            )
            assert r_rm.status_code == 200
            with SyncSession(bind=db_b.engine, expire_on_commit=False) as s:
                assert (
                    s.query(FederatedDmLease)
                    .filter(
                        FederatedDmLease.local_user_id == bob_id,
                        FederatedDmLease.peer_handle == "alice@hearth.example",
                    )
                    .count()
                    == 0
                )

            # 4. Outbound fetch_and_sync_remote_user rejects mismatched home_domain with 502.
            stub_fed.responses["http://hearth.example/api/v1/federation/users/mallory/keys"] = {
                "user_id": str(uuid4()),
                "username": "admin",
                "home_domain": "victim.example",
                "devices": [],
            }
            stub_fed.responses["https://hearth.example/api/v1/federation/users/mallory/keys"] = (
                stub_fed.responses["http://hearth.example/api/v1/federation/users/mallory/keys"]
            )
            r_bad_user = tc.post(
                "/api/v1/friends/request",
                json={"handle": "mallory@hearth.example"},
            )
            assert r_bad_user.status_code == 502
    finally:
        db_b.dispose()

"""Phase 22 Wave 22.1 tests: federation discoverability, Hop-1 toggle & guest scope pruning."""

from __future__ import annotations

import base64
import hashlib
import secrets
import time
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from campfire_server.config import Settings
from campfire_server.db.models import (
    FederatedPeer,
    FederationConstellation,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.federation.constellation import (
    get_advertised_constellation_nexus_ids,
    verify_inbound_constellation_voucher,
)
from campfire_server.federation.crypto import (
    S2S_HEADER_KEY_ID,
    S2S_HEADER_NONCE,
    S2S_HEADER_ORIGIN,
    S2S_HEADER_SIGNATURE,
    S2S_HEADER_TARGET,
    S2S_HEADER_TIMESTAMP,
    build_s2s_canonical_bytes,
)
from campfire_server.main import create_app, reap_expired_guest_grants
from campfire_server.pqc import (
    CONSTELLATION_VOUCHER_SIG_DOMAIN,
    FED_S2S_SIG_DOMAIN,
    canonical_json_compact,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import LiveKitService
from campfire_server.routers.federation import (
    _get_guest_channel_scope,
    _get_guest_channel_scopes,
    _set_guest_channel_scope,
)
from tests.test_phase16_scale_pq_and_workers import (
    _make_sqlite_async_factory,
    _register_user_with_device,
)


class _NoopLk(LiveKitService):
    def __init__(self, cfg: Settings) -> None:
        super().__init__(cfg)


def _signed_s2s_headers(
    method: str,
    path: str,
    *,
    origin_domain: str,
    priv_key: bytes,
    key_id: str,
    target_domain: str = "home22.local",
    body: bytes = b"",
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    ts = str(int(time.time()))
    nonce = secrets.token_urlsafe(24)
    msg = build_s2s_canonical_bytes(
        method=method,
        path_with_query=path,
        origin_domain=origin_domain,
        target_domain=target_domain,
        timestamp=ts,
        nonce=nonce,
        raw_body=body,
    )
    sig = sig_sign(priv_key, msg, domain_prefix=FED_S2S_SIG_DOMAIN)
    headers = {
        S2S_HEADER_ORIGIN: origin_domain,
        S2S_HEADER_TARGET: target_domain,
        S2S_HEADER_KEY_ID: key_id,
        S2S_HEADER_TIMESTAMP: ts,
        S2S_HEADER_NONCE: nonce,
        S2S_HEADER_SIGNATURE: base64.b64encode(sig).decode("ascii"),
    }
    if extra:
        headers.update(extra)
    return headers


def test_alembic_0032_upgrade_downgrade_roundtrip(tmp_path: Path) -> None:
    db_file = tmp_path / "mig_0032.db"
    server_root = Path(__file__).resolve().parents[1]
    cfg = Config(str(server_root / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")
    cfg.set_main_option("script_location", str(server_root / "alembic"))

    command.upgrade(cfg, "head")
    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    assert "default_federation_discoverability" in {
        c["name"] for c in insp.get_columns("server_settings")
    }
    assert "federation_discoverability" in {c["name"] for c in insp.get_columns("users")}
    assert "trust_hop1_vouchers" in {
        c["name"] for c in insp.get_columns("federation_constellations")
    }

    command.downgrade(cfg, "0031_phase19_constellation_and_leases")
    insp2 = inspect(eng)
    assert "default_federation_discoverability" not in {
        c["name"] for c in insp2.get_columns("server_settings")
    }
    assert "federation_discoverability" not in {c["name"] for c in insp2.get_columns("users")}
    assert "trust_hop1_vouchers" not in {
        c["name"] for c in insp2.get_columns("federation_constellations")
    }

    command.upgrade(cfg, "head")
    eng.dispose()


def test_discoverability_uniform_403_and_lookup_rate_limit(tmp_path: Path) -> None:
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "p22_disc.db")
    try:
        cfg = Settings(
            dev_mode=False,
            secret_key=secrets.token_hex(32),
            livekit_api_key="lk_p22_key",
            livekit_api_secret="lk_p22_secret_minimum_len_1234567890",
            uploads_dir=tmp_path / "up",
            home_domain="home22.local",
            require_invite=True,
        )
        app = create_app(
            settings=cfg, session_factory=async_factory, livekit_service=_NoopLk(cfg)
        )
        open_kp = sig_keygen()
        open_pub, open_priv = open_kp.public_key, open_kp.private_key
        open_fp = sig_fingerprint_sha384(open_pub).hex()
        peer_kp = sig_keygen()
        peer_pub, peer_priv = peer_kp.public_key, peer_kp.private_key
        peer_fp = sig_fingerprint_sha384(peer_pub).hex()

        class _FakeFedClient:
            async def request(self, method: str, url: str, **kwargs):
                del method, kwargs
                import json

                class _Resp:
                    status_code = 200
                    headers = {"content-type": "application/json"}
                    content = json.dumps(
                        {
                            "domain": "open22.example",
                            "api_base_url": "https://open22.example",
                            "api_version": "1",
                            "pqc_suite_version": "mlkem768-mldsa65-aes256gcm-v1",
                            "server_sig_fingerprint_sha384": open_fp,
                            "server_sig_public_key": base64.b64encode(open_pub).decode("ascii"),
                            "home_domain": "open22.example",
                            "federation_enabled": True,
                        }
                    ).encode("utf-8")

                assert "open22.example" in url
                return _Resp()

            async def aclose(self) -> None:
                return None

        app.state.federation_client = _FakeFedClient()

        with TestClient(app) as client:
            owner = _register_user_with_device(
                client, sync_factory, username="alice22", role="owner"
            )
            bob = _register_user_with_device(
                client, sync_factory, username="bob22", role="member"
            )

            # Configure open federation policy + peered server.
            with sync_factory() as db:
                scfg = db.get(ServerSettings, 1)
                assert scfg is not None
                scfg.federation_enabled = True
                scfg.dm_federation_policy = "open"
                scfg.default_federation_discoverability = "anyone"
                db.add(
                    FederatedPeer(
                        domain="peered22.example",
                        base_url="https://peered22.example",
                        community_name="Peered 22",
                        server_sig_public_key=peer_pub,
                        fingerprint_sha384=peer_fp,
                        status="peered",
                    )
                )
                # Ensure alice22 has a valid self-signed device key row
                u_a = db.get(User, owner["user_id"])
                assert u_a is not None
                ik = db.execute(
                    select(UserIdentityKey).where(UserIdentityKey.user_id == owner["user_id"])
                ).scalar_one()
                del ik
                db.commit()

            # Phase 28 (CF-2): alice22 defaults to peered_servers -> auto-coupled leases_only.
            r_me = client.get("/api/v1/users/me", headers=owner["headers"])
            assert r_me.status_code == 200
            assert r_me.json()["inbound_reachability"] == "peered_servers"
            assert r_me.json()["federation_discoverability"] == "leases_only"
            assert r_me.json()["federation_discoverability_override"] is False

            r_a = client.put(
                "/api/v1/users/me/federation-discoverability",
                headers=owner["headers"],
                json={"federation_discoverability": "anyone"},
            )
            assert r_a.status_code == 200, r_a.text
            assert r_a.json()["federation_discoverability"] == "anyone"

            r_b = client.put(
                "/api/v1/users/me/federation-discoverability",
                headers=bob["headers"],
                json={"federation_discoverability": "leases_only"},
            )
            assert r_b.status_code == 200, r_b.text

            # Open peer can see alice22 (anyone), gets uniform 403 peer_not_trusted for bob22
            # AND for missing user (zero 404 vs 403 oracle!).
            p_alice = "/api/v1/federation/users/alice22/keys"
            p_bob = "/api/v1/federation/users/bob22/keys"
            p_miss = "/api/v1/federation/users/doesnotexist22/keys"
            r_ok = client.get(
                p_alice,
                headers=_signed_s2s_headers(
                    "GET",
                    p_alice,
                    origin_domain="open22.example",
                    priv_key=open_priv,
                    key_id=open_fp,
                ),
            )
            assert r_ok.status_code == 200, r_ok.text

            r_bob_open = client.get(
                p_bob,
                headers=_signed_s2s_headers(
                    "GET", p_bob, origin_domain="open22.example", priv_key=open_priv, key_id=open_fp
                ),
            )
            r_miss_open = client.get(
                p_miss,
                headers=_signed_s2s_headers(
                    "GET",
                    p_miss,
                    origin_domain="open22.example",
                    priv_key=open_priv,
                    key_id=open_fp,
                ),
            )
            assert r_bob_open.status_code == 403
            assert r_miss_open.status_code == 403
            assert r_bob_open.json()["detail"] == "peer_not_trusted"
            assert r_miss_open.json()["detail"] == "peer_not_trusted"

            # Peered server also gets uniform 403 peer_not_trusted on leases_only & missing user
            # (both /keys and /avatar).
            r_bob_peer = client.get(
                p_bob,
                headers=_signed_s2s_headers(
                    "GET",
                    p_bob,
                    origin_domain="peered22.example",
                    priv_key=peer_priv,
                    key_id=peer_fp,
                ),
            )
            r_miss_peer = client.get(
                p_miss,
                headers=_signed_s2s_headers(
                    "GET",
                    p_miss,
                    origin_domain="peered22.example",
                    priv_key=peer_priv,
                    key_id=peer_fp,
                ),
            )
            assert r_bob_peer.status_code == r_miss_peer.status_code == 403
            assert r_bob_peer.json()["detail"] == r_miss_peer.json()["detail"] == "peer_not_trusted"

            p_av_miss = "/api/v1/federation/users/doesnotexist22/avatar"
            r_av_miss = client.get(
                p_av_miss,
                headers=_signed_s2s_headers(
                    "GET",
                    p_av_miss,
                    origin_domain="peered22.example",
                    priv_key=peer_priv,
                    key_id=peer_fp,
                ),
            )
            assert r_av_miss.status_code == 403
            assert r_av_miss.json()["detail"] == "peer_not_trusted"

            # Server ceiling: setting default_federation_discoverability='constellation' blocks
            # open peer from looking up alice22 even though alice22 chose 'anyone'.
            r_patch = client.patch(
                "/api/v1/admin/federation/settings",
                headers=owner["headers"],
                json={"default_federation_discoverability": "constellation"},
            )
            assert r_patch.status_code == 200, r_patch.text
            assert r_patch.json()["default_federation_discoverability"] == "constellation"

            r_alice_capped = client.get(
                p_alice,
                headers=_signed_s2s_headers(
                    "GET",
                    p_alice,
                    origin_domain="open22.example",
                    priv_key=open_priv,
                    key_id=open_fp,
                ),
            )
            assert r_alice_capped.status_code == 403
            assert r_alice_capped.json()["detail"] == "peer_not_trusted"

            # Per-origin lookup rate limit (60/60s) returns 429 on 61st call.
            for _ in range(58):
                client.get(
                    p_miss,
                    headers=_signed_s2s_headers(
                        "GET",
                        p_miss,
                        origin_domain="peered22.example",
                        priv_key=peer_priv,
                        key_id=peer_fp,
                    ),
                )
            r_61 = client.get(
                p_miss,
                headers=_signed_s2s_headers(
                    "GET",
                    p_miss,
                    origin_domain="peered22.example",
                    priv_key=peer_priv,
                    key_id=peer_fp,
                ),
            )
            assert r_61.status_code == 429
    finally:
        eng.dispose()


def test_hop1_voucher_toggle_and_endorsed_peers_api(tmp_path: Path) -> None:
    import asyncio

    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "p22_hop1.db")
    try:
        cfg = Settings(
            dev_mode=False,
            secret_key=secrets.token_hex(32),
            livekit_api_key="lk_p22_key",
            livekit_api_secret="lk_p22_secret_minimum_len_1234567890",
            uploads_dir=tmp_path / "up",
            home_domain="home22.local",
            require_invite=True,
        )
        app = create_app(
            settings=cfg, session_factory=async_factory, livekit_service=_NoopLk(cfg)
        )
        hub0_kp = sig_keygen()
        hub0_pub, hub0_priv = hub0_kp.public_key, hub0_kp.private_key
        hub0_id = hashlib.sha384(hub0_pub).hexdigest()
        hub1_kp = sig_keygen()
        hub1_pub, hub1_priv = hub1_kp.public_key, hub1_kp.private_key
        hub1_id = hashlib.sha384(hub1_pub).hexdigest()
        srv_kp = sig_keygen()
        srv_pub = srv_kp.public_key
        srv_fp = hashlib.sha384(srv_pub).hexdigest()
        now = int(time.time())

        def _make_voucher(issuer_id: str, issuer_priv: bytes) -> str:
            import json

            voucher = {
                "v": 1,
                "issuer_nexus_id": issuer_id,
                "issuer_nexus_url": "https://nexus0.example",
                "domain": "remote22.example",
                "server_sig_fingerprint_sha384": srv_fp,
                "api_base_url": "https://remote22.example",
                "issued_at": now - 10,
                "expires_at": now + 3600,
            }
            sig = sig_sign(
                issuer_priv,
                canonical_json_compact(voucher).encode("utf-8"),
                domain_prefix=CONSTELLATION_VOUCHER_SIG_DOMAIN,
            )
            env = {"voucher": voucher, "signature": base64.b64encode(sig).decode("ascii")}
            return base64.b64encode(
                json.dumps(env, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).decode("ascii")

        with TestClient(app) as client:
            owner = _register_user_with_device(
                client, sync_factory, username="hopowner", role="owner"
            )
            hub_id = uuid4()
            with sync_factory() as db:
                db.add(
                    FederationConstellation(
                        id=hub_id,
                        nexus_url="https://nexus0.example",
                        nexus_id=hub0_id,
                        pinned_nexus_sig_pub=hub0_pub,
                        endorsed_mesh_peers_json=[
                            {
                                "nexus_id": hub1_id,
                                "url": "https://nexus1.example",
                                "nexus_sig_pub": base64.b64encode(hub1_pub).decode("ascii"),
                                "accept_failover": True,
                                "roster_expires_at": now + 3600,
                            }
                        ],
                        enable_constellation_dms=True,
                        trust_hop1_vouchers=True,
                    )
                )
                db.commit()

            # API returns trust_hop1_vouchers & sanitized endorsed_mesh_peers (no pubkey!).
            r_list = client.get("/api/v1/admin/constellations", headers=owner["headers"])
            assert r_list.status_code == 200
            hub_json = r_list.json()[0]
            assert hub_json["trust_hop1_vouchers"] is True
            assert len(hub_json["endorsed_mesh_peers"]) == 1
            assert hub_json["endorsed_mesh_peers"][0]["nexus_id"] == hub1_id
            assert "nexus_sig_pub" not in hub_json["endorsed_mesh_peers"][0]

            # With trust_hop1_vouchers=True: Hop-1 advertised & accepted.
            v_hop0 = _make_voucher(hub0_id, hub0_priv)
            v_hop1 = _make_voucher(hub1_id, hub1_priv)

            async def _check_both(expect_hop1: bool) -> None:
                async with async_factory() as db:
                    ids = await get_advertised_constellation_nexus_ids(db, now=now)
                    assert hub0_id in ids
                    assert (hub1_id in ids) is expect_hop1
                    await verify_inbound_constellation_voucher(
                        db,
                        v_hop0,
                        origin_domain="remote22.example",
                        expected_key_id=srv_fp,
                        now=now,
                    )
                    if expect_hop1:
                        await verify_inbound_constellation_voucher(
                            db,
                            v_hop1,
                            origin_domain="remote22.example",
                            expected_key_id=srv_fp,
                            now=now,
                        )
                    else:
                        import pytest

                        with pytest.raises(ValueError, match="neither pinned nor 1-hop"):
                            await verify_inbound_constellation_voucher(
                                db,
                                v_hop1,
                                origin_domain="remote22.example",
                                expected_key_id=srv_fp,
                                now=now,
                            )

            asyncio.run(_check_both(True))

            # Toggle trust_hop1_vouchers=False via PATCH API -> Hop-1 omitted & rejected!
            r_patch = client.patch(
                f"/api/v1/admin/constellations/{hub_id}",
                headers=owner["headers"],
                json={"trust_hop1_vouchers": False},
            )
            assert r_patch.status_code == 200
            assert r_patch.json()["trust_hop1_vouchers"] is False
            asyncio.run(_check_both(False))
    finally:
        eng.dispose()


def test_low8_guest_channel_scopes_pruned_in_background_reaper(tmp_path: Path) -> None:
    import asyncio

    eng, _sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "p22_gscope.db")
    try:

        async def _run() -> None:
            class _State:
                pass

            st = _State()
            sid_old = uuid4()
            sid_live = uuid4()
            ch = uuid4()
            await _set_guest_channel_scope(
                st, sid_old, ch, datetime.now(UTC) - timedelta(seconds=5)
            )
            await _set_guest_channel_scope(
                st, sid_live, ch, datetime.now(UTC) + timedelta(minutes=5)
            )

            # Accessing _get_guest_channel_scopes does NOT run an O(n) prune loop anymore.
            assert str(sid_old).lower() in _get_guest_channel_scopes(st)
            # Single-key O(1) read still rejects expired entry.
            assert await _get_guest_channel_scope(st, sid_old) is None
            # Re-insert expired entry and confirm background reaper sweeps it even with 0 DB grants.
            await _set_guest_channel_scope(
                st, sid_old, ch, datetime.now(UTC) - timedelta(seconds=5)
            )
            await reap_expired_guest_grants(st, async_factory)
            assert str(sid_old).lower() not in _get_guest_channel_scopes(st)
            assert str(sid_live).lower() in _get_guest_channel_scopes(st)

        asyncio.run(_run())
    finally:
        eng.dispose()

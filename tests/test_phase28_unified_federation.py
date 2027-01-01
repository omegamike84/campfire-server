"""Phase 28 tests: mutual-friend leases, coupled discoverability, locator scoping & cfv2."""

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
from unittest.mock import patch
from uuid import uuid4

from alembic import command
from alembic.config import Config
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    DmParticipant,
    DmThread,
    FederatedDmLease,
    FederatedPeer,
    FederationConstellation,
    Friendship,
    ServerSettings,
    User,
    UserContactCard,
    default_discoverability_for_policy,
    derive_discoverability_from_reachability,
    effective_user_discoverability,
)
from campfire_server.federation.constellation import (
    CONSTELLATION_VOUCHER_HEADER,
    VOUCHER_CACHED_HEADER,
    VOUCHER_V2_PREFIX,
    decode_constellation_voucher_header,
    encode_constellation_voucher_v2,
    get_inbound_voucher_session_cache,
    get_outbound_voucher_session_cache,
    is_contact_card_intro_allowed,
    verify_inbound_constellation_voucher,
)
from campfire_server.federation.crypto import (
    make_federated_dm_id,
    make_federated_dm_pair_key,
    sign_s2s_request,
)
from campfire_server.federation.service import (
    check_dm_domain_allowed,
    flush_federation_outbox,
    resolve_peer_base_url,
    signed_s2s_call,
)
from campfire_server.federation.transport import (
    FederationHttpResponse,
    FederationTransportError,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    CONSTELLATION_VOUCHER_SIG_DOMAIN,
    PQC_SUITE_VERSION,
    canonical_json_compact,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    verify_constellation_voucher,
)
from campfire_server.rooms import LiveKitService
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


def _make_voucher_env(
    *,
    issuer_pub: bytes,
    issuer_priv: bytes,
    issuer_url: str,
    domain: str,
    server_fp: str,
    now: int,
    ttl: int = 21600,
    api_base_url: str | None = None,
    community_id: str | None = None,
    extra: dict[str, Any] | None = None,
) -> dict[str, Any]:
    issuer_id = sig_fingerprint_sha384(issuer_pub).hex().lower()
    voucher: dict[str, Any] = {
        "v": 1,
        "issuer_nexus_id": issuer_id,
        "issuer_nexus_url": issuer_url,
        "domain": domain,
        "community_id": community_id,
        "api_base_url": api_base_url or f"https://{domain}",
        "server_sig_fingerprint_sha384": server_fp,
        "issued_at": now - 10,
        "expires_at": now + ttl,
    }
    if extra:
        voucher.update(extra)
    sig = sig_sign(
        issuer_priv,
        canonical_json_compact(voucher).encode("utf-8"),
        domain_prefix=CONSTELLATION_VOUCHER_SIG_DOMAIN,
    )
    return {
        "voucher": voucher,
        "signature": base64.b64encode(sig).decode("ascii"),
    }


def _signed_headers(
    *,
    priv_key: bytes,
    key_id: str,
    origin_domain: str,
    target_domain: str,
    method: str,
    path: str,
    body: bytes = b"",
    extra: dict[str, str] | None = None,
) -> dict[str, str]:
    hdrs = asyncio.run(
        sign_s2s_request(
            server_sig_priv=priv_key,
            server_sig_fp_hex=key_id,
            method=method,
            path_with_query=path,
            origin_domain=origin_domain,
            target_domain=target_domain,
            raw_body=body,
            nonce=secrets.token_urlsafe(18),
        )
    )
    if body:
        hdrs["Content-Type"] = "application/json"
    if extra:
        hdrs.update(extra)
    return hdrs


class _StubDiscoveryClient:
    def __init__(self, peers: dict[str, tuple[bytes, str]]) -> None:
        self._peers = peers
        self.calls: list[str] = []

    async def request(self, _method: str, url: str, **_kwargs: Any) -> FederationHttpResponse:
        self.calls.append(url)
        for domain, (pub_bytes, fp) in self._peers.items():
            if domain in url:
                payload = {
                    "domain": domain,
                    "api_base_url": f"https://{domain}",
                    "api_version": "1",
                    "pqc_suite_version": PQC_SUITE_VERSION,
                    "server_sig_fingerprint_sha384": fp,
                    "server_sig_public_key": base64.b64encode(pub_bytes).decode("ascii"),
                    "home_domain": domain,
                    "federation_enabled": True,
                }
                return FederationHttpResponse(
                    status_code=200,
                    headers={"content-type": "application/json"},
                    content=json.dumps(payload).encode("utf-8"),
                )
        raise FederationTransportError(f"Unreachable stub URL: {url}")

    async def aclose(self) -> None:
        return None


def _make_app(tmp_path: Path, db_name: str, home_domain: str):
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, db_name)
    cfg = Settings(
        dev_mode=False,
        secret_key=secrets.token_hex(32),
        livekit_api_key="lk_p28_key",
        livekit_api_secret="lk_p28_secret_minimum_len_1234567890",
        uploads_dir=tmp_path / f"up_{db_name}",
        home_domain=home_domain,
        require_invite=True,
    )
    app = create_app(settings=cfg, session_factory=async_factory, livekit_service=_NoopLk(cfg))
    return eng, sync_factory, async_factory, cfg, app


def test_alembic_0033_backfill_and_roundtrip(tmp_path: Path) -> None:
    db_file = tmp_path / "mig_0033.db"
    server_root = Path(__file__).resolve().parents[1]
    cfg = Config(str(server_root / "alembic.ini"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")
    cfg.set_main_option("script_location", str(server_root / "alembic"))

    command.upgrade(cfg, "0032_phase22_privacy_and_constellation")
    eng = create_engine(f"sqlite:///{db_file}")
    srv_kp = sig_keygen()
    alice_id = str(uuid4())
    local_bob_id = str(uuid4())
    remote_eve_id = str(uuid4())
    now_iso = datetime.now(UTC).isoformat()
    with eng.begin() as conn:
        conn.exec_driver_sql(
            "INSERT INTO server_settings (id, community_name, max_upload_bytes, user_quota_bytes,"
            " max_stream_bitrate_kbps, max_concurrent_streams, require_invite,"
            " require_mfa_for_staff,"
            " default_campfire_scene_id, server_sig_public_key, nexus_list_publicly,"
            " telemetry_opt_in, discovery_description, discovery_tags_json,"
            " discovery_gossip_enabled, ai_agents_enabled, federation_enabled,"
            " dm_federation_policy, allow_contact_card_dms, default_federation_discoverability,"
            " quorum_seq, quorum_stewards_json, updated_at)"
            " VALUES (1, 'Ember', 52428800, 2147483648, 6000, 4, 1, 0,"
            " 'retro_forest_camp_2d_v1', ?, 0, 0, '', '[]', 0, 0, 1,"
            " 'peered_only', 0, 'anyone', 0, '[]', ?)",
            (srv_kp.public_key, now_iso),
        )
        conn.exec_driver_sql(
            "INSERT INTO users (id, username, home_domain, auth_salt, password_hash,"
            " recovery_salt, recovery_auth_hash, display_name, role, status, is_bot, is_remote,"
            " mfa_enabled, is_banned, inbound_reachability, federation_discoverability, created_at)"
            " VALUES (?, 'alice', 'ember.example', ?, 'h', ?, 'r', 'Alice', 'owner', 'active',"
            " 0, 0, 0, 0, 'contact_card_only', 'constellation', ?)",
            (alice_id, b"1" * 16, b"2" * 16, now_iso),
        )
        conn.exec_driver_sql(
            "INSERT INTO users (id, username, home_domain, auth_salt, password_hash,"
            " recovery_salt, recovery_auth_hash, display_name, role, status, is_bot, is_remote,"
            " mfa_enabled, is_banned, inbound_reachability, federation_discoverability, created_at)"
            " VALUES (?, 'bob', 'ember.example', ?, 'h', ?, 'r', 'Bob', 'member', 'active',"
            " 0, 0, 0, 0, 'message_requests', 'constellation', ?)",
            (local_bob_id, b"1" * 16, b"2" * 16, now_iso),
        )
        conn.exec_driver_sql(
            "INSERT INTO users (id, username, home_domain, auth_salt, password_hash,"
            " recovery_salt, recovery_auth_hash, display_name, role, status, is_bot, is_remote,"
            " remote_username, mfa_enabled, is_banned, inbound_reachability,"
            " federation_discoverability, created_at)"
            " VALUES (?, 'rem_eve', 'hearth.example', ?, 'h', ?, 'r', 'Eve', 'member', 'active',"
            " 0, 1, 'eve', 0, 0, 'peered_servers', 'leases_only', ?)",
            (remote_eve_id, b"1" * 16, b"2" * 16, now_iso),
        )
        conn.exec_driver_sql(
            "INSERT INTO friendships (id, user_id, peer_user_id, peer_handle, peer_domain, status,"
            " created_at, updated_at)"
            " VALUES (?, ?, ?, 'bob@ember.example', 'ember.example', 'accepted', ?, ?)",
            (str(uuid4()), alice_id, local_bob_id, now_iso, now_iso),
        )
        conn.exec_driver_sql(
            "INSERT INTO friendships (id, user_id, peer_user_id, peer_handle, peer_domain, status,"
            " created_at, updated_at)"
            " VALUES (?, ?, ?, 'eve@hearth.example', 'hearth.example', 'accepted', ?, ?)",
            (str(uuid4()), alice_id, remote_eve_id, now_iso, now_iso),
        )

    command.upgrade(cfg, "head")
    with eng.connect() as conn:
        insp = inspect(eng)
        assert "allow_nexus_domain_fallback" in {
            c["name"] for c in insp.get_columns("server_settings")
        }
        assert "federation_discoverability_override" in {
            c["name"] for c in insp.get_columns("users")
        }
        disc_row = conn.exec_driver_sql(
            "SELECT default_federation_discoverability, allow_nexus_domain_fallback"
            " FROM server_settings WHERE id = 1"
        ).one()
        assert disc_row[0] == "leases_only"
        assert int(disc_row[1]) == 0

        u_alice = conn.exec_driver_sql(
            "SELECT federation_discoverability, federation_discoverability_override"
            " FROM users WHERE username = 'alice'"
        ).one()
        assert u_alice[0] == "leases_only"
        assert int(u_alice[1]) == 0

        u_bob = conn.exec_driver_sql(
            "SELECT federation_discoverability FROM users WHERE username = 'bob'"
        ).one()
        assert u_bob[0] == "anyone"

        lease_rows = conn.exec_driver_sql(
            "SELECT peer_handle, peer_domain, source, expires_at FROM federated_dm_leases"
        ).all()
        assert len(lease_rows) == 1
        assert lease_rows[0][0] == "eve@hearth.example"
        assert lease_rows[0][1] == "hearth.example"
        assert lease_rows[0][2] == "mutual_friend"
        assert lease_rows[0][3] is None

    command.downgrade(cfg, "0032_phase22_privacy_and_constellation")
    insp2 = inspect(eng)
    assert "allow_nexus_domain_fallback" not in {
        c["name"] for c in insp2.get_columns("server_settings")
    }
    assert "federation_discoverability_override" not in {
        c["name"] for c in insp2.get_columns("users")
    }
    command.upgrade(cfg, "head")
    eng.dispose()


def test_cf1_mutual_friend_lease_continuity_and_fail_closed_revocation(tmp_path: Path) -> None:
    eng, sync_sf, async_sf, cfg, app = _make_app(tmp_path, "p28_cf1.db", "ember.example")
    hearth_kp = sig_keygen()
    hearth_fp = sig_fingerprint_sha384(hearth_kp.public_key).hex().lower()
    hub_kp = sig_keygen()
    hub_id = sig_fingerprint_sha384(hub_kp.public_key).hex().lower()
    app.state.federation_client = _StubDiscoveryClient(
        {"hearth.example": (hearth_kp.public_key, hearth_fp)}
    )
    now = int(time.time())
    try:
        with TestClient(app) as tc:
            alice = _register_user_with_device(tc, sync_sf, username="alice28", role="owner")
            with sync_sf() as s:
                s_cfg = s.get(ServerSettings, 1)
                assert s_cfg is not None
                s_cfg.federation_enabled = True
                s_cfg.dm_federation_policy = "constellation"
                s_cfg.allow_contact_card_dms = False
                u_a = s.get(User, alice["user_id"])
                assert u_a is not None
                u_a.inbound_reachability = "constellation_servers"
                u_a.federation_discoverability = "constellation"
                hub = FederationConstellation(
                    id=uuid4(),
                    nexus_url="https://nexus.example.org",
                    nexus_id=hub_id,
                    pinned_nexus_sig_pub=hub_kp.public_key,
                    endorsed_mesh_peers_json=[],
                    enable_constellation_dms=True,
                )
                s.add(hub)
                hub_id_pk = hub.id
                s.commit()

            # Become friends via Constellation voucher -> pending_in then local accept mints lease.
            v_env = _make_voucher_env(
                issuer_pub=hub_kp.public_key,
                issuer_priv=hub_kp.private_key,
                issuer_url="https://nexus.example.org",
                domain="hearth.example",
                server_fp=hearth_fp,
                now=now,
            )
            v_hdr = encode_constellation_voucher_v2(v_env)
            assert v_hdr.startswith(VOUCHER_V2_PREFIX)
            assert len(v_hdr) < 4900

            bob_ik = sig_keygen()
            bob_dk = sig_keygen()
            bob_dk_kem = (
                __import__("campfire_server.pqc", fromlist=["kem_keygen"]).kem_keygen()
            )
            del bob_dk
            bob_uid = uuid4()
            bob_dev_id = uuid4()
            bob_self_sig = sig_sign(
                bob_ik.private_key,
                build_device_self_sig_message(
                    str(bob_dev_id), bob_ik.public_key, bob_dk_kem.public_key
                ),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            fr_body = json.dumps(
                {
                    "action": "request",
                    "from_user_id": str(bob_uid),
                    "from_username": "bob28",
                    "from_domain": "hearth.example",
                    "from_display_name": "Bob",
                    "to_username": "alice28",
                    "devices": [
                        {
                            "device_id": str(bob_dev_id),
                            "ik_sig_pub": base64.b64encode(bob_ik.public_key).decode("ascii"),
                            "dk_kem_pub": base64.b64encode(bob_dk_kem.public_key).decode("ascii"),
                            "device_self_sig": base64.b64encode(bob_self_sig).decode("ascii"),
                            "fingerprint_sha384": sig_fingerprint_sha384(bob_ik.public_key).hex(),
                        }
                    ],
                }
            ).encode("utf-8")
            p_fr = "/api/v1/federation/friend-requests"
            r_fr = tc.post(
                p_fr,
                content=fr_body,
                headers=_signed_headers(
                    priv_key=hearth_kp.private_key,
                    key_id=hearth_fp,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    method="POST",
                    path=p_fr,
                    body=fr_body,
                    extra={CONSTELLATION_VOUCHER_HEADER: v_hdr},
                ),
            )
            assert r_fr.status_code == 200, r_fr.text
            # Server emitted X-Campfire-Voucher-Cached header on 2xx response.
            assert VOUCHER_CACHED_HEADER.lower() in {k.lower() for k in r_fr.headers}

            # Local accept mints mutual_friend lease.
            r_acc = tc.post(f"/api/v1/friends/{bob_uid}/accept", headers=alice["headers"])
            assert r_acc.status_code == 200, r_acc.text

            with sync_sf() as s:
                lease = s.execute(
                    select(FederatedDmLease).where(
                        FederatedDmLease.local_user_id == alice["user_id"],
                        FederatedDmLease.peer_handle == "bob28@hearth.example",
                    )
                ).scalar_one()
                assert lease.source == "mutual_friend"

                # Disable/delete ALL Constellation hubs and switch to peered_only + allow_cc=False!
                s.delete(s.get(FederationConstellation, hub_id_pk))
                s_cfg = s.get(ServerSettings, 1)
                assert s_cfg is not None
                s_cfg.dm_federation_policy = "peered_only"
                s_cfg.allow_contact_card_dms = False
                s.commit()

            get_inbound_voucher_session_cache(app.state).clear()

            # Key lookup, prekey claim, DM deliver check, and relayed call check ALL pass via lease.
            p_keys = "/api/v1/federation/users/alice28/keys"
            r_keys = tc.get(
                p_keys,
                headers=_signed_headers(
                    priv_key=hearth_kp.private_key,
                    key_id=hearth_fp,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    method="GET",
                    path=p_keys,
                ),
            )
            assert r_keys.status_code == 200, r_keys.text

            p_prekeys = (
                "/api/v1/federation/users/alice28@ember.example/prekeys"
                "?requester=bob28@hearth.example"
            )
            r_pk = tc.get(
                p_prekeys,
                headers=_signed_headers(
                    priv_key=hearth_kp.private_key,
                    key_id=hearth_fp,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    method="GET",
                    path=p_prekeys,
                ),
            )
            assert r_pk.status_code == 200, r_pk.text

            # Also test check_dm_domain_allowed directly for DM/attachment/call paths.
            async def _check_allowed() -> tuple[bool, str | None]:
                async with async_sf() as adb:
                    return await check_dm_domain_allowed(
                        adb,
                        "hearth.example",
                        local_user_id=alice["user_id"],
                        peer_handle="bob28@hearth.example",
                    )

            assert asyncio.run(_check_allowed()) == (True, None)

            # Admin domain block strictly overrides mutual_friend lease (403).
            r_blk = tc.put(
                "/api/v1/admin/federation/domain-rules/hearth.example",
                headers=alice["headers"],
                json={"rule": "block", "reason": "abuse"},
            )
            assert r_blk.status_code == 200
            assert (
                tc.get(
                    p_keys,
                    headers=_signed_headers(
                        priv_key=hearth_kp.private_key,
                        key_id=hearth_fp,
                        origin_domain="hearth.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_keys,
                    ),
                ).status_code
                == 403
            )
            assert tc.delete(
                "/api/v1/admin/federation/domain-rules/hearth.example",
                headers=alice["headers"],
            ).status_code == 204

            # Suspended peer strictly overrides mutual_friend lease (403).
            with sync_sf() as s:
                s.add(
                    FederatedPeer(
                        domain="hearth.example",
                        base_url="https://hearth.example",
                        community_name="Hearth",
                        server_sig_public_key=hearth_kp.public_key,
                        fingerprint_sha384=hearth_fp,
                        status="suspended",
                    )
                )
                s.commit()
            assert (
                tc.get(
                    p_keys,
                    headers=_signed_headers(
                        priv_key=hearth_kp.private_key,
                        key_id=hearth_fp,
                        origin_domain="hearth.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_keys,
                    ),
                ).status_code
                == 403
            )
            with sync_sf() as s:
                s.delete(s.get(FederatedPeer, "hearth.example"))
                s.commit()

            # Create a DM thread so we verify S2S attachment endpoint accepts lease too.
            dm_id = make_federated_dm_id("alice28@ember.example", "bob28@hearth.example")
            with sync_sf() as s:
                ch = Channel(
                    id=dm_id,
                    name="dm",
                    type="dm",
                    is_private=True,
                    federation_access="local_only",
                    current_key_epoch=1,
                )
                dm_row = DmThread(
                    id=dm_id,
                    pair_key=make_federated_dm_pair_key(
                        "alice28@ember.example", "bob28@hearth.example"
                    ),
                    is_group=False,
                    owner_id=alice["user_id"],
                )
                s.add_all([ch, dm_row])
                s.flush()
                s.add_all(
                    [
                        DmParticipant(dm_thread_id=dm_id, user_id=alice["user_id"]),
                        DmParticipant(dm_thread_id=dm_id, user_id=bob_uid),
                    ]
                )
                s.commit()
            p_att = f"/api/v1/federation/dm/{dm_id}/attachments/{uuid4()}"
            r_att = tc.get(
                p_att,
                headers=_signed_headers(
                    priv_key=hearth_kp.private_key,
                    key_id=hearth_fp,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    method="GET",
                    path=p_att,
                ),
            )
            # 404 (not 403) proves lease authorized the attachment endpoint.
            assert r_att.status_code == 404

            # Unfriending revokes the mutual_friend lease immediately -> 403.
            r_rm = tc.delete(f"/api/v1/friends/{bob_uid}", headers=alice["headers"])
            assert r_rm.status_code == 204
            assert (
                tc.get(
                    p_keys,
                    headers=_signed_headers(
                        priv_key=hearth_kp.private_key,
                        key_id=hearth_fp,
                        origin_domain="hearth.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_keys,
                    ),
                ).status_code
                == 403
            )
    finally:
        eng.dispose()


def test_cf1_s2s_accept_and_auto_accept_mint_mutual_friend_leases(tmp_path: Path) -> None:
    eng, sync_sf, _async_sf, _cfg, app = _make_app(tmp_path, "p28_s2s_acc.db", "ember.example")
    hearth_kp = sig_keygen()
    hearth_fp = sig_fingerprint_sha384(hearth_kp.public_key).hex().lower()
    app.state.federation_client = _StubDiscoveryClient(
        {"hearth.example": (hearth_kp.public_key, hearth_fp)}
    )
    try:
        with TestClient(app) as tc:
            alice = _register_user_with_device(tc, sync_sf, username="alice28s", role="owner")
            with sync_sf() as s:
                s_cfg = s.get(ServerSettings, 1)
                assert s_cfg is not None
                s_cfg.federation_enabled = True
                s_cfg.dm_federation_policy = "open"
                s.add(
                    Friendship(
                        id=uuid4(),
                        user_id=alice["user_id"],
                        peer_handle="bob28s@hearth.example",
                        peer_domain="hearth.example",
                        status="pending_out",
                    )
                )
                s.commit()

            body = json.dumps(
                {
                    "action": "accept",
                    "from_user_id": str(uuid4()),
                    "from_username": "bob28s",
                    "from_domain": "hearth.example",
                    "from_display_name": "Bob",
                    "to_username": "alice28s",
                    "devices": [],
                }
            ).encode("utf-8")
            p_fr = "/api/v1/federation/friend-requests"
            r = tc.post(
                p_fr,
                content=body,
                headers=_signed_headers(
                    priv_key=hearth_kp.private_key,
                    key_id=hearth_fp,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    method="POST",
                    path=p_fr,
                    body=body,
                ),
            )
            assert r.status_code == 200, r.text
            assert r.json()["status"] == "accepted"
            with sync_sf() as s:
                lease = s.execute(
                    select(FederatedDmLease).where(
                        FederatedDmLease.local_user_id == alice["user_id"],
                        FederatedDmLease.peer_handle == "bob28s@hearth.example",
                    )
                ).scalar_one()
                assert lease.source == "mutual_friend"

            # Reverse auto-accept (pending_out + incoming action=request).
            with sync_sf() as s:
                s.add(
                    Friendship(
                        id=uuid4(),
                        user_id=alice["user_id"],
                        peer_handle="carol28s@hearth.example",
                        peer_domain="hearth.example",
                        status="pending_out",
                    )
                )
                s.commit()
            body2 = json.dumps(
                {
                    "action": "request",
                    "from_user_id": str(uuid4()),
                    "from_username": "carol28s",
                    "from_domain": "hearth.example",
                    "from_display_name": "Carol",
                    "to_username": "alice28s",
                    "devices": [],
                }
            ).encode("utf-8")
            r2 = tc.post(
                p_fr,
                content=body2,
                headers=_signed_headers(
                    priv_key=hearth_kp.private_key,
                    key_id=hearth_fp,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    method="POST",
                    path=p_fr,
                    body=body2,
                ),
            )
            assert r2.status_code == 200, r2.text
            assert r2.json()["status"] == "accepted"
            with sync_sf() as s:
                lease2 = s.execute(
                    select(FederatedDmLease).where(
                        FederatedDmLease.local_user_id == alice["user_id"],
                        FederatedDmLease.peer_handle == "carol28s@hearth.example",
                    )
                ).scalar_one()
                assert lease2.source == "mutual_friend"
    finally:
        eng.dispose()


def test_cf2_coupled_discoverability_contact_cards_and_4_postures(tmp_path: Path) -> None:
    assert default_discoverability_for_policy("peered_only") == "leases_only"
    assert default_discoverability_for_policy("constellation") == "constellation"
    assert default_discoverability_for_policy("open") == "anyone"
    assert derive_discoverability_from_reachability("friends_only") == "leases_only"
    assert derive_discoverability_from_reachability("contact_card_only") == "leases_only"
    assert derive_discoverability_from_reachability("peered_servers") == "leases_only"
    assert derive_discoverability_from_reachability("constellation_servers") == "constellation"
    assert derive_discoverability_from_reachability("message_requests") == "anyone"

    eng, sync_sf, _async_sf, _cfg, app = _make_app(tmp_path, "p28_cf2.db", "ember.example")
    open_kp = sig_keygen()
    open_fp = sig_fingerprint_sha384(open_kp.public_key).hex().lower()
    peer_kp = sig_keygen()
    peer_fp = sig_fingerprint_sha384(peer_kp.public_key).hex().lower()
    app.state.federation_client = _StubDiscoveryClient(
        {"open28.example": (open_kp.public_key, open_fp)}
    )
    try:
        with TestClient(app) as tc:
            owner = _register_user_with_device(tc, sync_sf, username="owner28", role="owner")
            # 1. Test all 4 posture presets.
            for posture, expected in (
                ("isolated", (False, "local_only", False, "leases_only")),
                ("peered_cards", (True, "peered_only", True, "leases_only")),
                ("constellation", (True, "constellation", True, "constellation")),
                ("open", (True, "open", True, "anyone")),
            ):
                r_p = tc.patch(
                    "/api/v1/admin/federation/settings",
                    headers=owner["headers"],
                    json={"federation_posture": posture},
                )
                assert r_p.status_code == 200, r_p.text
                data = r_p.json()
                assert data["federation_posture"] == posture
                assert (
                    data["federation_enabled"],
                    data["dm_federation_policy"],
                    data["allow_contact_card_dms"],
                    data["default_federation_discoverability"],
                ) == expected

            # Verify contact cards are auto-allowed on open even if allow_contact_card_dms=False.
            r_cc_off = tc.patch(
                "/api/v1/admin/federation/settings",
                headers=owner["headers"],
                json={"allow_contact_card_dms": False},
            )
            assert r_cc_off.status_code == 200
            assert r_cc_off.json()["effective_contact_card_dms_allowed"] is True
            assert tc.get("/api/v1/info").json()["allow_contact_card_dms"] is True

            with sync_sf() as s:
                s_cfg = s.get(ServerSettings, 1)
                assert is_contact_card_intro_allowed(s_cfg) is True
                s.add(
                    FederatedPeer(
                        domain="peered28.example",
                        base_url="https://peered28.example",
                        community_name="Peered",
                        server_sig_public_key=peer_kp.public_key,
                        fingerprint_sha384=peer_fp,
                        status="peered",
                    )
                )
                u_own = s.get(User, owner["user_id"])
                assert u_own is not None
                u_own.avatar_bytes = b"\x89PNG\r\n\x1a\nfake"
                u_own.avatar_mime = "image/png"
                u_own.avatar_sha256 = hashlib.sha256(u_own.avatar_bytes).hexdigest()
                s.commit()

            # 2. contact_card_only blocks keys, avatar, and WebFinger from open & peered.
            r_reach = tc.put(
                "/api/v1/users/me/reachability",
                headers=owner["headers"],
                json={"inbound_reachability": "contact_card_only"},
            )
            assert r_reach.status_code == 200
            assert r_reach.json()["federation_discoverability"] == "leases_only"
            assert r_reach.json()["federation_discoverability_override"] is False

            p_k = "/api/v1/federation/users/owner28/keys"
            p_av = "/api/v1/federation/users/owner28/avatar"
            assert (
                tc.get(
                    p_k,
                    headers=_signed_headers(
                        priv_key=open_kp.private_key,
                        key_id=open_fp,
                        origin_domain="open28.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_k,
                    ),
                ).status_code
                == 403
            )
            assert (
                tc.get(
                    p_av,
                    headers=_signed_headers(
                        priv_key=open_kp.private_key,
                        key_id=open_fp,
                        origin_domain="open28.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_av,
                    ),
                ).status_code
                == 403
            )
            assert (
                tc.get(
                    "/.well-known/webfinger?resource=acct:owner28@ember.example"
                ).status_code
                == 404
            )

            # Valid contact card intro still works on open even with allow_contact_card_dms=False!
            raw_tok = "cf-p28-open-intro-tok"
            with sync_sf() as s:
                s.add(
                    UserContactCard(
                        id=uuid4(),
                        user_id=owner["user_id"],
                        label="Open card",
                        intro_token_hash=hashlib.sha384(raw_tok.encode("utf-8")).hexdigest().lower(),
                        max_uses=2,
                        uses_count=0,
                    )
                )
                s.commit()
            assert (
                tc.get(
                    p_k,
                    headers=_signed_headers(
                        priv_key=open_kp.private_key,
                        key_id=open_fp,
                        origin_domain="open28.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_k,
                        extra={"X-Campfire-Intro-Token": raw_tok},
                    ),
                ).status_code
                == 200
            )

            # 3. peered_servers allows peered + WebFinger, blocks unpeered open callers.
            r_peer_mode = tc.put(
                "/api/v1/users/me/reachability",
                headers=owner["headers"],
                json={"inbound_reachability": "peered_servers"},
            )
            assert r_peer_mode.status_code == 200
            assert r_peer_mode.json()["federation_discoverability"] == "leases_only"
            assert (
                tc.get(
                    "/.well-known/webfinger?resource=acct:owner28@ember.example"
                ).status_code
                == 200
            )
            assert (
                tc.get(
                    p_k,
                    headers=_signed_headers(
                        priv_key=peer_kp.private_key,
                        key_id=peer_fp,
                        origin_domain="peered28.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_k,
                    ),
                ).status_code
                == 200
            )
            assert (
                tc.get(
                    p_k,
                    headers=_signed_headers(
                        priv_key=open_kp.private_key,
                        key_id=open_fp,
                        origin_domain="open28.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_k,
                    ),
                ).status_code
                == 403
            )

            # 4. Explicit override & reset_to_auto round-trip.
            r_ov = tc.put(
                "/api/v1/users/me/federation-discoverability",
                headers=owner["headers"],
                json={"federation_discoverability": "anyone"},
            )
            assert r_ov.status_code == 200
            assert r_ov.json()["federation_discoverability_override"] is True
            assert (
                tc.get(
                    p_k,
                    headers=_signed_headers(
                        priv_key=open_kp.private_key,
                        key_id=open_fp,
                        origin_domain="open28.example",
                        target_domain="ember.example",
                        method="GET",
                        path=p_k,
                    ),
                ).status_code
                == 200
            )
            r_rst = tc.put(
                "/api/v1/users/me/federation-discoverability",
                headers=owner["headers"],
                json={"reset_to_auto": True},
            )
            assert r_rst.status_code == 200
            assert r_rst.json()["federation_discoverability"] == "leases_only"
            assert r_rst.json()["federation_discoverability_override"] is False
            with sync_sf() as s:
                eff = effective_user_discoverability(s.get(User, owner["user_id"]))
                assert eff == "leases_only"
    finally:
        eng.dispose()


def test_cf3_resolve_peer_base_url_scopes_nexus_fallback(tmp_path: Path) -> None:
    eng, sync_sf, async_sf, cfg, app = _make_app(tmp_path, "p28_cf3.db", "ember.example")
    cid = "ab" * 48

    class _FailClient:
        async def request(self, _method: str, url: str, **_kwargs: Any) -> FederationHttpResponse:
            raise FederationTransportError(f"Offline: {url}")

        async def aclose(self) -> None:
            return None

    app.state.federation_client = _FailClient()
    called_targets: list[str] = []

    async def _fake_resolve(_app_state: Any, _db: Any, target: str) -> str | None:
        called_targets.append(target)
        return "https://migrated.example"

    try:
        with sync_sf() as s:
            s.add(
                ServerSettings(
                    id=1,
                    community_name="Ember",
                    server_sig_public_key=app.state.server_identity.public_key,
                    federation_enabled=True,
                    dm_federation_policy="constellation",
                    allow_nexus_domain_fallback=False,
                )
            )
            s.commit()

        async def _run() -> None:
            with patch(
                "campfire_server.federation.constellation.resolve_domain_via_constellations",
                side_effect=_fake_resolve,
            ):
                async with async_sf() as adb:
                    # 1. Failed .well-known for DNS domain -> ZERO Nexus calls when flag is False.
                    res1 = await resolve_peer_base_url(
                        adb, cfg, "offline.example", app_state=app.state
                    )
                    assert res1 == "https://offline.example"
                    assert called_targets == []

                    # 2. 96-hex community_id ALWAYS resolves via Nexus even when flag is False.
                    res_cid = await resolve_peer_base_url(adb, cfg, cid, app_state=app.state)
                    assert res_cid == "https://migrated.example"
                    assert called_targets == [cid]

                    # 3. Enabling allow_nexus_domain_fallback allows DNS domain fallback.
                    s_cfg = await adb.get(ServerSettings, 1)
                    assert s_cfg is not None
                    s_cfg.allow_nexus_domain_fallback = True
                    await adb.commit()
                    res2 = await resolve_peer_base_url(
                        adb, cfg, "offline.example", app_state=app.state
                    )
                    assert res2 == "https://migrated.example"
                    assert called_targets == [cid, "offline.example"]

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_cf4_cfv2_wire_size_proxy_cap_and_session_cache_retry(tmp_path: Path) -> None:
    hub_kp = sig_keygen()
    srv_kp = sig_keygen()
    srv_fp = sig_fingerprint_sha384(srv_kp.public_key).hex().lower()
    now = int(time.time())
    env = _make_voucher_env(
        issuer_pub=hub_kp.public_key,
        issuer_priv=hub_kp.private_key,
        issuer_url="https://nexus.example.org",
        domain="hearth.example",
        server_fp=srv_fp,
        now=now,
        extra={"admission_tier": "curated", "domain_first_seen_at": now - 86400},
    )
    cfv2 = encode_constellation_voucher_v2(env)
    assert cfv2.startswith(VOUCHER_V2_PREFIX)
    # Stock nginx large_client_header_buffers 4 8k fits < 4,900 B easily.
    assert len(cfv2) < 4900
    decoded = decode_constellation_voucher_header(cfv2)
    assert decoded["voucher"]["admission_tier"] == "curated"
    assert decoded["voucher"]["domain_first_seen_at"] == now - 86400
    verified_cfv2 = verify_constellation_voucher(decoded, hub_kp.public_key, now=now)
    assert verified_cfv2["domain"] == "hearth.example"

    # Verify v1 + cfv2 dual acceptance on server & full header budget < 8 KiB per header.
    v1_hdr = base64.b64encode(json.dumps(env).encode("utf-8")).decode("ascii")
    assert len(cfv2) < len(v1_hdr) - 1000
    sample_s2s = _signed_headers(
        priv_key=srv_kp.private_key,
        key_id=srv_fp,
        origin_domain="hearth.example",
        target_domain="ember.example",
        method="GET",
        path="/api/v1/federation/users/alice/keys",
        extra={CONSTELLATION_VOUCHER_HEADER: cfv2},
    )
    for k, v in sample_s2s.items():
        assert len(f"{k}: {v}\r\n".encode("ascii")) < 8192

    # Live two-request session cache omission + transparent 403 voucher_required retry.
    eng_b, sync_b, _async_b, _cfg_b, app_b = _make_app(tmp_path, "p28_cf4_b.db", "ember.example")
    eng_a, sync_a, async_a, _cfg_a, app_a = _make_app(tmp_path, "p28_cf4_a.db", "hearth.example")
    hub_id = sig_fingerprint_sha384(hub_kp.public_key).hex().lower()
    a_kp = app_a.state.server_identity
    a_fp = app_a.state.server_sig_fingerprint_sha384
    app_b.state.federation_client = _StubDiscoveryClient(
        {"hearth.example": (a_kp.public_key, a_fp)}
    )
    v_a = _make_voucher_env(
        issuer_pub=hub_kp.public_key,
        issuer_priv=hub_kp.private_key,
        issuer_url="https://nexus.example.org",
        domain="hearth.example",
        server_fp=a_fp,
        now=now,
    )
    try:
        with TestClient(app_b) as tc_b:
            owner_b = _register_user_with_device(tc_b, sync_b, username="bob28c", role="owner")
            with sync_b() as s:
                s_cfg = s.get(ServerSettings, 1)
                assert s_cfg is not None
                s_cfg.federation_enabled = True
                s_cfg.dm_federation_policy = "constellation"
                s_cfg.default_federation_discoverability = "constellation"
                u_b = s.get(User, owner_b["user_id"])
                assert u_b is not None
                u_b.inbound_reachability = "constellation_servers"
                u_b.federation_discoverability = "constellation"
                s.add(
                    FederationConstellation(
                        id=uuid4(),
                        nexus_url="https://nexus.example.org",
                        nexus_id=hub_id,
                        pinned_nexus_sig_pub=hub_kp.public_key,
                        endorsed_mesh_peers_json=[],
                        enable_constellation_dms=True,
                    )
                )
                s.commit()

            with sync_a() as s:
                s.add(
                    ServerSettings(
                        id=1,
                        community_name="Hearth",
                        server_sig_public_key=a_kp.public_key,
                        federation_enabled=True,
                        dm_federation_policy="constellation",
                    )
                )
                s.add(
                    FederationConstellation(
                        id=uuid4(),
                        nexus_url="https://nexus.example.org",
                        nexus_id=hub_id,
                        pinned_nexus_sig_pub=hub_kp.public_key,
                        endorsed_mesh_peers_json=[],
                        enable_constellation_dms=True,
                        cached_voucher_json=v_a,
                        voucher_expires_at=datetime.now(UTC) + timedelta(hours=2),
                    )
                )
                s.commit()

            recorded_headers: list[dict[str, str]] = []

            class _BridgeClient:
                async def request(
                    self, method: str, url: str, headers=None, content=None, **_kw: Any
                ) -> FederationHttpResponse:
                    hdrs = dict(headers or {})
                    recorded_headers.append(hdrs)
                    path = url.split("ember.example", 1)[1]
                    resp = tc_b.request(method, path, headers=hdrs, content=content)
                    return FederationHttpResponse(
                        status_code=resp.status_code,
                        headers=dict(resp.headers),
                        content=resp.content,
                    )

                async def aclose(self) -> None:
                    return None

            app_a.state.federation_client = _BridgeClient()

            async def _exercise() -> None:
                async with async_a() as db_a:
                    # Req 1: sends cfv2 voucher, receives 200 + X-Campfire-Voucher-Cached.
                    r1 = await signed_s2s_call(
                        app_a.state,
                        db_a,
                        target_domain="ember.example",
                        method="GET",
                        endpoint_path="/api/v1/federation/users/bob28c/keys",
                        base_url_override="https://ember.example",
                    )
                    assert r1.status_code == 200, r1.content
                    assert CONSTELLATION_VOUCHER_HEADER in recorded_headers[0]
                    assert recorded_headers[0][CONSTELLATION_VOUCHER_HEADER].startswith("cfv2.")
                    out_cache = get_outbound_voucher_session_cache(app_a.state)
                    assert out_cache.is_active("ember.example")

                    # Req 2: omits X-Campfire-Constellation-Voucher entirely and succeeds!
                    r2 = await signed_s2s_call(
                        app_a.state,
                        db_a,
                        target_domain="ember.example",
                        method="GET",
                        endpoint_path="/api/v1/federation/users/bob28c/keys",
                        base_url_override="https://ember.example",
                    )
                    assert r2.status_code == 200, r2.content
                    assert CONSTELLATION_VOUCHER_HEADER not in recorded_headers[1]

                    # Clear Server B's inbound cache so Req 3 omits voucher, gets
                    # 403 voucher_required, and retries ONCE with fresh nonce + cfv2 voucher.
                    get_inbound_voucher_session_cache(app_b.state).clear()
                    r3 = await signed_s2s_call(
                        app_a.state,
                        db_a,
                        target_domain="ember.example",
                        method="GET",
                        endpoint_path="/api/v1/federation/users/bob28c/keys",
                        base_url_override="https://ember.example",
                    )
                    assert r3.status_code == 200, r3.content
                    assert CONSTELLATION_VOUCHER_HEADER not in recorded_headers[2]
                    assert CONSTELLATION_VOUCHER_HEADER in recorded_headers[3]
                    assert recorded_headers[3][CONSTELLATION_VOUCHER_HEADER].startswith("cfv2.")

            asyncio.run(_exercise())

            # Admin disabling the hub invalidates inbound session cache immediately -> 403.
            hubs = tc_b.get("/api/v1/admin/constellations", headers=owner_b["headers"]).json()
            assert (
                tc_b.delete(
                    f"/api/v1/admin/constellations/{hubs[0]['id']}",
                    headers=owner_b["headers"],
                ).status_code
                == 204
            )
            r_after_del = tc_b.get(
                "/api/v1/federation/users/bob28c/keys",
                headers=_signed_headers(
                    priv_key=a_kp.private_key,
                    key_id=a_fp,
                    origin_domain="hearth.example",
                    target_domain="ember.example",
                    method="GET",
                    path="/api/v1/federation/users/bob28c/keys",
                ),
            )
            assert r_after_del.status_code == 403

        # Confirm verify_inbound_constellation_voucher still accepts legacy v1.
        async def _verify_v1() -> None:
            with sync_b() as s:
                s.add(
                    FederationConstellation(
                        id=uuid4(),
                        nexus_url="https://nexus.example.org",
                        nexus_id=hub_id,
                        pinned_nexus_sig_pub=hub_kp.public_key,
                        endorsed_mesh_peers_json=[],
                        enable_constellation_dms=True,
                    )
                )
                s.commit()
            async with _async_b() as adb:
                out = await verify_inbound_constellation_voucher(
                    adb,
                    v1_hdr,
                    origin_domain="hearth.example",
                    expected_key_id=srv_fp,
                    now=now,
                )
                assert out["domain"] == "hearth.example"

        asyncio.run(_verify_v1())
        # Outbox test sanity: keep flush_federation_outbox imported cleanly.
        assert callable(flush_federation_outbox)
    finally:
        eng_a.dispose()
        eng_b.dispose()

"""Phase 14 Wave 14.1 tests: portals, party travel, WebFinger, reachability & CEK_visit."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import json
import os
import secrets
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.base import Base
from campfire_server.db.models import (
    Channel,
    FederatedDomainRule,
    FederatedGuestGrant,
    FederatedPeer,
    FederationDirectoryCard,
    Friendship,
    Invite,
    PortalBinding,
    ServerSettings,
    User,
    UserContactCard,
    UserIdentityKey,
)
from campfire_server.federation.crypto import sign_s2s_request, verify_guest_passport_token
from campfire_server.federation.discovery import (
    build_and_sign_server_card,
    invalidate_local_server_card_cache,
    sync_peer_directory_gossip,
)
from campfire_server.federation.service import can_guest_access_channel, discover_and_verify_peer
from campfire_server.federation.transport import FederationHttpResponse
from campfire_server.main import create_app
from campfire_server.pqc import (
    PARTY_WHISPER_AAD_PREFIX,
    PARTY_WHISPER_SIG_DOMAIN,
    PQC_SUITE_VERSION,
    SERVER_CARD_SIG_DOMAIN,
    VISIT_KEY_AAD_PREFIX,
    VISIT_KEY_SIG_DOMAIN,
    WELL_KNOWN_SIG_DOMAIN,
    aead_encrypt,
    build_party_whisper_aad,
    build_visit_key_aad,
    canonical_json_compact,
    derive_password_keys,
    derive_recovery_keys,
    kem_encapsulate,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms.manifests import RoomManifestRegistry
from campfire_server.rooms.state import PartyCapacityError, RoomStateManager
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

    def dispose(self) -> None:
        self.engine.dispose()


def _make_settings(
    tmp_path: Path,
    *,
    domain: str = "hearth.example",
    allowlist: tuple[str, ...] = ("hearth.example", "ember.example", "pine.example"),
    dev_mode: bool = False,
) -> Settings:
    return Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=dev_mode,
        home_domain=domain,
        community_name=f"Campfire ({domain})",
        require_invite=True,
        livekit_public_url="wss://lk.example.test",
        livekit_internal_url=None,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        uploads_dir=tmp_path / "uploads",
        server_key_path=None,
        federation_allowlist=",".join(allowlist),
        public_base_url=f"http://{domain}",
    )


def _seed_invite(db: _SqliteTestDb) -> str:
    code = f"inv-{secrets.token_urlsafe(12)}"
    with SyncSession(bind=db.engine) as s:
        s.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                max_uses=1,
                use_count=0,
                expires_at=datetime.now(UTC) + timedelta(days=1),
            )
        )
        s.commit()
    return code


def _register(
    client: TestClient,
    db: _SqliteTestDb,
    username: str,
    role: str = "member",
) -> dict[str, Any]:
    invite_code = _seed_invite(db)
    ik = sig_keygen()
    dk = kem_keygen()
    device_id = str(uuid4())
    pw_salt = os.urandom(16)
    rec_salt = os.urandom(16)
    pw_keys = derive_password_keys(b"correct horse battery staple", pw_salt)
    rec_keys = derive_recovery_keys(b"recovery-key-1234567890", rec_salt)
    self_sig_msg = build_device_self_sig_message(device_id, ik.public_key, dk.public_key)
    self_sig = sig_sign(ik.private_key, self_sig_msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite_code,
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(pw_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label-ct"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                "password_wrapped_vault": _b64(b"p" * 40),
                "recovery_wrapped_vault": _b64(b"r" * 40),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    body = resp.json()
    if role != "member":
        with SyncSession(bind=db.engine) as s:
            u = s.get(User, UUID(body["user"]["id"]))
            assert u is not None
            u.role = role
            s.commit()
    return {
        "user_id": body["user"]["id"],
        "username": body["user"]["username"],
        "device_id": device_id,
        "ik": ik,
        "dk": dk,
        "headers": {"Authorization": f"Bearer {body['access_token']}"},
    }


def _seed_peer(
    db: _SqliteTestDb,
    domain: str,
    sig_pub: bytes,
    *,
    base_url: str | None = None,
    max_concurrent_guests: int = 4,
) -> str:
    fp = sig_fingerprint_sha384(sig_pub).hex().lower()
    with SyncSession(bind=db.engine) as s:
        s.add(
            FederatedPeer(
                domain=domain.lower(),
                base_url=base_url or f"http://{domain.lower()}",
                community_name=f"Peer {domain}",
                server_sig_public_key=sig_pub,
                fingerprint_sha384=fp,
                status="peered",
                allow_campfires=True,
                allow_text_channels=True,
                allow_stream_broadcast=False,
                max_concurrent_guests=max_concurrent_guests,
                verified_at=datetime.now(UTC),
            )
        )
        s.commit()
    return fp


def _make_signed_card(
    domain: str,
    kp: Any,
    listed_rooms: list[dict[str, Any]],
    *,
    api_base_url: str | None = None,
    ttl_seconds: int = 3600,
) -> dict[str, Any]:
    now = datetime.now(UTC).replace(microsecond=0)
    card = {
        "schema_version": 1,
        "domain": domain,
        "api_base_url": api_base_url or f"http://{domain}",
        "community_name": f"Community {domain}",
        "description": "Cozy test campfire",
        "tags": ["cozy"],
        "public_link": None,
        "require_invite": True,
        "server_sig_public_key": _b64(kp.public_key),
        "server_sig_fingerprint_sha384": sig_fingerprint_sha384(kp.public_key).hex().lower(),
        "listed_rooms": listed_rooms,
        "linked_portals": [],
        "issued_at": now.isoformat().replace("+00:00", "Z"),
        "expires_at": (now + timedelta(seconds=ttl_seconds)).isoformat().replace("+00:00", "Z"),
    }
    sig = sig_sign(
        kp.private_key,
        canonical_json_compact(card).encode("utf-8"),
        domain_prefix=SERVER_CARD_SIG_DOMAIN,
    )
    return {"card": card, "signature": _b64(sig)}


class _FakeFedClient:
    def __init__(self, handler: Any) -> None:
        self._handler = handler

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = 10.0,
        max_bytes: int | None = None,
    ) -> FederationHttpResponse:
        del allowlist, timeout, max_bytes
        return await self._handler(method, url, headers=headers, content=content)


def test_alembic_0025_single_head_upgrade_downgrade(tmp_path: Path) -> None:
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    db_file = tmp_path / "mig.sqlite"
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    script = ScriptDirectory.from_config(alembic_cfg)
    heads = script.get_heads()
    assert heads == ["0032_phase22_privacy_and_constellation"]

    command.upgrade(alembic_cfg, "head")
    eng = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(eng)
        assert "portal_bindings" in insp.get_table_names()
        assert "user_contact_cards" in insp.get_table_names()
        user_cols = {c["name"] for c in insp.get_columns("users")}
        assert "inbound_reachability" in user_cols
    finally:
        eng.dispose()

    command.downgrade(alembic_cfg, "0024_phase10_wave5_bridge_bots")
    eng = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(eng)
        assert "portal_bindings" not in insp.get_table_names()
        assert "user_contact_cards" not in insp.get_table_names()
        user_cols = {c["name"] for c in insp.get_columns("users")}
        assert "inbound_reachability" not in user_cols
    finally:
        eng.dispose()

    command.upgrade(alembic_cfg, "head")


def test_pqc_domain_labels_and_manifests() -> None:
    assert PARTY_WHISPER_AAD_PREFIX == b"campfire-party-whisper-v1|"
    assert PARTY_WHISPER_SIG_DOMAIN == b"campfire-party-whisper-sig-v1|"
    assert VISIT_KEY_AAD_PREFIX == b"campfire-visit-key-v1|"
    assert VISIT_KEY_SIG_DOMAIN == b"campfire-visit-key-sig-v1|"

    cid = str(uuid4()).upper()
    pid = str(uuid4()).upper()
    sdev = str(uuid4()).upper()
    rdev = str(uuid4()).upper()
    pw_aad = build_party_whisper_aad(cid, pid, 2, sdev, rdev)
    assert pw_aad == (
        PARTY_WHISPER_AAD_PREFIX
        + f"{cid.lower()}|{pid.lower()}|2|{sdev.lower()}|{rdev.lower()}".encode()
    )
    vk_aad = build_visit_key_aad(cid, 3, sdev, rdev)
    assert vk_aad == (
        VISIT_KEY_AAD_PREFIX
        + f"{cid.lower()}|3|{sdev.lower()}|{rdev.lower()}".encode()
    )
    with pytest.raises(ValueError):
        build_party_whisper_aad("bad|id", pid, 1, sdev, rdev)
    with pytest.raises(ValueError):
        build_party_whisper_aad(cid, pid, 0, sdev, rdev)
    with pytest.raises(ValueError):
        build_visit_key_aad(cid, 0, sdev, rdev)
    with pytest.raises(ValueError):
        build_visit_key_aad(cid, 1, "bad\nid", rdev)

    reg = RoomManifestRegistry()
    assert "Portal_north_01" in reg.valid_portal_ids("forest_camp_v1")
    assert "Portal_north_01" in reg.valid_portal_ids("retro_forest_camp_2d_v1")
    assert "Portal_door_01" in reg.valid_portal_ids("medieval_tavern_2d_v1")


def test_capabilities_portals_warmth_and_snapshot_hydration(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "portals.sqlite")
    cfg = _make_settings(tmp_path)
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info").json()
            for cap in ("diegetic_portals", "party_travel", "open_reachability", "cek_visit"):
                assert cap in info["capabilities"]

            owner = _register(client, db, "owner", role="owner")
            ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "north-camp",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                    "max_occupants": 8,
                },
            )
            assert ch.status_code == 201, ch.text
            ch_id = ch.json()["id"]

            # Seed cached remote Server Card for warm & full rooms.
            remote_kp = sig_keygen()
            remote_warm_id = str(uuid4())
            remote_card = _make_signed_card(
                "ember.example",
                remote_kp,
                [
                    {
                        "channel_id": remote_warm_id,
                        "name": "ember-hearth",
                        "type": "campfire",
                        "scene_id": "retro_forest_camp_2d_v1",
                        "theme_tag": "fantasy",
                        "federation_access": "federated_public",
                        "occupant_count": 3,
                        "max_occupants": 8,
                    }
                ],
            )
            with SyncSession(bind=db.engine) as s:
                s.add(
                    FederationDirectoryCard(
                        domain="ember.example",
                        hop_distance=1,
                        source_peer_domain="ember.example",
                        server_sig_fingerprint_sha384=remote_card["card"][
                            "server_sig_fingerprint_sha384"
                        ],
                        card_json=remote_card["card"],
                        signature_b64=remote_card["signature"],
                        issued_at=datetime.now(UTC),
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                    )
                )
                s.commit()

            # Reject unknown portal_id for scene manifest.
            bad_pid = client.put(
                f"/api/v1/admin/channels/{ch_id}/portals/NotARealPortal",
                headers=owner["headers"],
                json={"target_domain": "ember.example", "target_channel_id": remote_warm_id},
            )
            assert bad_pid.status_code == 422

            # Reject SSRF target_domain.
            bad_dom = client.put(
                f"/api/v1/admin/channels/{ch_id}/portals/Portal_north_01",
                headers=owner["headers"],
                json={"target_domain": "169.254.169.254"},
            )
            assert bad_dom.status_code in (400, 422)

            # Bind valid portal to warm remote room.
            put_resp = client.put(
                f"/api/v1/admin/channels/{ch_id}/portals/Portal_north_01",
                headers=owner["headers"],
                json={
                    "target_domain": "ember.example",
                    "target_channel_id": remote_warm_id,
                    "display_label": "To Ember",
                },
            )
            assert put_resp.status_code == 200, put_resp.text
            p = put_resp.json()
            assert p["warmth_status"] == "warm"
            assert p["occupant_count"] == 3
            assert p["max_occupants"] == 8
            assert p["open_seats"] == 5

            # Hydrated on GET /portals and in room_snapshot on /join.
            listed = client.get(f"/api/v1/channels/{ch_id}/portals", headers=owner["headers"])
            assert listed.status_code == 200
            assert len(listed.json()) == 1

            joined = client.post(f"/api/v1/channels/{ch_id}/join", headers=owner["headers"])
            assert joined.status_code == 200, joined.text
            snap_portals = joined.json()["room_snapshot"]["portals"]
            assert len(snap_portals) == 1
            assert snap_portals[0]["portal_id"] == "Portal_north_01"
            assert snap_portals[0]["warmth_status"] == "warm"

            # Rebind to offline unknown domain -> offline.
            put_off = client.put(
                f"/api/v1/admin/channels/{ch_id}/portals/Portal_north_01",
                headers=owner["headers"],
                json={"target_domain": "offline.example"},
            )
            assert put_off.status_code == 200
            assert put_off.json()["warmth_status"] == "offline"

            # Verify DB persistence & delete.
            with SyncSession(bind=db.engine) as s:
                assert s.query(PortalBinding).count() == 1
            del_resp = client.delete(
                f"/api/v1/admin/channels/{ch_id}/portals/Portal_north_01",
                headers=owner["headers"],
            )
            assert del_resp.status_code == 200
            assert (
                client.get(f"/api/v1/channels/{ch_id}/portals", headers=owner["headers"]).json()
                == []
            )
    finally:
        db.dispose()


def test_party_travel_atomic_reserve_whisper_and_return_home(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "party.sqlite")
    cfg = _make_settings(tmp_path)
    peer_kp = sig_keygen()
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(app) as client:
            owner = _register(client, db, "leader", role="owner")
            friend = _register(client, db, "buddy", role="member")
            outsider = _register(client, db, "outsider", role="member")
            peer_fp = _seed_peer(db, "ember.example", peer_kp.public_key, max_concurrent_guests=2)

            ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "tavern",
                    "type": "campfire",
                    "scene_id": "medieval_tavern_2d_v1",
                    "max_occupants": 3,
                    "federation_access": "peered_only",
                },
            ).json()
            ch_id = ch["id"]

            # Gather -> join -> whisper envelope -> isolation -> leave -> epoch bump.
            gathered = client.post(
                f"/api/v1/channels/{ch_id}/party/gather",
                headers=owner["headers"],
                json={"target_domain": "ember.example", "target_channel_id": str(uuid4())},
            )
            assert gathered.status_code == 200
            party_id = gathered.json()["party_id"]

            joined = client.post(
                f"/api/v1/channels/{ch_id}/party/join",
                headers=friend["headers"],
                json={"party_id": party_id},
            )
            assert joined.status_code == 200
            party_epoch = joined.json()["party_epoch"]
            assert party_epoch == 2

            # Wrap MEK_party for friend device and sign with PARTY_WHISPER_SIG_DOMAIN.
            kem_ct, _ss = kem_encapsulate(friend["dk"].public_key)
            wrapped_key = aead_encrypt(b"\x11" * 32, b"\x22" * 12, b"mek-party-secret", b"aad")
            aad = build_party_whisper_aad(
                ch_id, party_id, party_epoch, owner["device_id"], friend["device_id"]
            )
            sig = sig_sign(
                owner["ik"].private_key,
                aad + b"|" + kem_ct + wrapped_key,
                domain_prefix=PARTY_WHISPER_SIG_DOMAIN,
            )

            # Reject tampered signature.
            bad_w = client.post(
                f"/api/v1/channels/{ch_id}/party/whisper-envelopes",
                headers=owner["headers"],
                json={
                    "party_id": party_id,
                    "party_epoch": party_epoch,
                    "sender_device_id": owner["device_id"],
                    "envelopes": [
                        {
                            "recipient_user_id": friend["user_id"],
                            "recipient_device_id": friend["device_id"],
                            "kem_ciphertext": _b64(kem_ct),
                            "wrapped_key": _b64(wrapped_key),
                            "sender_sig": _b64(b"\x00" * len(sig)),
                        }
                    ],
                },
            )
            assert bad_w.status_code == 400

            ok_w = client.post(
                f"/api/v1/channels/{ch_id}/party/whisper-envelopes",
                headers=owner["headers"],
                json={
                    "party_id": party_id,
                    "party_epoch": party_epoch,
                    "sender_device_id": owner["device_id"],
                    "envelopes": [
                        {
                            "recipient_user_id": friend["user_id"],
                            "recipient_device_id": friend["device_id"],
                            "kem_ciphertext": _b64(kem_ct),
                            "wrapped_key": _b64(wrapped_key),
                            "sender_sig": _b64(sig),
                        }
                    ],
                },
            )
            assert ok_w.status_code == 200, ok_w.text

            # Friend can fetch own envelope.
            got_w = client.get(
                f"/api/v1/channels/{ch_id}/party/whisper-envelopes"
                f"?party_id={party_id}&epoch={party_epoch}&device_id={friend['device_id']}",
                headers=friend["headers"],
            )
            assert got_w.status_code == 200
            assert len(got_w.json()) == 1

            # Outsider cannot fetch party whisper envelope.
            denied_w = client.get(
                f"/api/v1/channels/{ch_id}/party/whisper-envelopes"
                f"?party_id={party_id}&epoch={party_epoch}&device_id={outsider['device_id']}",
                headers=outsider["headers"],
            )
            assert denied_w.status_code == 403

            # Depart mints Party-Linked PQ Guest Passports <= 300s.
            depart = client.post(
                f"/api/v1/channels/{ch_id}/party/depart",
                headers=owner["headers"],
                json={
                    "party_id": party_id,
                    "target_domain": "ember.example",
                    "target_channel_id": ch_id,
                    "ttl_seconds": 300,
                },
            )
            assert depart.status_code == 200, depart.text
            passports = depart.json()["passports"]
            # Wave 23.3 security fix: HTTP response returns ONLY the caller's own passport;
            # other party members receive theirs exclusively via private ws_hub.send_to_user.
            assert len(passports) == 1
            assert passports[0]["user_id"] == str(owner["user_id"])
            verified_claims = asyncio.run(
                verify_guest_passport_token(
                    passports[0]["passport"],
                    expected_aud="ember.example",
                    peer_sig_public_key=app.state.server_identity.public_key,
                )
            )
            assert verified_claims["party_id"] == party_id
            assert verified_claims["party_size"] == 2
            assert verified_claims["aud"] == "ember.example"
            assert verified_claims["exp"] - verified_claims["iat"] <= 300

            # Signed S2S /api/v1/federation/party/reserve: atomic all-or-nothing.
            reserve_path = "/api/v1/federation/party/reserve"
            # Fill 2 of 3 seats first -> party of 2 MUST fail with 409 and leave 0 new reservations.
            room_state: RoomStateManager = app.state.room_state
            asyncio.run(room_state.reserve_slot(ch_id, str(uuid4()), 3))
            asyncio.run(room_state.reserve_slot(ch_id, str(uuid4()), 3))

            body_too_big = canonical_json_compact(
                {
                    "party_id": party_id,
                    "channel_id": ch_id,
                    "member_user_ids": [str(uuid4()), str(uuid4())],
                }
            ).encode("utf-8")
            s2s_hdrs = asyncio.run(
                sign_s2s_request(
                    server_sig_priv=peer_kp.private_key,
                    server_sig_fp_hex=peer_fp,
                    method="POST",
                    path_with_query=reserve_path,
                    origin_domain="ember.example",
                    target_domain="hearth.example",
                    raw_body=body_too_big,
                )
            )
            s2s_hdrs["Content-Type"] = "application/json"
            short_resp = client.post(reserve_path, headers=s2s_hdrs, content=body_too_big)
            assert short_resp.status_code == 409
            assert short_resp.json()["detail"] == "party_insufficient_capacity"

            # Direct unit check of PartyCapacityError with guest limit.
            with pytest.raises(PartyCapacityError):
                asyncio.run(
                    room_state.reserve_party_slots(
                        uuid4(),
                        [str(uuid4()), str(uuid4()), str(uuid4())],
                        max_occupants=16,
                        max_concurrent_guests=2,
                        current_guest_count=0,
                    )
                )

            # Return home with no active guest grants must NOT advance visit_epoch.
            ret = client.post(
                f"/api/v1/channels/{ch_id}/party/return-home",
                headers=owner["headers"],
                json={"party_id": party_id},
            )
            assert ret.status_code == 200
            assert ret.json()["revoked_count"] == 0
            assert ret.json()["visit_epoch"] == 0
            assert asyncio.run(room_state.get_party(ch_id, party_id)) is None
    finally:
        db.dispose()


def test_webfinger_and_delegated_well_known(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "wf.sqlite")
    cfg = _make_settings(
        tmp_path,
        allowlist=("hearth.example", "pine.example", "chat.pine.example"),
    )
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(app) as client:
            _register(client, db, "alice", role="owner")
            wf = client.get("/.well-known/webfinger?resource=acct:alice@hearth.example")
            assert wf.status_code == 200
            assert "application/jrd+json" in wf.headers["content-type"]
            assert wf.json()["subject"] == "acct:alice@hearth.example"

            assert client.get("/.well-known/webfinger?resource=mailto:a@b.c").status_code == 400
            assert (
                client.get("/.well-known/webfinger?resource=acct:nobody@hearth.example").status_code
                == 404
            )

            # Delegated apex -> subdomain discovery.
            pine_kp = sig_keygen()
            pine_fp = sig_fingerprint_sha384(pine_kp.public_key).hex().lower()

            async def _delegated_ok(
                _method: str, url: str, **_kw: Any
            ) -> FederationHttpResponse:
                if url == "http://pine.example/.well-known/campfire-server":
                    payload = {
                        "domain": "pine.example",
                        "api_base_url": "http://chat.pine.example",
                        "server_sig_fingerprint_sha384": pine_fp,
                        "federation_enabled": True,
                    }
                    payload["signature"] = _b64(
                        sig_sign(
                            pine_kp.private_key,
                            canonical_json_compact(payload).encode("utf-8"),
                            domain_prefix=WELL_KNOWN_SIG_DOMAIN,
                        )
                    )
                    return FederationHttpResponse(
                        status_code=200,
                        headers={},
                        content=json.dumps(payload).encode("utf-8"),
                    )
                if url == "http://chat.pine.example/api/v1/info":
                    return FederationHttpResponse(
                        status_code=200,
                        headers={},
                        content=json.dumps(
                            {
                                "home_domain": "pine.example",
                                "federation_enabled": True,
                                "pqc_suite_version": PQC_SUITE_VERSION,
                                "server_sig_public_key": _b64(pine_kp.public_key),
                                "server_sig_fingerprint_sha384": pine_fp,
                                "community_name": "Pine Camp",
                            }
                        ).encode("utf-8"),
                    )
                return FederationHttpResponse(status_code=404, headers={}, content=b"")

            class _FakeReq:
                class _App:
                    state = app.state

                app = _App()

            app.state.federation_client = _FakeFedClient(_delegated_ok)
            info = asyncio.run(
                discover_and_verify_peer(_FakeReq(), domain="pine.example", use_cache=False)  # type: ignore[arg-type]
            )
            assert info.base_url == "http://chat.pine.example"
            assert info.fingerprint_sha384 == pine_fp

            # Reject SSRF metadata IP in delegated api_base_url.
            async def _delegated_ssrf(
                _method: str, url: str, **_kw: Any
            ) -> FederationHttpResponse:
                return FederationHttpResponse(
                    status_code=200,
                    headers={},
                    content=json.dumps(
                        {
                            "domain": "pine.example",
                            "api_base_url": "http://169.254.169.254",
                            "server_sig_fingerprint_sha384": pine_fp,
                            "federation_enabled": True,
                        }
                    ).encode("utf-8"),
                )

            app.state.federation_client = _FakeFedClient(_delegated_ssrf)
            with pytest.raises(Exception) as exc_info:
                asyncio.run(
                    discover_and_verify_peer(_FakeReq(), domain="pine.example", use_cache=False)  # type: ignore[arg-type]
                )
            assert getattr(exc_info.value, "status_code", None) == 400
    finally:
        db.dispose()


def test_reachability_contact_cards_open_guests_and_cek_visit(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "reach.sqlite")
    cfg = _make_settings(tmp_path)
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(app) as client:
            alice = _register(client, db, "alice", role="owner")
            bob = _register(client, db, "bob", role="member")

            # Set alice to contact_card_only.
            r = client.put(
                "/api/v1/users/me/reachability",
                headers=alice["headers"],
                json={"inbound_reachability": "contact_card_only"},
            )
            assert r.status_code == 200
            assert r.json()["inbound_reachability"] == "contact_card_only"

            # Without token -> rejected.
            denied = client.post(
                "/api/v1/friends/request",
                headers=bob["headers"],
                json={"handle": "alice"},
            )
            assert denied.status_code == 403
            assert denied.json()["detail"] == "contact_card_required"

            # Create contact card -> URI returned once; DB stores ONLY SHA-384 hash.
            card_resp = client.post(
                "/api/v1/users/me/contact-cards",
                headers=alice["headers"],
                json={"label": "Conference", "max_uses": 1, "expires_in_hours": 24},
            )
            assert card_resp.status_code == 201, card_resp.text
            card_body = card_resp.json()
            intro_token = card_body["intro_token"]
            assert card_body["contact_uri"].startswith("campfire://contact/alice@hearth.example?fp=")
            assert f"intro={intro_token}" in card_body["contact_uri"]

            expected_hash = hashlib.sha384(intro_token.encode("utf-8")).hexdigest().lower()
            with SyncSession(bind=db.engine) as s:
                row = s.get(UserContactCard, UUID(card_body["id"]))
                assert row is not None
                assert row.intro_token_hash == expected_hash
                assert intro_token not in row.intro_token_hash

            # Listing never exposes raw token or hash.
            cards_list = client.get(
                "/api/v1/users/me/contact-cards", headers=alice["headers"]
            ).json()
            assert "intro_token" not in cards_list[0]
            assert "intro_token_hash" not in cards_list[0]

            # Bob uses valid intro_token -> succeeds & increments uses_count.
            ok_req = client.post(
                "/api/v1/friends/request",
                headers=bob["headers"],
                json={"handle": "alice", "intro_token": intro_token},
            )
            assert ok_req.status_code == 201, ok_req.text
            with SyncSession(bind=db.engine) as s:
                row = s.get(UserContactCard, UUID(card_body["id"]))
                assert row is not None and row.uses_count == 1

            # Revoke card.
            rev = client.delete(
                f"/api/v1/users/me/contact-cards/{card_body['id']}",
                headers=alice["headers"],
            )
            assert rev.status_code == 200

            # open_guests channel access & CEK_visit distribution.
            ch = client.post(
                "/api/v1/channels",
                headers=alice["headers"],
                json={"name": "open-camp", "type": "campfire"},
            ).json()
            ch_id = ch["id"]
            fed_upd = client.put(
                f"/api/v1/admin/channels/{ch_id}/federation-access",
                headers=alice["headers"],
                json={"federation_access": "open_guests"},
            )
            assert fed_upd.status_code == 200
            assert fed_upd.json()["federation_access"] == "open_guests"

            # Verify unpeered guest allowed on open_guests, blocked domain still denied.
            async def _check_open_guest() -> tuple[bool, bool]:
                async with db.session_factory() as adb:
                    ch_obj = await adb.get(Channel, UUID(ch_id))
                    assert ch_obj is not None
                    unpeered = User(
                        id=uuid4(),
                        username="guest_unpeered",
                        home_domain="visitor.example",
                        auth_salt=os.urandom(16),
                        display_name="Visitor",
                        role="guest",
                        status="active",
                        is_remote=True,
                        remote_username="visitor",
                    )
                    allowed_ok = await can_guest_access_channel(adb, unpeered, ch_obj)
                    adb.add(FederatedDomainRule(domain="visitor.example", rule="block"))
                    await adb.commit()
                    blocked_ok = await can_guest_access_channel(adb, unpeered, ch_obj)
                    return allowed_ok, blocked_ok

            allowed_ok, blocked_ok = asyncio.run(_check_open_guest())
            assert allowed_ok is True
            assert blocked_ok is False

            # Upload & fetch CEK_visit signed with VISIT_KEY_SIG_DOMAIN.
            kem_ct, _ss = kem_encapsulate(bob["dk"].public_key)
            wrapped_vk = aead_encrypt(b"\x33" * 32, b"\x44" * 12, b"cek-visit-key", b"vk")
            vk_aad = build_visit_key_aad(ch_id, 1, alice["device_id"], bob["device_id"])
            vk_sig = sig_sign(
                alice["ik"].private_key,
                vk_aad + b"|" + kem_ct + wrapped_vk,
                domain_prefix=VISIT_KEY_SIG_DOMAIN,
            )
            up_vk = client.post(
                f"/api/v1/channels/{ch_id}/visit-keys",
                headers=alice["headers"],
                json={
                    "visit_epoch": 1,
                    "sender_device_id": alice["device_id"],
                    "envelopes": [
                        {
                            "recipient_device_id": bob["device_id"],
                            "kem_ciphertext": _b64(kem_ct),
                            "wrapped_key": _b64(wrapped_vk),
                            "sender_sig": _b64(vk_sig),
                        }
                    ],
                },
            )
            assert up_vk.status_code == 200, up_vk.text

            bob_vk = client.get(
                f"/api/v1/channels/{ch_id}/visit-keys?epoch=1&device_id={bob['device_id']}",
                headers=bob["headers"],
            )
            assert bob_vk.status_code == 200
            assert len(bob_vk.json()) == 1

            # Alice's device cannot fetch bob's CEK_visit envelope.
            alice_vk = client.get(
                f"/api/v1/channels/{ch_id}/visit-keys?epoch=1&device_id={alice['device_id']}",
                headers=alice["headers"],
            )
            assert alice_vk.status_code == 200
            assert alice_vk.json() == []
    finally:
        db.dispose()


def test_server_card_cache_concurrent_gossip_and_smtp_ssrf(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "scale.sqlite")
    cfg = _make_settings(tmp_path, allowlist=("hearth.example", "p1.example", "p2.example"))
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(app) as client:
            owner = _register(client, db, "owner", role="owner")
            with SyncSession(bind=db.engine) as s:
                sc = s.get(ServerSettings, 1)
                assert sc is not None
                sc.discovery_gossip_enabled = True
                s.commit()

            # 15s RAM cache returns identical object until invalidated.
            async def _test_cache() -> tuple[bool, bool]:
                async with db.session_factory() as adb:
                    c1 = await build_and_sign_server_card(app.state, adb)
                    c2 = await build_and_sign_server_card(app.state, adb)
                    invalidate_local_server_card_cache(app.state)
                    c3 = await build_and_sign_server_card(app.state, adb)
                    return (c1 is c2), (c1 is not c3)

            same_cached, refreshed = asyncio.run(_test_cache())
            assert same_cached is True
            assert refreshed is True

            # Concurrent gossip runs peers in parallel under Semaphore(16).
            kp1, kp2 = sig_keygen(), sig_keygen()
            _seed_peer(db, "p1.example", kp1.public_key)
            _seed_peer(db, "p2.example", kp2.public_key)
            card1 = _make_signed_card("p1.example", kp1, [])
            card2 = _make_signed_card("p2.example", kp2, [])
            inflight = 0
            max_inflight = 0

            async def _gossip_handler(
                _method: str, url: str, **_kw: Any
            ) -> FederationHttpResponse:
                nonlocal inflight, max_inflight
                inflight += 1
                max_inflight = max(max_inflight, inflight)
                await asyncio.sleep(0.05)
                inflight -= 1
                if url == "http://p1.example/api/v1/federation/card":
                    return FederationHttpResponse(
                        status_code=200,
                        headers={},
                        content=json.dumps(card1).encode("utf-8"),
                    )
                if url == "http://p2.example/api/v1/federation/card":
                    return FederationHttpResponse(
                        status_code=200,
                        headers={},
                        content=json.dumps(card2).encode("utf-8"),
                    )
                return FederationHttpResponse(status_code=404, headers={}, content=b"")

            gossip_res = asyncio.run(
                sync_peer_directory_gossip(
                    app.state,
                    db.session_factory,
                    federation_client=_FakeFedClient(_gossip_handler),
                )
            )
            assert gossip_res["peers_queried"] == 2
            assert gossip_res["cards_verified"] == 2
            assert max_inflight >= 2

            # SMTP SSRF guard blocks loopback, metadata, private IPs, and path/query/port.
            for bad_host in (
                "127.0.0.1",
                "localhost",
                "169.254.169.254",
                "10.0.0.1",
                "smtp.example.org:587",
                "smtp.example.org/path",
                "smtp.example.org?foo=bar",
            ):
                resp = client.patch(
                    "/api/v1/admin/settings",
                    headers=owner["headers"],
                    json={"smtp": {"host": bad_host, "port": 587, "starttls": True}},
                )
                assert resp.status_code == 422, (
                    f"expected 422 for {bad_host}, got {resp.status_code}"
                )
    finally:
        db.dispose()


def test_phase14_security_audit_regressions(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "sec_reg.sqlite")
    cfg = _make_settings(
        tmp_path,
        allowlist=("hearth.example", "ember.example", "pine.example", "chat.pine.example"),
    )
    peer_kp = sig_keygen()
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    try:
        with TestClient(app) as client:
            owner = _register(client, db, "owner", role="owner")
            alice = _register(client, db, "alice", role="member")
            bob = _register(client, db, "bob", role="member")
            outsider = _register(client, db, "outsider", role="member")
            peer_fp = _seed_peer(db, "ember.example", peer_kp.public_key, max_concurrent_guests=4)

            # 1. S2S friend-request action="accept" bypass rejected without pending_out.
            accept_path = "/api/v1/federation/friend-requests"
            accept_body = canonical_json_compact(
                {
                    "action": "accept",
                    "from_username": "mallory",
                    "from_domain": "ember.example",
                    "to_username": "alice",
                }
            ).encode("utf-8")
            accept_hdrs = asyncio.run(
                sign_s2s_request(
                    server_sig_priv=peer_kp.private_key,
                    server_sig_fp_hex=peer_fp,
                    method="POST",
                    path_with_query=accept_path,
                    origin_domain="ember.example",
                    target_domain="hearth.example",
                    raw_body=accept_body,
                )
            )
            accept_hdrs["Content-Type"] = "application/json"
            bad_accept = client.post(accept_path, headers=accept_hdrs, content=accept_body)
            assert bad_accept.status_code in (403, 404), bad_accept.text
            with SyncSession(bind=db.engine) as s:
                edge = (
                    s.query(Friendship)
                    .filter(
                        Friendship.user_id == UUID(alice["user_id"]),
                        Friendship.peer_handle == "mallory@ember.example",
                    )
                    .one_or_none()
                )
                assert edge is None

            # Also verify non-pending_out (e.g. pending_in) is rejected.
            with SyncSession(bind=db.engine) as s:
                s.add(
                    Friendship(
                        id=uuid4(),
                        user_id=UUID(alice["user_id"]),
                        peer_user_id=None,
                        peer_handle="mallory@ember.example",
                        peer_domain="ember.example",
                        status="pending_in",
                    )
                )
                s.commit()
            accept_hdrs2 = asyncio.run(
                sign_s2s_request(
                    server_sig_priv=peer_kp.private_key,
                    server_sig_fp_hex=peer_fp,
                    method="POST",
                    path_with_query=accept_path,
                    origin_domain="ember.example",
                    target_domain="hearth.example",
                    raw_body=accept_body,
                )
            )
            accept_hdrs2["Content-Type"] = "application/json"
            bad_accept2 = client.post(accept_path, headers=accept_hdrs2, content=accept_body)
            assert bad_accept2.status_code == 403, bad_accept2.text

            # 2. return-home unauthorized 403 for non-member, non-leader, non-staff.
            ch_open = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "open-reg",
                    "type": "campfire",
                    "scene_id": "medieval_tavern_2d_v1",
                    "max_occupants": 10,
                    "federation_access": "open_guests",
                },
            ).json()
            ch_open_id = ch_open["id"]

            party_resp = client.post(
                f"/api/v1/channels/{ch_open_id}/party/gather",
                headers=alice["headers"],
                json={},
            )
            assert party_resp.status_code == 200
            party_id = party_resp.json()["party_id"]

            unauth_ret = client.post(
                f"/api/v1/channels/{ch_open_id}/party/return-home",
                headers=outsider["headers"],
                json={"party_id": party_id},
            )
            assert unauth_ret.status_code == 403, unauth_ret.text

            # 3. /party/leave on missing party_id returns 404.
            missing_leave = client.post(
                f"/api/v1/channels/{ch_open_id}/party/leave",
                headers=alice["headers"],
                json={"party_id": str(uuid4())},
            )
            assert missing_leave.status_code == 404, missing_leave.text

            # 4. Suspended peer denied on open_guests.
            susp_kp = sig_keygen()
            susp_fp = sig_fingerprint_sha384(susp_kp.public_key).hex().lower()
            with SyncSession(bind=db.engine) as s:
                s.add(
                    FederatedPeer(
                        domain="suspended.example",
                        base_url="http://suspended.example",
                        community_name="Suspended",
                        server_sig_public_key=susp_kp.public_key,
                        fingerprint_sha384=susp_fp,
                        status="suspended",
                        allow_campfires=True,
                        allow_text_channels=True,
                        allow_stream_broadcast=False,
                        max_concurrent_guests=4,
                        verified_at=datetime.now(UTC),
                    )
                )
                s.commit()

            async def _check_suspended_open() -> bool:
                async with db.session_factory() as adb:
                    ch_obj = await adb.get(Channel, UUID(ch_open_id))
                    assert ch_obj is not None
                    g = User(
                        id=uuid4(),
                        username="guest_susp",
                        home_domain="suspended.example",
                        auth_salt=os.urandom(16),
                        display_name="Susp",
                        role="guest",
                        status="active",
                        is_remote=True,
                        remote_username="susp",
                    )
                    return await can_guest_access_channel(adb, g, ch_obj)

            assert asyncio.run(_check_suspended_open()) is False

            # 5. visit-keys rejects non-member recipient with 403 and wild epoch jump with 409.
            ch_priv = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "priv-vk",
                    "type": "campfire",
                    "scene_id": "medieval_tavern_2d_v1",
                    "is_private": True,
                },
            ).json()
            ch_priv_id = ch_priv["id"]
            kem_ct, _ = kem_encapsulate(outsider["dk"].public_key)
            wrapped_vk = aead_encrypt(b"\x33" * 32, b"\x44" * 12, b"cek-visit-key", b"vk")
            vk_aad = build_visit_key_aad(ch_priv_id, 1, owner["device_id"], outsider["device_id"])
            vk_sig = sig_sign(
                owner["ik"].private_key,
                vk_aad + b"|" + kem_ct + wrapped_vk,
                domain_prefix=VISIT_KEY_SIG_DOMAIN,
            )
            bad_rec_vk = client.post(
                f"/api/v1/channels/{ch_priv_id}/visit-keys",
                headers=owner["headers"],
                json={
                    "visit_epoch": 1,
                    "sender_device_id": owner["device_id"],
                    "envelopes": [
                        {
                            "recipient_device_id": outsider["device_id"],
                            "kem_ciphertext": _b64(kem_ct),
                            "wrapped_key": _b64(wrapped_vk),
                            "sender_sig": _b64(vk_sig),
                        }
                    ],
                },
            )
            assert bad_rec_vk.status_code == 403, bad_rec_vk.text

            jump_vk = client.post(
                f"/api/v1/channels/{ch_open_id}/visit-keys",
                headers=owner["headers"],
                json={
                    "visit_epoch": 99,
                    "sender_device_id": owner["device_id"],
                    "envelopes": [
                        {
                            "recipient_device_id": bob["device_id"],
                            "kem_ciphertext": _b64(kem_ct),
                            "wrapped_key": _b64(wrapped_vk),
                            "sender_sig": _b64(vk_sig),
                        }
                    ],
                },
            )
            assert jump_vk.status_code == 409, jump_vk.text

            # 6. federation_access narrowing revokes existing unpeered guest grants.
            unpeered_guest_id = uuid4()
            unpeered_dev_id = uuid4()
            with SyncSession(bind=db.engine) as s:
                s.add(
                    User(
                        id=unpeered_guest_id,
                        username=f"fed_unpeered_{uuid4().hex[:6]}",
                        remote_username="roamer",
                        home_domain="roamer.example",
                        auth_salt=b"\x00" * 16,
                        display_name="Roamer",
                        role="guest",
                        status="active",
                        is_remote=True,
                    )
                )
                s.flush()
                uk_ik = sig_keygen()
                uk_dk = kem_keygen()
                s.add(
                    UserIdentityKey(
                        id=uuid4(),
                        user_id=unpeered_guest_id,
                        device_id=unpeered_dev_id,
                        device_label_ciphertext=b"remote",
                        ik_sig_pub=uk_ik.public_key,
                        dk_kem_pub=uk_dk.public_key,
                        device_self_sig=b"\x01" * 3373,
                        fingerprint_sha384=sig_fingerprint_sha384(uk_ik.public_key).hex().lower(),
                    )
                )
                s.add(
                    FederatedGuestGrant(
                        user_id=unpeered_guest_id,
                        channel_id=UUID(ch_open_id),
                        peer_domain="roamer.example",
                        min_epoch=1,
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                    )
                )
                s.commit()

            narrow_resp = client.put(
                f"/api/v1/admin/channels/{ch_open_id}/federation-access",
                headers=owner["headers"],
                json={"federation_access": "peered_only"},
            )
            assert narrow_resp.status_code == 200, narrow_resp.text
            with SyncSession(bind=db.engine) as s:
                grant_after = s.get(FederatedGuestGrant, (unpeered_guest_id, UUID(ch_open_id)))
                assert grant_after is None

            # PATCH /api/v1/channels/{id} narrowing peered_only -> local_only revokes grants.
            peered_guest_id = uuid4()
            with SyncSession(bind=db.engine) as s:
                s.add(
                    User(
                        id=peered_guest_id,
                        username=f"fed_peered_{uuid4().hex[:6]}",
                        remote_username="friend",
                        home_domain="ember.example",
                        auth_salt=b"\x00" * 16,
                        display_name="Friend",
                        role="guest",
                        status="active",
                        is_remote=True,
                    )
                )
                s.flush()
                s.add(
                    FederatedGuestGrant(
                        user_id=peered_guest_id,
                        channel_id=UUID(ch_open_id),
                        peer_domain="ember.example",
                        min_epoch=1,
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                    )
                )
                s.commit()

            patch_narrow = client.patch(
                f"/api/v1/channels/{ch_open_id}",
                headers=owner["headers"],
                json={"federation_access": "local_only"},
            )
            assert patch_narrow.status_code == 200, patch_narrow.text
            with SyncSession(bind=db.engine) as s:
                grant_after2 = s.get(FederatedGuestGrant, (peered_guest_id, UUID(ch_open_id)))
                assert grant_after2 is None

            # 7. Unsigned delegated .well-known fails closed with 400.
            pine_kp = sig_keygen()
            pine_fp = sig_fingerprint_sha384(pine_kp.public_key).hex().lower()

            async def _delegated_unsigned(
                _method: str, url: str, **_kw: Any
            ) -> FederationHttpResponse:
                if url == "http://pine.example/.well-known/campfire-server":
                    return FederationHttpResponse(
                        status_code=200,
                        headers={},
                        content=json.dumps(
                            {
                                "domain": "pine.example",
                                "api_base_url": "http://chat.pine.example",
                                "server_sig_fingerprint_sha384": pine_fp,
                                "federation_enabled": True,
                            }
                        ).encode("utf-8"),
                    )
                return FederationHttpResponse(
                    status_code=200,
                    headers={},
                    content=json.dumps(
                        {
                            "home_domain": "pine.example",
                            "federation_enabled": True,
                            "pqc_suite_version": PQC_SUITE_VERSION,
                            "server_sig_public_key": _b64(pine_kp.public_key),
                            "server_sig_fingerprint_sha384": pine_fp,
                            "community_name": "Pine Camp",
                        }
                    ).encode("utf-8"),
                )

            class _FakeReq:
                class _App:
                    state = app.state

                app = _App()

            app.state.federation_client = _FakeFedClient(_delegated_unsigned)
            from fastapi import HTTPException

            with pytest.raises(HTTPException) as exc_info:
                asyncio.run(
                    discover_and_verify_peer(
                        _FakeReq(), domain="pine.example", use_cache=False  # type: ignore[arg-type]
                    )
                )
            assert exc_info.value.status_code == 400
    finally:
        db.dispose()

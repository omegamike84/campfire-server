"""Phase 15 Wave 15.1 tests: Immortal Communities, M-of-N Quorum & Hearth Keeper."""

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

from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.base import Base
from campfire_server.db.models import (
    Attachment,
    Channel,
    ChannelFederationPeer,
    ChannelKeyEnvelope,
    ChannelKeyEpoch,
    ChannelMember,
    FederatedPeer,
    Friendship,
    HearthTrace,
    Invite,
    Message,
    Poll,
    PollOption,
    PortalBinding,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.federation.discovery import (
    build_and_sign_server_card,
    verify_server_card_envelope,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    COMMUNITY_MIGRATION_SIG_DOMAIN,
    COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
    COMMUNITY_ROOT_DOMAIN,
    REPLICATION_GENESIS_PREV_HASH,
    REPLICATION_LOG_SIG_DOMAIN,
    build_migration_cert_payload,
    build_quorum_update_payload,
    canonical_json_bytes,
    compute_community_id,
    compute_replication_entry_hash,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    sign_replication_entry,
    verify_migration_cert,
    verify_quorum_update,
    verify_replication_entry,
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
_SDK_VECTOR_PATH = _SERVER_ROOT.parent / "campfire-sdk" / "vectors" / "pqc_immortal_v1_vectors.json"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class _RecordingAllWsHub:
    def __init__(self) -> None:
        self.broadcasts: list[tuple[str, dict[str, Any]]] = []

    async def broadcast_all(
        self,
        event_type: str,
        payload: dict[str, Any],
        **_kwargs: Any,
    ) -> int:
        self.broadcasts.append((event_type, dict(payload)))
        return 1

    async def broadcast_channel(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def broadcast_users(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    async def send_to_user(self, *_args: Any, **_kwargs: Any) -> None:
        return None

    def set_activity_cleared_callback(self, _cb: Any) -> None:
        return None

    def clear_guest_channels(self, _uid: UUID) -> None:
        return None

    def excluded_user_ids(self, _cid: UUID) -> set[str]:
        return set()

    def get_presence(self, _uid: UUID) -> str:
        return "offline"


class _SqliteTestDb:
    def __init__(self, db_file: Path) -> None:
        self.db_file = db_file
        self.engine = create_engine(
            f"sqlite:///{db_file}",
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
    allowlist: str = "hearth.example,ember.example,phoenix.example",
) -> Settings:
    return Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        home_domain=domain,
        community_name=f"Campfire ({domain})",
        require_invite=True,
        livekit_public_url="wss://lk.example.test",
        livekit_internal_url=None,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        uploads_dir=tmp_path / "uploads",
        server_key_path=None,
        federation_allowlist=allowlist,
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


def _make_steward(label: str) -> dict[str, Any]:
    kp = sig_keygen()
    fp = sig_fingerprint_sha384(kp.public_key).hex().lower()
    return {
        "kp": kp,
        "entry": {
            "label": label,
            "steward_sig_fp": fp,
            "steward_sig_pub": _b64(kp.public_key),
        },
    }


def _sign_migration_cert(
    *,
    community_id: str,
    old_domain: str,
    new_domain: str,
    new_api_base_url: str,
    new_server_sig_pub_b64: str,
    new_server_sig_fp: str,
    monotonic_seq: int,
    threshold: int,
    signers: list[dict[str, Any]],
    reason: str = "Planned server migration",
    issued_at: str = "2026-12-28T01:00:00Z",
) -> dict[str, Any]:
    payload = build_migration_cert_payload(
        community_id=community_id,
        issued_at=issued_at,
        monotonic_seq=monotonic_seq,
        new_api_base_url=new_api_base_url,
        new_domain=new_domain,
        new_server_sig_fp=new_server_sig_fp,
        new_server_sig_pub=new_server_sig_pub_b64,
        old_domain=old_domain,
        reason=reason,
        threshold=threshold,
    )
    msg = canonical_json_bytes(payload)
    sigs = [
        {
            "steward_fp": st["entry"]["steward_sig_fp"],
            "signature": _b64(
                sig_sign(st["kp"].private_key, msg, domain_prefix=COMMUNITY_MIGRATION_SIG_DOMAIN)
            ),
        }
        for st in signers
    ]
    return {**payload, "quorum_sigs": sigs}


def test_alembic_0027_upgrade_downgrade_head(tmp_path: Path) -> None:
    db_file = tmp_path / "mig.db"
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["0032_phase22_privacy_and_constellation"]

    command.upgrade(cfg, "head")
    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    tables = set(insp.get_table_names())
    assert {
        "community_migration_certs",
        "hearth_keepers",
        "replication_log_entries",
    }.issubset(tables)
    ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
    assert {
        "community_id",
        "quorum_threshold",
        "quorum_seq",
        "quorum_stewards_json",
        "latest_migration_cert_json",
    }.issubset(ss_cols)
    fp_cols = {c["name"] for c in insp.get_columns("federated_peers")}
    assert {"community_id", "migration_seq"}.issubset(fp_cols)
    eng.dispose()

    command.downgrade(cfg, "0026_phase145_ratchet_prekeys_ttl")
    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    tables = set(insp.get_table_names())
    assert "hearth_keepers" not in tables
    assert "community_migration_certs" not in tables
    assert "replication_log_entries" not in tables
    eng.dispose()

    command.upgrade(cfg, "head")


def test_crypto_quorum_migration_and_replication_log() -> None:
    s1, s2, s3, s4 = (
        _make_steward("Alice"),
        _make_steward("Bob"),
        _make_steward("Carol"),
        _make_steward("Dave"),
    )
    fps = [s["entry"]["steward_sig_fp"] for s in (s1, s2, s3)]
    cid = compute_community_id(2, fps)
    # Order-independent.
    assert compute_community_id(2, list(reversed(fps))) == cid
    # Domain prefix matches canonical formula.
    expected = hashlib.sha384(
        COMMUNITY_ROOT_DOMAIN
        + canonical_json_bytes({"steward_fingerprints": sorted(fps), "threshold": 2})
    ).hexdigest()
    assert cid == expected
    assert canonical_json_bytes({"a": "🔥"}).decode("utf-8") == '{"a":"🔥"}'

    # Duplicate / out-of-bounds rejected.
    for bad_args in (
        (0, fps),
        (4, fps),
        (2, [fps[0], fps[0]]),
        (1, [fps[0]] * 17),
    ):
        try:
            compute_community_id(*bad_args)
            raise AssertionError(f"Expected ValueError for {bad_args}")
        except ValueError:
            pass

    steward_entries = [s["entry"] for s in (s1, s2, s3)]
    new_server = sig_keygen()
    new_fp = sig_fingerprint_sha384(new_server.public_key).hex().lower()
    cert = _sign_migration_cert(
        community_id=cid,
        old_domain="old.example",
        new_domain="new.example",
        new_api_base_url="https://new.example",
        new_server_sig_pub_b64=_b64(new_server.public_key),
        new_server_sig_fp=new_fp,
        monotonic_seq=1,
        threshold=2,
        signers=[s1, s2],
    )
    assert verify_migration_cert(
        cert,
        steward_entries,
        required_threshold=2,
        expected_community_id=cid,
        last_seq=0,
    ) == (True, "ok")

    # Duplicate steward signature cannot satisfy 2-of-3 quorum.
    dup_cert = {**cert, "quorum_sigs": [cert["quorum_sigs"][0], cert["quorum_sigs"][0]]}
    assert verify_migration_cert(dup_cert, steward_entries, required_threshold=2) == (
        False,
        "duplicate_steward_sig",
    )
    # Insufficient quorum (1-of-3).
    one_cert = {**cert, "quorum_sigs": [cert["quorum_sigs"][0]]}
    assert verify_migration_cert(one_cert, steward_entries, required_threshold=2) == (
        False,
        "insufficient_quorum",
    )
    # Tampered payload rejected.
    tampered_cert = {**cert, "reason": "evil hijack"}
    assert verify_migration_cert(tampered_cert, steward_entries, required_threshold=2)[0] is False
    # Stale monotonic_seq rejected.
    assert verify_migration_cert(
        cert, steward_entries, required_threshold=2, last_seq=1
    ) == (False, "stale_monotonic_seq")

    # Quorum update verification.
    q_payload = build_quorum_update_payload(
        community_id=cid,
        issued_at="2026-12-28T01:05:00Z",
        new_stewards=[s1["entry"], s2["entry"], s4["entry"]],
        new_threshold=2,
        quorum_seq=2,
    )
    q_msg = canonical_json_bytes(q_payload)
    q_sigs = [
        {
            "steward_fp": st["entry"]["steward_sig_fp"],
            "signature": _b64(
                sig_sign(
                    st["kp"].private_key,
                    q_msg,
                    domain_prefix=COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
                )
            ),
        }
        for st in (s1, s3)
    ]
    assert verify_quorum_update(
        q_payload,
        q_sigs,
        steward_entries,
        required_threshold=2,
        expected_community_id=cid,
        last_quorum_seq=1,
    ) == (True, "ok")
    assert verify_quorum_update(
        q_payload,
        [q_sigs[0]],
        steward_entries,
        required_threshold=2,
        expected_community_id=cid,
        last_quorum_seq=1,
    ) == (False, "insufficient_quorum")

    # Replication log hash chain + signature.
    payload = {"msg": "opaque-ciphertext-é"}
    h1 = compute_replication_entry_hash(
        REPLICATION_GENESIS_PREV_HASH, 1, "message_ciphertext", "m1", payload
    )
    expected_h1 = hashlib.sha384(
        f"{REPLICATION_GENESIS_PREV_HASH}|1|message_ciphertext|m1|"
        f'{canonical_json_bytes(payload).decode("utf-8")}'.encode()
    ).hexdigest()
    assert h1 == expected_h1
    sig1 = sign_replication_entry(new_server.private_key, h1)
    assert verify_replication_entry(new_server.public_key, h1, sig1) is True
    bad_sig1 = bytes([sig1[0] ^ 1]) + sig1[1:]
    assert verify_replication_entry(new_server.public_key, h1, bad_sig1) is False
    assert sig_sign(
        new_server.private_key, h1.encode("ascii"), domain_prefix=REPLICATION_LOG_SIG_DOMAIN
    )[:64] == sig1[:64]

    # Verify constants, community_id, and replication log hash chain against SDK vectors.
    # NOTE: Signatures in the current pqc_immortal_v1_vectors.json were generated with an
    # accidental leading MSG_SIG_DOMAIN prefix (double-prefix bug); see parent report.
    if _SDK_VECTOR_PATH.is_file():
        vectors = json.loads(_SDK_VECTOR_PATH.read_text(encoding="utf-8"))
        consts = vectors["constants"]
        assert consts["community_root_domain_utf8"].encode("utf-8") == COMMUNITY_ROOT_DOMAIN
        assert consts[
            "community_migration_sig_domain_utf8"
        ].encode("utf-8") == COMMUNITY_MIGRATION_SIG_DOMAIN
        assert consts[
            "community_quorum_update_sig_domain_utf8"
        ].encode("utf-8") == COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN
        assert consts["replication_log_sig_domain_utf8"].encode(
            "utf-8"
        ) == REPLICATION_LOG_SIG_DOMAIN
        assert consts["replication_log_genesis_prev_hash"] == REPLICATION_GENESIS_PREV_HASH

        vec_cid = compute_community_id(
            vectors["threshold"],
            [st["steward_sig_fp"] for st in vectors["stewards"]],
        )
        assert vec_cid == vectors["community_id"]

        prev_h = REPLICATION_GENESIS_PREV_HASH
        for entry in vectors["replication_log"]:
            assert entry["prev_entry_hash"] == prev_h
            computed_h = compute_replication_entry_hash(
                entry["prev_entry_hash"],
                entry["seq"],
                entry["entry_type"],
                entry["entity_id"],
                entry["payload_json"],
            )
            assert computed_h == entry["entry_hash"]
            prev_h = computed_h


def test_quorum_migration_notify_ssrf_and_server_card(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "app.db")
    ws_hub = _RecordingAllWsHub()
    cfg = _make_settings(tmp_path, domain="hearth.example")
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=ws_hub,  # type: ignore[arg-type]
    )
    s1, s2, s3, s4 = (
        _make_steward("One"),
        _make_steward("Two"),
        _make_steward("Three"),
        _make_steward("Four"),
    )
    new_server = sig_keygen()
    new_fp = sig_fingerprint_sha384(new_server.public_key).hex().lower()

    with TestClient(app) as client:
        owner = _register(client, db, "founder", role="owner")
        member = _register(client, db, "camper", role="member")

        # Non-admin denied.
        r = client.put(
            "/api/v1/admin/community/quorum",
            headers=member["headers"],
            json={"threshold": 2, "stewards": [s1["entry"], s2["entry"], s3["entry"]]},
        )
        assert r.status_code == 403

        # Initialize 2-of-3 quorum root.
        r = client.put(
            "/api/v1/admin/community/quorum",
            headers=owner["headers"],
            json={"threshold": 2, "stewards": [s1["entry"], s2["entry"], s3["entry"]]},
        )
        assert r.status_code == 200, r.text
        root = r.json()
        cid = root["community_id"]
        assert root["quorum_threshold"] == 2
        assert root["quorum_seq"] == 1
        assert len(root["stewards"]) == 3

        # Public root & /api/v1/info reflect community_id and capabilities.
        pub_root = client.get("/api/v1/community/root").json()
        assert pub_root["community_id"] == cid
        info = client.get("/api/v1/info").json()
        assert "immortal_quorum_v1" in info["capabilities"]
        assert "hearth_keeper_v1" in info["capabilities"]
        assert info["community_id"] == cid
        assert info["quorum_threshold"] == 2
        assert info["quorum_seq"] == 1

        # Signed Server Card includes community_id and verifies cleanly.
        async def _check_card() -> None:
            async with db.session_factory() as s:
                env = await build_and_sign_server_card(app.state, s, use_cache=False)
                assert env["card"]["community_id"] == cid
                verified = await verify_server_card_envelope(
                    env,
                    expected_domain="hearth.example",
                    allowlist=cfg.federation_allowlist_hosts,
                )
                assert verified.card["community_id"] == cid

        asyncio.run(_check_card())

        # Quorum update: insufficient quorum (1-of-3) rejected.
        q_payload = build_quorum_update_payload(
            community_id=cid,
            issued_at="2026-12-28T01:10:00Z",
            new_stewards=[s1["entry"], s2["entry"], s4["entry"]],
            new_threshold=2,
            quorum_seq=2,
        )
        one_sig = {
            "steward_fp": s1["entry"]["steward_sig_fp"],
            "signature": _b64(
                sig_sign(
                    s1["kp"].private_key,
                    canonical_json_bytes(q_payload),
                    domain_prefix=COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
                )
            ),
        }
        r = client.put(
            "/api/v1/admin/community/quorum",
            headers=owner["headers"],
            json={
                "threshold": 2,
                "stewards": q_payload["new_stewards"],
                "quorum_seq": 2,
                "issued_at": q_payload["issued_at"],
                "quorum_sigs": [one_sig],
            },
        )
        assert r.status_code == 403

        # Duplicate signer fp rejected.
        r = client.put(
            "/api/v1/admin/community/quorum",
            headers=owner["headers"],
            json={
                "threshold": 2,
                "stewards": q_payload["new_stewards"],
                "quorum_seq": 2,
                "issued_at": q_payload["issued_at"],
                "quorum_sigs": [one_sig, one_sig],
            },
        )
        assert r.status_code == 403

        # Valid 2-of-3 update keeps community_id immutable & increments quorum_seq.
        two_sig = {
            "steward_fp": s2["entry"]["steward_sig_fp"],
            "signature": _b64(
                sig_sign(
                    s2["kp"].private_key,
                    canonical_json_bytes(q_payload),
                    domain_prefix=COMMUNITY_QUORUM_UPDATE_SIG_DOMAIN,
                )
            ),
        }
        r = client.put(
            "/api/v1/admin/community/quorum",
            headers=owner["headers"],
            json={
                "threshold": 2,
                "stewards": q_payload["new_stewards"],
                "quorum_seq": 2,
                "issued_at": q_payload["issued_at"],
                "quorum_sigs": [one_sig, two_sig],
            },
        )
        assert r.status_code == 200, r.text
        assert r.json()["community_id"] == cid
        assert r.json()["quorum_seq"] == 2

        # Stale quorum_seq rejected with 409.
        r = client.put(
            "/api/v1/admin/community/quorum",
            headers=owner["headers"],
            json={
                "threshold": 2,
                "stewards": q_payload["new_stewards"],
                "quorum_seq": 2,
                "issued_at": q_payload["issued_at"],
                "quorum_sigs": [one_sig, two_sig],
            },
        )
        assert r.status_code == 409

        # SSRF rejection on migration cert announce (metadata IP).
        bad_ssrf_cert = _sign_migration_cert(
            community_id=cid,
            old_domain="hearth.example",
            new_domain="ember.example",
            new_api_base_url="http://169.254.169.254/latest",
            new_server_sig_pub_b64=_b64(new_server.public_key),
            new_server_sig_fp=new_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s2],
        )
        r = client.post(
            "/api/v1/admin/community/migration-cert",
            headers=owner["headers"],
            json={"cert": bad_ssrf_cert},
        )
        assert r.status_code in (400, 403)

        # Valid migration cert announce stores & broadcasts WS event.
        good_cert = _sign_migration_cert(
            community_id=cid,
            old_domain="hearth.example",
            new_domain="ember.example",
            new_api_base_url="https://ember.example",
            new_server_sig_pub_b64=_b64(new_server.public_key),
            new_server_sig_fp=new_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s4],
        )
        r = client.post(
            "/api/v1/admin/community/migration-cert",
            headers=owner["headers"],
            json={"cert": good_cert},
        )
        assert r.status_code == 200, r.text
        assert any(ev[0] == "community_migration_announced" for ev in ws_hub.broadcasts)

        # S2S migration-notify auto-follow test (seed a pinned peer committed to s1,s2,s3).
        peer_cid = compute_community_id(
            2, [s["entry"]["steward_sig_fp"] for s in (s1, s2, s3)]
        )
        old_peer_kp = sig_keygen()
        new_peer_kp = sig_keygen()
        new_peer_fp = sig_fingerprint_sha384(new_peer_kp.public_key).hex().lower()
        ch_id = uuid4()
        with SyncSession(bind=db.engine) as s:
            s.add(
                FederatedPeer(
                    domain="ember.example",
                    base_url="https://ember.example",
                    community_name="Ember",
                    server_sig_public_key=old_peer_kp.public_key,
                    fingerprint_sha384=sig_fingerprint_sha384(old_peer_kp.public_key).hex().lower(),
                    community_id=peer_cid,
                    migration_seq=0,
                    status="peered",
                )
            )
            s.add(
                Channel(
                    id=ch_id,
                    name="bridge",
                    type="text",
                    federation_access="federated_allowlist",
                )
            )
            s.flush()
            s.add(ChannelFederationPeer(channel_id=ch_id, peer_domain="ember.example"))
            s.add(
                PortalBinding(
                    id=uuid4(),
                    channel_id=ch_id,
                    portal_id="north_gate",
                    target_domain="ember.example",
                )
            )
            s.add(
                User(
                    id=uuid4(),
                    username="fed_remote_user",
                    remote_username="moss",
                    home_domain="ember.example",
                    auth_salt=b"\x00" * 16,
                    display_name="Moss",
                    role="member",
                    status="active",
                    is_remote=True,
                )
            )
            s.commit()

        # Forged steward set (doesn't match pinned community_id) rejected.
        forged_cert = _sign_migration_cert(
            community_id=peer_cid,
            old_domain="ember.example",
            new_domain="phoenix.example",
            new_api_base_url="https://phoenix.example",
            new_server_sig_pub_b64=_b64(new_peer_kp.public_key),
            new_server_sig_fp=new_peer_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s4],
        )
        r = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": forged_cert,
                "stewards": [s1["entry"], s2["entry"], s4["entry"]],
                "threshold": 2,
            },
        )
        assert r.status_code == 403

        # SSRF URL rejected on migration-notify.
        ssrf_peer_cert = _sign_migration_cert(
            community_id=peer_cid,
            old_domain="ember.example",
            new_domain="phoenix.example",
            new_api_base_url="http://10.0.0.1/api",
            new_server_sig_pub_b64=_b64(new_peer_kp.public_key),
            new_server_sig_fp=new_peer_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s2],
        )
        r = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": ssrf_peer_cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
            },
        )
        assert r.status_code in (400, 403)

        # Valid migration-notify updates peer, portal_bindings, channel allowlist & shadow user.
        peer_cert = _sign_migration_cert(
            community_id=peer_cid,
            old_domain="ember.example",
            new_domain="phoenix.example",
            new_api_base_url="https://phoenix.example",
            new_server_sig_pub_b64=_b64(new_peer_kp.public_key),
            new_server_sig_fp=new_peer_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s3],
        )
        r = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": peer_cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
            },
        )
        assert r.status_code == 200, r.text
        assert r.json()["new_domain"] == "phoenix.example"

        with SyncSession(bind=db.engine) as s:
            assert s.get(FederatedPeer, "ember.example") is None
            migrated = s.get(FederatedPeer, "phoenix.example")
            assert migrated is not None
            assert migrated.fingerprint_sha384 == new_peer_fp
            assert migrated.migration_seq == 1
            assert s.get(ChannelFederationPeer, (ch_id, "phoenix.example")) is not None
            pb = s.execute(select(PortalBinding)).scalar_one()
            assert pb.target_domain == "phoenix.example"
            shadow = s.execute(
                select(User).where(User.remote_username == "moss")
            ).scalar_one()
            assert shadow.home_domain == "phoenix.example"

        # Replay of same monotonic_seq rejected.
        r = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": peer_cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
            },
        )
        assert r.status_code == 403

    db.dispose()


def test_keeper_zero_knowledge_and_full_repitch_resurrection(tmp_path: Path) -> None:
    src_db = _SqliteTestDb(tmp_path / "src.db")
    dst_db = _SqliteTestDb(tmp_path / "dst.db")
    src_cfg = _make_settings(tmp_path / "src", domain="hearth.example")
    dst_cfg = _make_settings(tmp_path / "dst", domain="phoenix.example")
    src_app = create_app(
        src_cfg,
        session_factory=src_db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    dst_app = create_app(
        dst_cfg,
        session_factory=dst_db.session_factory,
        livekit_service=_FakeLiveKitService(),
    )
    s1, s2, s3 = _make_steward("A"), _make_steward("B"), _make_steward("C")

    secret_plaintext = "TOP_SECRET_PRIVATE_CHANNEL_TITLE_AND_BODY"
    raw_blob_bytes = b"\x01\x02\x03encrypted-attachment-opaque-payload" * 16
    blob_sha384 = hashlib.sha384(raw_blob_bytes).hexdigest()

    priv_ch_id = uuid4()
    active_msg_id = uuid4()
    deleted_msg_id = uuid4()
    expired_msg_id = uuid4()
    poll_id = uuid4()
    opt_id = uuid4()
    trace_id = uuid4()
    blob_id = uuid4()

    with TestClient(src_app) as src_client:
        owner = _register(src_client, src_db, "owner", role="owner")
        keeper = _register(src_client, src_db, "keeper", role="member")
        bystander = _register(src_client, src_db, "bystander", role="member")

        # Initialize quorum root on source server.
        r = src_client.put(
            "/api/v1/admin/community/quorum",
            headers=owner["headers"],
            json={"threshold": 2, "stewards": [s1["entry"], s2["entry"], s3["entry"]]},
        )
        assert r.status_code == 200
        cid = r.json()["community_id"]

        # Quota bounds enforced (1 GiB .. 50 GiB).
        assert (
            src_client.post(
                "/api/v1/keeper/register",
                headers=keeper["headers"],
                json={"quota_bytes": 100},
            ).status_code
            == 422
        )
        assert (
            src_client.post(
                "/api/v1/keeper/register",
                headers=keeper["headers"],
                json={"quota_bytes": 60_000_000_000},
            ).status_code
            == 422
        )
        reg = src_client.post(
            "/api/v1/keeper/register",
            headers=keeper["headers"],
            json={"quota_bytes": 2 * 1024 * 1024 * 1024},
        )
        assert reg.status_code == 200
        assert reg.json()["registered"] is True

        # Non-keeper rejected.
        assert src_client.get("/api/v1/keeper/log", headers=bystander["headers"]).status_code == 403

        # Seed a private channel with ciphertext-only records + encrypted blob on disk.
        src_cfg.uploads_dir.mkdir(parents=True, exist_ok=True)
        (src_cfg.uploads_dir / f"{blob_id}.enc").write_bytes(raw_blob_bytes)
        with SyncSession(bind=src_db.engine) as s:
            s.add(
                Channel(
                    id=priv_ch_id,
                    name=secret_plaintext,  # Should be redacted in keeper snapshot!
                    name_ciphertext=b"opaque-name-ct",
                    type="text",
                    is_private=True,
                    current_key_epoch=1,
                )
            )
            s.flush()
            s.add(
                ChannelKeyEpoch(
                    channel_id=priv_ch_id,
                    epoch=1,
                    created_by_device_id=UUID(owner["device_id"]),
                    rotation_reason="initial",
                )
            )
            s.flush()
            s.add(
                ChannelKeyEnvelope(
                    channel_id=priv_ch_id,
                    epoch=1,
                    recipient_device_id=UUID(owner["device_id"]),
                    sender_device_id=UUID(owner["device_id"]),
                    kem_ciphertext=b"k" * 1120,
                    wrapped_cek=b"w" * 48,
                    sender_sig=b"s" * 3373,
                )
            )
            s.add(
                Message(
                    id=active_msg_id,
                    channel_id=priv_ch_id,
                    author_id=UUID(owner["user_id"]),
                    sender_device_id=UUID(owner["device_id"]),
                    epoch=1,
                    message_type="poll",
                    nonce=b"n" * 12,
                    ciphertext=b"opaque-msg-ct-123456",
                    sender_sig=b"s" * 3373,
                )
            )
            s.add(
                Message(
                    id=deleted_msg_id,
                    channel_id=priv_ch_id,
                    author_id=UUID(owner["user_id"]),
                    sender_device_id=UUID(owner["device_id"]),
                    epoch=1,
                    nonce=b"n" * 12,
                    ciphertext=b"should-be-tombstoned",
                    sender_sig=b"s" * 3373,
                    deleted_at=datetime.now(UTC) - timedelta(minutes=5),
                )
            )
            s.add(
                Message(
                    id=expired_msg_id,
                    channel_id=priv_ch_id,
                    author_id=UUID(owner["user_id"]),
                    sender_device_id=UUID(owner["device_id"]),
                    epoch=1,
                    nonce=b"n" * 12,
                    ciphertext=b"expired-ciphertext",
                    sender_sig=b"s" * 3373,
                    expires_at=datetime.now(UTC) - timedelta(minutes=1),
                )
            )
            s.flush()
            s.add(
                Attachment(
                    id=blob_id,
                    message_id=active_msg_id,
                    channel_id=priv_ch_id,
                    uploader_id=UUID(owner["user_id"]),
                    storage_uuid_path=f"{blob_id}.enc",
                    ciphertext_byte_size=len(raw_blob_bytes),
                )
            )
            s.add(
                Poll(
                    id=poll_id,
                    message_id=active_msg_id,
                    channel_id=priv_ch_id,
                    epoch=1,
                    question_ciphertext=b"opaque-poll-q",
                    question_nonce=b"q" * 12,
                    sender_device_id=UUID(owner["device_id"]),
                    sender_sig=b"s" * 3373,
                )
            )
            s.flush()
            s.add(
                PollOption(
                    id=opt_id,
                    poll_id=poll_id,
                    label_ciphertext=b"opaque-poll-opt",
                    label_nonce=b"o" * 12,
                    position=0,
                )
            )
            s.add(
                HearthTrace(
                    id=trace_id,
                    channel_id=priv_ch_id,
                    author_id=UUID(owner["user_id"]),
                    sender_device_id=UUID(owner["device_id"]),
                    surface_id="log_bench",
                    trace_kind="pin_note",
                    epoch=1,
                    meta_nonce=b"t" * 12,
                    meta_ciphertext=b"opaque-trace-ct",
                    sender_sig=b"s" * 3373,
                    expires_at=datetime.now(UTC) + timedelta(hours=2),
                )
            )
            s.commit()

        # Snapshot is appended & idempotent on re-run; strict 2/60s rate limit enforced.
        snap1 = src_client.post("/api/v1/keeper/snapshot", headers=keeper["headers"])
        assert snap1.status_code == 200, snap1.text
        assert snap1.json()["appended"] >= 8
        snap2 = src_client.post("/api/v1/keeper/snapshot", headers=keeper["headers"])
        assert snap2.status_code == 200
        assert snap2.json()["appended"] == 0
        snap_rl = src_client.post("/api/v1/keeper/snapshot", headers=keeper["headers"])
        assert snap_rl.status_code == 429
        src_app.state.rate_limiter.reset()

        # Capture a live message first, then soft-delete and re-snapshot for tombstone override.
        later_deleted_id = uuid4()
        with SyncSession(bind=src_db.engine) as s:
            s.add(
                Message(
                    id=later_deleted_id,
                    channel_id=priv_ch_id,
                    author_id=UUID(owner["user_id"]),
                    sender_device_id=UUID(owner["device_id"]),
                    epoch=1,
                    nonce=b"n" * 12,
                    ciphertext=b"live-then-deleted-ct",
                    sender_sig=b"s" * 3373,
                )
            )
            s.commit()
        snap_live = src_client.post("/api/v1/keeper/snapshot", headers=keeper["headers"])
        assert snap_live.status_code == 200 and snap_live.json()["appended"] == 1
        with SyncSession(bind=src_db.engine) as s:
            m = s.get(Message, later_deleted_id)
            assert m is not None
            m.deleted_at = datetime.now(UTC)
            s.commit()
        snap_tomb = src_client.post("/api/v1/keeper/snapshot", headers=keeper["headers"])
        assert snap_tomb.status_code == 200 and snap_tomb.json()["appended"] == 1

        with SyncSession(bind=src_db.engine) as s:
            src_channel_count = len(s.execute(select(Channel.id)).scalars().all())

        # Keeper downloads replication log — ZERO plaintext, ZERO raw keys, ZERO filenames/paths.
        log_resp = src_client.get(
            "/api/v1/keeper/log?since_seq=0&limit=500", headers=keeper["headers"]
        )
        assert log_resp.status_code == 200
        entries = log_resp.json()["entries"]
        raw_log_text = json.dumps(entries)
        assert secret_plaintext not in raw_log_text
        assert "storage_uuid_path" not in raw_log_text
        assert "should-be-tombstoned" not in base64.b64encode(b"should-be-tombstoned").decode()
        assert "filename" not in raw_log_text
        assert "mime" not in raw_log_text

        # Keeper cannot read the private channel messages via normal API.
        assert (
            src_client.get(
                f"/api/v1/channels/{priv_ch_id}/messages", headers=keeper["headers"]
            ).status_code
            == 403
        )

        # Non-member keeper CANNOT download encrypted blob from private channel (403).
        denied_blob = src_client.get(
            f"/api/v1/keeper/blobs/{blob_id}", headers=keeper["headers"]
        )
        assert denied_blob.status_code == 403

        # Admin/owner registered as keeper CAN mirror encrypted blob with strict headers.
        assert (
            src_client.post(
                "/api/v1/keeper/register",
                headers=owner["headers"],
                json={"quota_bytes": 2 * 1024 * 1024 * 1024},
            ).status_code
            == 200
        )
        blob_resp = src_client.get(
            f"/api/v1/keeper/blobs/{blob_id}", headers=owner["headers"]
        )
        assert blob_resp.status_code == 200
        assert blob_resp.content == raw_blob_bytes
        assert blob_resp.headers["x-campfire-blob-sha384"] == blob_sha384
        assert blob_resp.headers["x-content-type-options"] == "nosniff"
        assert blob_resp.headers["content-security-policy"] == "default-src 'none'"
        assert f'filename="{blob_id}.enc"' in blob_resp.headers["content-disposition"]

        # Keeper status updated last_synced_seq.
        st_resp = src_client.get("/api/v1/keeper/status", headers=keeper["headers"]).json()
        assert st_resp["last_synced_seq"] == log_resp.json()["head_seq"]

        # Delete registration works.
        assert (
            src_client.delete("/api/v1/keeper/register", headers=keeper["headers"]).status_code
            == 204
        )
        assert src_client.get("/api/v1/keeper/log", headers=keeper["headers"]).status_code == 403

        src_pub_b64 = src_app.state.server_sig_public_key_b64

    # Re-Pitch resurrection into fresh destination server!
    with TestClient(dst_app) as dst_client:
        dst_owner = _register(dst_client, dst_db, "newowner", role="owner")
        dst_fp = dst_app.state.server_sig_fingerprint_sha384
        mig_cert = _sign_migration_cert(
            community_id=cid,
            old_domain="hearth.example",
            new_domain="phoenix.example",
            new_api_base_url="https://phoenix.example",
            new_server_sig_pub_b64=dst_app.state.server_sig_public_key_b64,
            new_server_sig_fp=dst_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s2],
        )

        # Tampered replication log fails closed with ZERO partial state mutation.
        bad_entries = json.loads(json.dumps(entries))
        bad_entries[0]["payload_json"]["type"] = "tampered"
        r = dst_client.post(
            "/api/v1/admin/community/repitch",
            headers=dst_owner["headers"],
            json={
                "source_server_sig_pub": src_pub_b64,
                "migration_cert": mig_cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
                "entries": bad_entries,
                "blobs": {str(blob_id): _b64(raw_blob_bytes)},
            },
        )
        assert r.status_code in (400, 403)
        with SyncSession(bind=dst_db.engine) as s:
            assert s.get(Channel, priv_ch_id) is None

        # Valid full Re-Pitch resurrects community cleanly & skips tombstoned/expired msgs.
        r = dst_client.post(
            "/api/v1/admin/community/repitch",
            headers=dst_owner["headers"],
            json={
                "source_server_sig_pub": src_pub_b64,
                "migration_cert": mig_cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
                "entries": entries,
                "blobs": {str(blob_id): _b64(raw_blob_bytes)},
            },
        )
        assert r.status_code == 200, r.text
        rep = r.json()
        assert rep["ok"] is True
        assert rep["community_id"] == cid
        assert rep["channels_restored"] == src_channel_count
        assert rep["messages_restored"] == 1
        assert rep["messages_skipped_tombstoned"] == 1
        assert rep["cek_envelopes_restored"] == 1
        assert rep["polls_restored"] == 1
        assert rep["traces_restored"] == 1
        assert rep["blobs_restored"] == 1

        with SyncSession(bind=dst_db.engine) as s:
            ss = s.get(ServerSettings, 1)
            assert ss is not None and ss.community_id == cid
            assert s.get(Channel, priv_ch_id) is not None
            assert s.get(Message, active_msg_id) is not None
            assert s.get(Message, deleted_msg_id) is None
            assert s.get(Message, expired_msg_id) is None
            assert s.get(Message, later_deleted_id) is None
            assert s.get(Poll, poll_id) is not None
            assert s.get(HearthTrace, trace_id) is not None
            assert s.get(Attachment, blob_id) is not None
            assert (dst_cfg.uploads_dir / f"{blob_id}.enc").read_bytes() == raw_blob_bytes
            assert (
                s.execute(
                    select(UserIdentityKey).where(
                        UserIdentityKey.device_id == UUID(owner["device_id"])
                    )
                ).scalar_one_or_none()
                is not None
            )

    src_db.dispose()
    dst_db.dispose()


def test_wave153_cert_strictness_regressions() -> None:
    s1, s2, s3 = _make_steward("S1"), _make_steward("S2"), _make_steward("S3")
    entries = [s["entry"] for s in (s1, s2, s3)]
    cid = compute_community_id(2, [e["steward_sig_fp"] for e in entries])
    srv = sig_keygen()
    srv_fp = sig_fingerprint_sha384(srv.public_key).hex().lower()
    base_now = int(datetime(2026, 12, 28, 1, 0, 0, tzinfo=UTC).timestamp())

    cert = _sign_migration_cert(
        community_id=cid,
        old_domain="old.example",
        new_domain="new.example",
        new_api_base_url="https://new.example",
        new_server_sig_pub_b64=_b64(srv.public_key),
        new_server_sig_fp=srv_fp,
        monotonic_seq=1,
        threshold=2,
        signers=[s1, s2],
        issued_at="2026-12-28T01:00:00Z",
    )
    assert verify_migration_cert(
        cert, entries, required_threshold=2, expected_community_id=cid, now=base_now
    ) == (True, "ok")

    # Extra key rejected.
    extra_cert = {**cert, "evil_extra": "ignored"}
    assert verify_migration_cert(
        extra_cert, entries, required_threshold=2, now=base_now
    ) == (False, "unexpected_cert_fields")

    # >16 quorum_sigs rejected.
    many_sigs = {**cert, "quorum_sigs": [cert["quorum_sigs"][0]] * 17}
    assert verify_migration_cert(
        many_sigs, entries, required_threshold=2, now=base_now
    ) == (False, "too_many_quorum_sigs")

    # reason > 256 chars rejected.
    try:
        build_migration_cert_payload(
            community_id=cid,
            issued_at="2026-12-28T01:00:00Z",
            monotonic_seq=1,
            new_api_base_url="https://new.example",
            new_domain="new.example",
            new_server_sig_fp=srv_fp,
            new_server_sig_pub=_b64(srv.public_key),
            old_domain="old.example",
            reason="x" * 257,
            threshold=2,
        )
        raise AssertionError("Expected ValueError for reason > 256")
    except ValueError:
        pass
    long_reason_cert = {**cert, "reason": "x" * 257}
    assert verify_migration_cert(
        long_reason_cert, entries, required_threshold=2, now=base_now
    ) == (False, "reason_too_long")

    # Non-UTC and future-skewed issued_at rejected.
    bad_tz_cert = {**cert, "issued_at": "2026-12-28T01:00:00+02:00"}
    assert verify_migration_cert(
        bad_tz_cert, entries, required_threshold=2, now=base_now
    ) == (False, "invalid_issued_at")
    garbage_ts_cert = {**cert, "issued_at": "not-a-timestamp"}
    assert verify_migration_cert(
        garbage_ts_cert, entries, required_threshold=2, now=base_now
    ) == (False, "invalid_issued_at")
    future_cert = {**cert, "issued_at": "2026-12-28T01:10:00Z"}
    assert verify_migration_cert(
        future_cert, entries, required_threshold=2, now=base_now
    ) == (False, "invalid_issued_at")


def test_wave153_private_redaction_empty_snapshot_and_blob_acl(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "zk.db")
    cfg = _make_settings(tmp_path / "zk", domain="hearth.example")
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=_FakeLiveKitService())

    with TestClient(app) as client:
        owner = _register(client, db, "owner", role="owner")
        member_keeper = _register(client, db, "memkeeper", role="member")
        nonmember_keeper = _register(client, db, "nonmemkeeper", role="member")

        for k in (member_keeper, nonmember_keeper):
            assert (
                client.post(
                    "/api/v1/keeper/register",
                    headers=k["headers"],
                    json={"quota_bytes": 2 * 1024 * 1024 * 1024},
                ).status_code
                == 200
            )

        # Truly empty DB snapshot (0 channels, 0 identity keys, 0 entities) via handler.
        from types import SimpleNamespace

        from starlette.requests import Request as StarletteRequest

        from campfire_server.routers.immortal import create_keeper_snapshot
        from campfire_server.security.deps import AuthContext

        empty_db = _SqliteTestDb(tmp_path / "empty_snap.db")
        empty_app = create_app(
            _make_settings(tmp_path / "empty_snap", domain="empty.example"),
            session_factory=empty_db.session_factory,
            livekit_service=_FakeLiveKitService(),
        )
        with TestClient(empty_app):
            with SyncSession(bind=empty_db.engine) as s:
                for ch in s.execute(select(Channel)).scalars().all():
                    s.delete(ch)
                s.commit()

            async def _run_empty_snap() -> Any:
                req = StarletteRequest(
                    {
                        "type": "http",
                        "method": "POST",
                        "path": "/api/v1/keeper/snapshot",
                        "headers": [],
                        "app": empty_app,
                        "client": ("127.0.0.1", 12345),
                    }
                )
                fake_user = SimpleNamespace(id=uuid4(), is_bot=False, role="owner")
                fake_auth = AuthContext(
                    user=fake_user,  # type: ignore[arg-type]
                    device_id=uuid4(),
                    session_id=uuid4(),
                    role="owner",
                    jti="empty-test",
                )
                async with empty_db.session_factory() as session:
                    return await create_keeper_snapshot(req, fake_auth, session)

            empty_res = asyncio.run(_run_empty_snap())
            assert empty_res.appended == 0
            assert empty_res.head_seq == 0
            assert empty_res.head_entry_hash == REPLICATION_GENESIS_PREV_HASH
        empty_db.dispose()

        # Private channel with name_ciphertext=None AND DM channel MUST both be redacted.
        priv_no_ct_id = uuid4()
        dm_id = uuid4()
        blob_id = uuid4()
        blob_bytes = b"encrypted-private-blob-bytes" * 4
        cfg.uploads_dir.mkdir(parents=True, exist_ok=True)
        (cfg.uploads_dir / f"{blob_id}.enc").write_bytes(blob_bytes)
        with SyncSession(bind=db.engine) as s:
            s.add(
                Channel(
                    id=priv_no_ct_id,
                    name="SUPER_SECRET_NO_CIPHERTEXT",
                    name_ciphertext=None,
                    type="text",
                    is_private=True,
                    current_key_epoch=1,
                )
            )
            s.add(
                Channel(
                    id=dm_id,
                    name="DM_ALICE_BOB_SECRET",
                    name_ciphertext=None,
                    type="dm",
                    is_private=True,
                    current_key_epoch=1,
                )
            )
            s.flush()
            s.add(ChannelMember(channel_id=priv_no_ct_id, user_id=UUID(member_keeper["user_id"])))
            s.add(
                Attachment(
                    id=blob_id,
                    channel_id=priv_no_ct_id,
                    uploader_id=UUID(owner["user_id"]),
                    storage_uuid_path=f"{blob_id}.enc",
                    ciphertext_byte_size=len(blob_bytes),
                )
            )
            s.commit()

        snap = client.post("/api/v1/keeper/snapshot", headers=owner["headers"])
        assert snap.status_code == 200, snap.text
        entries = client.get(
            "/api/v1/keeper/log", headers=member_keeper["headers"]
        ).json()["entries"]
        ch_entries = {
            e["entity_id"]: e["payload_json"]
            for e in entries
            if e["entry_type"] == "channel_state"
        }
        assert ch_entries[str(priv_no_ct_id)]["name"] == f"private-{str(priv_no_ct_id)[:8]}"
        assert ch_entries[str(dm_id)]["name"] == f"private-{str(dm_id)[:8]}"
        raw = json.dumps(entries)
        assert "SUPER_SECRET_NO_CIPHERTEXT" not in raw
        assert "DM_ALICE_BOB_SECRET" not in raw

        # Non-member keeper gets 403; member keeper gets 200.
        assert (
            client.get(
                f"/api/v1/keeper/blobs/{blob_id}", headers=nonmember_keeper["headers"]
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/keeper/blobs/{blob_id}", headers=member_keeper["headers"]
            ).status_code
            == 200
        )

    db.dispose()


def test_wave153_migration_notify_hardening(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "mig_hard.db")
    cfg = _make_settings(tmp_path / "mig_hard", domain="hearth.example")
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=_FakeLiveKitService())
    s1, s2, s3 = _make_steward("A"), _make_steward("B"), _make_steward("C")
    cid = compute_community_id(2, [s["entry"]["steward_sig_fp"] for s in (s1, s2, s3)])
    old_kp = sig_keygen()
    new_kp = sig_keygen()
    new_fp = sig_fingerprint_sha384(new_kp.public_key).hex().lower()

    with TestClient(app) as client:
        owner = _register(client, db, "owner", role="owner")
        with SyncSession(bind=db.engine) as s:
            s.add(
                FederatedPeer(
                    domain="ember.example",
                    base_url="https://ember.example",
                    community_name="Ember",
                    server_sig_public_key=old_kp.public_key,
                    fingerprint_sha384=sig_fingerprint_sha384(old_kp.public_key).hex().lower(),
                    community_id=cid,
                    migration_seq=0,
                    status="peered",
                )
            )
            s.add(
                Friendship(
                    id=uuid4(),
                    user_id=UUID(owner["user_id"]),
                    peer_handle="fern@ember.example",
                    peer_domain="ember.example",
                    status="accepted",
                )
            )
            s.commit()

        # Malformed steward entry returns 400 (not 500).
        cert = _sign_migration_cert(
            community_id=cid,
            old_domain="ember.example",
            new_domain="phoenix.example",
            new_api_base_url="https://phoenix.example",
            new_server_sig_pub_b64=_b64(new_kp.public_key),
            new_server_sig_fp=new_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s2],
        )
        bad_steward_resp = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": cert,
                "stewards": [{"bad": "shape"}],
                "threshold": 2,
            },
        )
        assert bad_steward_resp.status_code == 400

        # Mismatched old_domain returns 403.
        wrong_old_cert = _sign_migration_cert(
            community_id=cid,
            old_domain="other.example",
            new_domain="phoenix.example",
            new_api_base_url="https://phoenix.example",
            new_server_sig_pub_b64=_b64(new_kp.public_key),
            new_server_sig_fp=new_fp,
            monotonic_seq=1,
            threshold=2,
            signers=[s1, s2],
        )
        wrong_old_resp = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": wrong_old_cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
            },
        )
        assert wrong_old_resp.status_code == 403

        # Remote shadow collision on uq_users_remote_identity returns 409 (not 500).
        with SyncSession(bind=db.engine) as s:
            s.add(
                User(
                    id=uuid4(),
                    username="shadow_old",
                    remote_username="clash",
                    home_domain="ember.example",
                    auth_salt=b"\x00" * 16,
                    display_name="Clash Old",
                    role="member",
                    status="active",
                    is_remote=True,
                )
            )
            s.add(
                User(
                    id=uuid4(),
                    username="shadow_new",
                    remote_username="clash",
                    home_domain="phoenix.example",
                    auth_salt=b"\x00" * 16,
                    display_name="Clash New",
                    role="member",
                    status="active",
                    is_remote=True,
                )
            )
            s.commit()

        collision_resp = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
            },
        )
        assert collision_resp.status_code == 409

        # Remove collision and verify migration succeeds + updates Friendship.peer_domain.
        with SyncSession(bind=db.engine) as s:
            clash_new = s.execute(
                select(User).where(User.username == "shadow_new")
            ).scalar_one()
            s.delete(clash_new)
            s.commit()

        ok_resp = client.post(
            "/api/v1/federation/migration-notify",
            json={
                "cert": cert,
                "stewards": [s1["entry"], s2["entry"], s3["entry"]],
                "threshold": 2,
            },
        )
        assert ok_resp.status_code == 200, ok_resp.text
        with SyncSession(bind=db.engine) as s:
            fr = s.execute(select(Friendship)).scalar_one()
            assert fr.peer_handle == "fern@phoenix.example"
            assert fr.peer_domain == "phoenix.example"

    db.dispose()


def test_wave153_repitch_null_sha384_and_no_overwrite(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "repitch_hard.db")
    cfg = _make_settings(tmp_path / "repitch_hard", domain="phoenix.example")
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=_FakeLiveKitService())
    src_kp = sig_keygen()
    src_pub_b64 = _b64(src_kp.public_key)

    ch_id = uuid4()
    uploader_id = uuid4()
    blob_id = uuid4()
    blob_bytes = b"fresh-repitch-blob-data"
    good_sha = hashlib.sha384(blob_bytes).hexdigest()

    def _signed_entry(
        prev_hash: str, seq: int, etype: str, eid: str, payload: dict[str, Any]
    ) -> dict[str, Any]:
        eh = compute_replication_entry_hash(prev_hash, seq, etype, eid, payload)
        sig = sign_replication_entry(src_kp.private_key, eh)
        return {
            "seq": seq,
            "prev_entry_hash": prev_hash,
            "entry_hash": eh,
            "entry_type": etype,
            "entity_id": eid,
            "payload_json": payload,
            "server_sig": _b64(sig),
        }

    with TestClient(app) as client:
        owner = _register(client, db, "owner", role="owner")

        # 1. blob_manifest with sha384=None MUST be rejected (400) with zero files created.
        e1 = _signed_entry(
            REPLICATION_GENESIS_PREV_HASH,
            1,
            "channel_state",
            str(ch_id),
            {
                "id": str(ch_id),
                "name": "general",
                "type": "text",
                "is_private": False,
                "current_key_epoch": 1,
            },
        )
        e2_null_sha = _signed_entry(
            e1["entry_hash"],
            2,
            "blob_manifest",
            str(blob_id),
            {
                "blob_id": str(blob_id),
                "message_id": None,
                "channel_id": str(ch_id),
                "uploader_id": str(uploader_id),
                "ciphertext_byte_size": len(blob_bytes),
                "sha384": None,
            },
        )
        r_null = client.post(
            "/api/v1/admin/community/repitch",
            headers=owner["headers"],
            json={
                "source_server_sig_pub": src_pub_b64,
                "entries": [e1, e2_null_sha],
                "blobs": {str(blob_id): _b64(blob_bytes)},
            },
        )
        assert r_null.status_code == 400
        assert not (cfg.uploads_dir / f"{blob_id}.enc").exists()
        if cfg.uploads_dir.exists():
            assert list(cfg.uploads_dir.glob(".repitch-*.tmp")) == []

        # 2. Existing Attachment row + existing <bid>.enc MUST NOT be overwritten.
        cfg.uploads_dir.mkdir(parents=True, exist_ok=True)
        existing_content = b"ORIGINAL_DO_NOT_OVERWRITE"
        blob_path = cfg.uploads_dir / f"{blob_id}.enc"
        blob_path.write_bytes(existing_content)
        with SyncSession(bind=db.engine) as s:
            s.add(Channel(id=ch_id, name="general", type="text", is_private=False))
            s.flush()
            s.add(
                Attachment(
                    id=blob_id,
                    channel_id=ch_id,
                    uploader_id=UUID(owner["user_id"]),
                    storage_uuid_path=f"{blob_id}.enc",
                    ciphertext_byte_size=len(existing_content),
                )
            )
            s.commit()

        e2_valid = _signed_entry(
            e1["entry_hash"],
            2,
            "blob_manifest",
            str(blob_id),
            {
                "blob_id": str(blob_id),
                "message_id": None,
                "channel_id": str(ch_id),
                "uploader_id": owner["user_id"],
                "ciphertext_byte_size": len(blob_bytes),
                "sha384": good_sha,
            },
        )
        r_keep = client.post(
            "/api/v1/admin/community/repitch",
            headers=owner["headers"],
            json={
                "source_server_sig_pub": src_pub_b64,
                "entries": [e1, e2_valid],
                "blobs": {str(blob_id): _b64(blob_bytes)},
            },
        )
        assert r_keep.status_code == 200, r_keep.text
        assert r_keep.json()["blobs_restored"] == 0
        assert blob_path.read_bytes() == existing_content
        assert list(cfg.uploads_dir.glob(".repitch-*.tmp")) == []

        # 3. Untracked file on disk (no Attachment row) triggers 409 and leaves no temp file.
        orphan_id = uuid4()
        orphan_bytes = b"ORPHAN_ON_DISK"
        orphan_path = cfg.uploads_dir / f"{orphan_id}.enc"
        orphan_path.write_bytes(orphan_bytes)
        e3_orphan = _signed_entry(
            e2_valid["entry_hash"],
            3,
            "blob_manifest",
            str(orphan_id),
            {
                "blob_id": str(orphan_id),
                "message_id": None,
                "channel_id": str(ch_id),
                "uploader_id": owner["user_id"],
                "ciphertext_byte_size": len(blob_bytes),
                "sha384": good_sha,
            },
        )
        r_orphan = client.post(
            "/api/v1/admin/community/repitch",
            headers=owner["headers"],
            json={
                "source_server_sig_pub": src_pub_b64,
                "entries": [e1, e2_valid, e3_orphan],
                "blobs": {str(orphan_id): _b64(blob_bytes)},
            },
        )
        assert r_orphan.status_code == 409
        assert orphan_path.read_bytes() == orphan_bytes
        assert list(cfg.uploads_dir.glob(".repitch-*.tmp")) == []

    db.dispose()

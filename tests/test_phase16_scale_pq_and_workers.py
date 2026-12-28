"""Phase 16 Wave 16.1 tests: Merkle-batch CEK, Hybrid PQ-TreeKEM & multi-worker scale."""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect, select
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.orm import sessionmaker

from campfire_server.config import DEFAULT_CAPABILITIES, Settings
from campfire_server.db.base import Base
from campfire_server.db.models import (
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    ChannelTreeKemNode,
    Invite,
    User,
    WsPubsubOverflow,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    HYBRID_KEM_CT_LEN,
    MERKLE_HASH_LEN,
    PQC_TREEKEM_SUITE_VERSION,
    build_cek_envelope_sig_payload,
    build_merkle_batch_sig_payload,
    build_merkle_proofs,
    build_treekem_commit_sig_payload,
    compute_merkle_leaf_hash,
    compute_merkle_root,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    sign_merkle_batch,
    sign_treekem_commit,
    verify_merkle_batch_sig,
    verify_merkle_proof,
    verify_treekem_commit_sig,
)
from campfire_server.scale import (
    NOTIFY_OVERFLOW_THRESHOLD_BYTES,
    InMemoryBus,
    InMemoryWsFanout,
    PostgresRateLimiter,
    PostgresRoomBackend,
    PostgresWsFanout,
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


def _b64dec(data: str) -> bytes:
    return base64.b64decode(data.encode("ascii"))


class _DummyWebSocket:
    def __init__(self) -> None:
        self.sent: list[str] = []
        self.closed_args: tuple[int, str] | None = None

    async def send_text(self, text: str) -> None:
        self.sent.append(text)

    async def close(self, code: int = 1000, reason: str = "") -> None:
        self.closed_args = (code, reason)


def _make_sqlite_async_factory(tmp_path: Path, name: str = "phase16.db"):
    db_file = tmp_path / name
    eng = create_engine(
        f"sqlite:///{db_file}",
        connect_args={"check_same_thread": False, "timeout": 30},
    )

    @event.listens_for(eng, "connect")
    def _set_sqlite_pragmas(dbapi_conn: Any, _record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.execute("PRAGMA journal_mode=WAL")
        cursor.execute("PRAGMA busy_timeout=5000")
        cursor.close()

    Base.metadata.create_all(eng)
    sync_factory = sessionmaker(bind=eng, expire_on_commit=False)

    @asynccontextmanager
    async def _factory():
        session: SyncSession = sync_factory()
        try:
            yield _AsyncSessionAdapter(session)
        finally:
            session.close()

    return eng, sync_factory, _factory


def _build_test_app(tmp_path: Path):
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "app.db")
    cfg = Settings(
        dev_mode=False,
        secret_key=secrets.token_hex(32),
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        uploads_dir=tmp_path / "uploads",
        home_domain="camp16.local",
        require_invite=True,
    )
    app = create_app(
        settings=cfg,
        session_factory=async_factory,
        livekit_service=_FakeLiveKitService(),
    )
    return app, eng, sync_factory, async_factory


def _register_user_with_device(
    client: TestClient,
    sync_factory: Any,
    *,
    username: str,
    role: str = "member",
    invite_code: str | None = None,
) -> dict[str, Any]:
    if invite_code is None:
        code = f"INV-{secrets.token_hex(8)}"
        with sync_factory() as db:
            db.add(
                Invite(
                    code_hash=hash_invite_code(code),
                    code_prefix=invite_code_prefix(code),
                    grants_role=role,
                    max_uses=5,
                )
            )
            db.commit()
        invite_code = code

    ik_kp = sig_keygen()
    dk_kp = kem_keygen()
    device_id = uuid4()
    auth_salt = os.urandom(16)
    auth_secret = os.urandom(32)
    recovery_salt = os.urandom(16)
    recovery_auth_secret = os.urandom(32)
    self_sig_msg = build_device_self_sig_message(
        str(device_id),
        ik_kp.public_key,
        dk_kp.public_key,
    )
    self_sig = sig_sign(ik_kp.private_key, self_sig_msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)

    reg_payload: dict[str, Any] = {
        "invite_code": invite_code,
        "username": username,
        "display_name": username.title(),
        "auth_salt": _b64(auth_salt),
        "auth_secret_b64": _b64(auth_secret),
        "recovery_salt": _b64(recovery_salt),
        "recovery_auth_secret_b64": _b64(recovery_auth_secret),
        "device_id": str(device_id),
        "device_label_ciphertext": _b64(b"device-label-ct"),
        "ik_sig_pub": _b64(ik_kp.public_key),
        "dk_kem_pub": _b64(dk_kp.public_key),
        "device_self_sig": _b64(self_sig),
        "key_backup": {
            "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
            "password_wrapped_vault": _b64(os.urandom(64)),
            "recovery_wrapped_vault": _b64(os.urandom(64)),
        },
    }

    resp = client.post("/api/v1/auth/register", json=reg_payload)
    assert resp.status_code == 201, resp.text
    data = resp.json()
    user_id = UUID(data["user"]["id"])
    token = data["access_token"]
    return {
        "user_id": user_id,
        "device_id": device_id,
        "ik_kp": ik_kp,
        "dk_kp": dk_kp,
        "fp": sig_fingerprint_sha384(ik_kp.public_key).hex(),
        "headers": {"Authorization": f"Bearer {token}"},
    }


def _seed_channel_and_epoch(
    sync_factory: Any,
    *,
    owner_id: UUID,
    owner_device_id: UUID,
    member_ids: list[UUID],
    is_private: bool = False,
) -> UUID:
    ch_id = uuid4()
    with sync_factory() as db:
        db.add(
            Channel(
                id=ch_id,
                name="scale-room",
                type="text",
                is_private=is_private,
                current_key_epoch=1,
            )
        )
        db.flush()
        db.add(ChannelMember(channel_id=ch_id, user_id=owner_id))
        for mid in member_ids:
            if mid != owner_id:
                db.add(ChannelMember(channel_id=ch_id, user_id=mid))
        db.add(
            ChannelKeyEpoch(
                channel_id=ch_id,
                epoch=1,
                created_by_device_id=owner_device_id,
                rotation_reason="initial",
            )
        )
        db.commit()
    return ch_id


def test_alembic_0028_upgrade_downgrade_round_trip(tmp_path: Path) -> None:
    db_file = tmp_path / "mig16.db"
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    script = ScriptDirectory.from_config(cfg)
    assert script.get_heads() == ["0028_phase16_merkle_treekem_scale"]

    command.upgrade(cfg, "head")
    eng = create_engine(f"sqlite:///{db_file}")
    insp = inspect(eng)
    tables = set(insp.get_table_names())
    assert {
        "channel_treekem_nodes",
        "channel_treekem_commits",
        "distributed_room_state",
        "distributed_rate_limits",
        "ws_pubsub_overflow",
    }.issubset(tables)

    ch_cols = {c["name"] for c in insp.get_columns("channels")}
    assert "key_distribution_mode" in ch_cols
    env_cols = {c["name"] for c in insp.get_columns("channel_key_envelopes")}
    assert {"merkle_root", "merkle_proof_json"}.issubset(env_cols)

    command.downgrade(cfg, "0027_phase15_immortal_hearth_keeper")
    insp_down = inspect(eng)
    tables_down = set(insp_down.get_table_names())
    assert not {
        "channel_treekem_nodes",
        "channel_treekem_commits",
        "distributed_room_state",
        "distributed_rate_limits",
        "ws_pubsub_overflow",
    }.intersection(tables_down)
    assert "key_distribution_mode" not in {c["name"] for c in insp_down.get_columns("channels")}
    assert not {"merkle_root", "merkle_proof_json"}.intersection(
        {c["name"] for c in insp_down.get_columns("channel_key_envelopes")}
    )

    command.upgrade(cfg, "head")
    assert "channel_treekem_commits" in set(inspect(eng).get_table_names())
    eng.dispose()


def test_default_capabilities_and_scale_settings() -> None:
    assert "merkle_batch_v1" in DEFAULT_CAPABILITIES
    assert "treekem_v2" in DEFAULT_CAPABILITIES
    cfg = Settings(
        dev_mode=False,
        secret_key=secrets.token_hex(32),
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
    )
    assert cfg.scale_backend == "memory"
    assert cfg.redis_url is None
    assert cfg.worker_id.startswith("w-")


def test_merkle_batch_upload_fetch_and_rejections(tmp_path: Path) -> None:
    app, eng, sync_factory, _ = _build_test_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user_with_device(client, sync_factory, username="alice", role="owner")
            # Promote alice's role cleanly & bypass staff MFA check by using a DM OR
            # setting MFA enrolled? Wait: let's enroll alice with dummy TOTP secret? No,
            # better check how ensure_staff_mfa_enrolled works: if role == owner on channels
            # with TOTP required, let's check via DM or mark totp_enabled=True in DB.
            with sync_factory() as db:
                u = db.get(User, owner["user_id"])
                assert u is not None
                u.role = "owner"
                u.mfa_enabled = True
                db.commit()

            bob = _register_user_with_device(client, sync_factory, username="bob")
            carol = _register_user_with_device(client, sync_factory, username="carol")
            ch_id = _seed_channel_and_epoch(
                sync_factory,
                owner_id=owner["user_id"],
                owner_device_id=owner["device_id"],
                member_ids=[bob["user_id"], carol["user_id"]],
            )

            recipients = [owner, bob, carol]  # 3 leaves -> exercises odd node promotion!
            raw_items = []
            leaf_hashes = []
            for rec in recipients:
                kem_ct = os.urandom(HYBRID_KEM_CT_LEN)
                wrapped_cek = os.urandom(60)
                sig_payload = build_cek_envelope_sig_payload(
                    str(ch_id),
                    1,
                    str(owner["device_id"]),
                    str(rec["device_id"]),
                    kem_ct,
                    wrapped_cek,
                )
                leaf_hashes.append(compute_merkle_leaf_hash(sig_payload))
                raw_items.append((rec, kem_ct, wrapped_cek, sig_payload))

            root, proofs = build_merkle_proofs(leaf_hashes)
            assert len(root) == MERKLE_HASH_LEN
            assert root == compute_merkle_root(leaf_hashes)
            batch_sig_payload = build_merkle_batch_sig_payload(
                ch_id, 1, owner["device_id"], root, len(raw_items)
            )
            assert len(batch_sig_payload) == 92
            batch_sig = sign_merkle_batch(
                owner["ik_kp"].private_key,
                ch_id,
                1,
                owner["device_id"],
                root,
                len(raw_items),
            )

            envelopes_body = [
                {
                    "recipient_device_id": str(rec["device_id"]),
                    "kem_ciphertext": _b64(kem_ct),
                    "wrapped_cek": _b64(wrapped_cek),
                    "merkle_proof": proof,
                }
                for (rec, kem_ct, wrapped_cek, _), proof in zip(raw_items, proofs, strict=True)
            ]

            # 1. Wrong leaf_count rejected
            r_wrong_count = client.post(
                f"/api/v1/channels/{ch_id}/keys/envelopes",
                headers=owner["headers"],
                json={
                    "epoch": 1,
                    "sender_device_id": str(owner["device_id"]),
                    "mode": "merkle_batch",
                    "merkle_root": _b64(root),
                    "batch_sig": _b64(batch_sig),
                    "leaf_count": len(raw_items) + 1,
                    "envelopes": envelopes_body,
                },
            )
            assert r_wrong_count.status_code == 400, r_wrong_count.text

            # 2. Tampered leaf proof rejected
            bad_envelopes = json.loads(json.dumps(envelopes_body))
            orig_hash = bytearray(bytes.fromhex(bad_envelopes[0]["merkle_proof"][0]["hash"]))
            orig_hash[0] ^= 0xFF
            bad_envelopes[0]["merkle_proof"][0]["hash"] = bytes(orig_hash).hex()
            r_bad_proof = client.post(
                f"/api/v1/channels/{ch_id}/keys/envelopes",
                headers=owner["headers"],
                json={
                    "epoch": 1,
                    "sender_device_id": str(owner["device_id"]),
                    "mode": "merkle_batch",
                    "merkle_root": _b64(root),
                    "batch_sig": _b64(batch_sig),
                    "leaf_count": len(raw_items),
                    "envelopes": bad_envelopes,
                },
            )
            assert r_bad_proof.status_code == 400, r_bad_proof.text

            # 3. Valid merkle_batch upload succeeds via /keys/envelopes
            r_ok = client.post(
                f"/api/v1/channels/{ch_id}/keys/envelopes",
                headers=owner["headers"],
                json={
                    "epoch": 1,
                    "sender_device_id": str(owner["device_id"]),
                    "mode": "merkle_batch",
                    "merkle_root": _b64(root),
                    "batch_sig": _b64(batch_sig),
                    "leaf_count": len(raw_items),
                    "envelopes": envelopes_body,
                },
            )
            assert r_ok.status_code == 201, r_ok.text
            assert r_ok.json()["stored_count"] == 3
            assert r_ok.json()["mode"] == "merkle_batch"
            assert r_ok.json()["merkle_root"] == _b64(root)

            # 4. Carol (the promoted odd trailing leaf!) fetches her envelope & verifies proof
            r_fetch = client.get(
                f"/api/v1/channels/{ch_id}/envelopes/me?epoch=1",
                headers=carol["headers"],
            )
            assert r_fetch.status_code == 200, r_fetch.text
            fetched = r_fetch.json()
            assert len(fetched) == 1
            assert fetched[0]["merkle_root"] == _b64(root)
            assert fetched[0]["merkle_proof"] is not None
            carol_sig_payload = build_cek_envelope_sig_payload(
                str(ch_id),
                1,
                str(owner["device_id"]),
                str(carol["device_id"]),
                _b64dec(fetched[0]["kem_ciphertext"]),
                _b64dec(fetched[0]["wrapped_cek"]),
            )
            assert verify_merkle_proof(
                compute_merkle_leaf_hash(carol_sig_payload),
                fetched[0]["merkle_proof"],
                _b64dec(fetched[0]["merkle_root"]),
            )

            # 5. Legacy per-envelope sender_sig mode remains 100% compatible on epoch 2
            r_ep2 = client.post(
                f"/api/v1/channels/{ch_id}/epochs",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "rotation_reason": "manual",
                },
            )
            assert r_ep2.status_code == 201, r_ep2.text
            leg_ct = os.urandom(HYBRID_KEM_CT_LEN)
            leg_wrapped = os.urandom(60)
            leg_sig_payload = build_cek_envelope_sig_payload(
                str(ch_id),
                2,
                str(owner["device_id"]),
                str(bob["device_id"]),
                leg_ct,
                leg_wrapped,
            )
            leg_sig = sig_sign(
                owner["ik_kp"].private_key,
                leg_sig_payload,
                domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
            )
            r_legacy = client.post(
                f"/api/v1/channels/{ch_id}/envelopes",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "envelopes": [
                        {
                            "recipient_device_id": str(bob["device_id"]),
                            "kem_ciphertext": _b64(leg_ct),
                            "wrapped_cek": _b64(leg_wrapped),
                            "sender_sig": _b64(leg_sig),
                        }
                    ],
                },
            )
            assert r_legacy.status_code == 201, r_legacy.text
            assert r_legacy.json()["stored_count"] == 1
            assert r_legacy.json()["mode"] == "legacy"
    finally:
        eng.dispose()


def test_treekem_commit_verify_blanking_and_history(tmp_path: Path) -> None:
    app, eng, sync_factory, _ = _build_test_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user_with_device(
                client, sync_factory, username="leader", role="owner"
            )
            member = _register_user_with_device(client, sync_factory, username="peer")
            ch_id = _seed_channel_and_epoch(
                sync_factory,
                owner_id=owner["user_id"],
                owner_device_id=owner["device_id"],
                member_ids=[member["user_id"]],
            )

            # Empty initial tree
            r_init = client.get(f"/api/v1/channels/{ch_id}/keys/tree", headers=member["headers"])
            assert r_init.status_code == 200, r_init.text
            assert r_init.json()["suite_version"] == PQC_TREEKEM_SUITE_VERSION
            assert r_init.json()["nodes"] == []

            # Invalid signature rejected
            node0_pub = _b64(kem_keygen().public_key)
            node1_pub = _b64(kem_keygen().public_key)
            updated_nodes = [
                {"node_idx": 1, "kem_pub": node1_pub, "device_id": str(member["device_id"])},
                {"node_idx": 0, "kem_pub": node0_pub, "device_id": str(owner["device_id"])},
            ]
            copath = [
                {
                    "node_idx": 0,
                    "target_node_idx": 1,
                    "kem_ciphertext": _b64(os.urandom(HYBRID_KEM_CT_LEN)),
                    "wrapped_secret": _b64(os.urandom(60)),
                }
            ]
            bad_sig = sig_sign(
                member["ik_kp"].private_key,
                b"wrong-payload",
            )
            r_bad = client.post(
                f"/api/v1/channels/{ch_id}/keys/tree/commit",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "leaf_count": 2,
                    "updated_nodes": updated_nodes,
                    "copath_ciphertexts": copath,
                    "removed_leaf_indices": [],
                    "commit_sig": _b64(bad_sig),
                },
            )
            assert r_bad.status_code == 400, r_bad.text

            # Valid commit by owner advances epoch 1 -> 2
            sig_ep2 = sign_treekem_commit(
                owner["ik_kp"].private_key,
                channel_id=ch_id,
                epoch=2,
                sender_device_id=owner["device_id"],
                leaf_count=2,
                updated_nodes=updated_nodes,
                copath_ciphertexts=copath,
                removed_leaf_indices=[],
            )
            r_ep2 = client.post(
                f"/api/v1/channels/{ch_id}/keys/tree/commit",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "leaf_count": 2,
                    "updated_nodes": updated_nodes,
                    "copath_ciphertexts": copath,
                    "removed_leaf_indices": [],
                    "commit_sig": _b64(sig_ep2),
                },
            )
            assert r_ep2.status_code == 201, r_ep2.text
            assert r_ep2.json()["epoch"] == 2

            # Stale epoch rejected
            r_stale = client.post(
                f"/api/v1/channels/{ch_id}/keys/tree/commit",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "leaf_count": 2,
                    "updated_nodes": updated_nodes,
                    "copath_ciphertexts": copath,
                    "removed_leaf_indices": [],
                    "commit_sig": _b64(sig_ep2),
                },
            )
            assert r_stale.status_code == 409, r_stale.text

            # Valid commit by regular member removes/blanks node 1 and advances epoch 2 -> 3
            new_node0_pub = _b64(kem_keygen().public_key)
            updated_ep3 = [
                {"node_idx": 0, "kem_pub": new_node0_pub, "device_id": str(owner["device_id"])}
            ]
            sig_ep3 = sign_treekem_commit(
                member["ik_kp"].private_key,
                channel_id=ch_id,
                epoch=3,
                sender_device_id=member["device_id"],
                leaf_count=1,
                updated_nodes=updated_ep3,
                copath_ciphertexts=[],
                removed_leaf_indices=[1],
            )
            r_ep3 = client.post(
                f"/api/v1/channels/{ch_id}/keys/tree/commit",
                headers=member["headers"],
                json={
                    "epoch": 3,
                    "sender_device_id": str(member["device_id"]),
                    "leaf_count": 1,
                    "updated_nodes": updated_ep3,
                    "copath_ciphertexts": [],
                    "removed_leaf_indices": [1],
                    "commit_sig": _b64(sig_ep3),
                },
            )
            assert r_ep3.status_code == 201, r_ep3.text

            # Verify node 1 is blanked/deleted and channel switched to treekem_v2
            r_tree = client.get(f"/api/v1/channels/{ch_id}/keys/tree", headers=owner["headers"])
            assert r_tree.status_code == 200
            tree = r_tree.json()
            assert tree["key_distribution_mode"] == "treekem_v2"
            assert tree["current_key_epoch"] == 3
            assert tree["leaf_count"] == 1
            assert [n["node_index"] for n in tree["nodes"]] == [0]
            assert tree["nodes"][0]["kem_pub"] == new_node0_pub

            with sync_factory() as db:
                remaining = db.execute(
                    select(ChannelTreeKemNode.node_index).where(
                        ChannelTreeKemNode.channel_id == ch_id
                    )
                ).scalars().all()
                assert remaining == [0]

            # List commits since epoch 2
            r_commits = client.get(
                f"/api/v1/channels/{ch_id}/keys/tree/commits?since_epoch=2",
                headers=owner["headers"],
            )
            assert r_commits.status_code == 200
            commits = r_commits.json()["commits"]
            assert [c["epoch"] for c in commits] == [2, 3]
    finally:
        eng.dispose()


def test_benchmark_10000_leaf_merkle_batch_verify() -> None:
    leaf_count = 10_000
    ik_kp = sig_keygen()
    ch_id = uuid4()
    sender_dev = uuid4()
    leaf_hashes = [
        compute_merkle_leaf_hash(f"env|{i}".encode("ascii")) for i in range(leaf_count)
    ]

    t0 = time.perf_counter()
    root, proofs = build_merkle_proofs(leaf_hashes)
    build_ms = (time.perf_counter() - t0) * 1000.0

    sig = sign_merkle_batch(ik_kp.private_key, ch_id, 7, sender_dev, root, leaf_count)

    t1 = time.perf_counter()
    ok = verify_merkle_batch_sig(ik_kp.public_key, ch_id, 7, sender_dev, root, leaf_count, sig)
    verify_sig_ms = (time.perf_counter() - t1) * 1000.0

    t2 = time.perf_counter()
    all_proofs_ok = all(
        verify_merkle_proof(leaf_hashes[i], proofs[i], root)
        for i in (0, 1, 4999, 9998, 9999)
    )
    sample_proofs_ms = (time.perf_counter() - t2) * 1000.0

    assert ok is True
    assert all_proofs_ok is True
    assert verify_sig_ms < 1000.0, f"Single PQ batch sig verify took {verify_sig_ms:.2f}ms"
    print(
        f"\n[bench] 10,000-leaf Merkle: build={build_ms:.1f}ms, "
        f"single_pq_sig_verify={verify_sig_ms:.2f}ms, "
        f"5_proof_checks={sample_proofs_ms:.2f}ms"
    )


def test_multi_worker_ws_fanout_and_no_echo_loops() -> None:
    async def _run() -> None:
        bus = InMemoryBus()
        hub_a = AppWsHub(fanout_backend=InMemoryWsFanout(worker_id="worker-a", bus=bus))
        hub_b = AppWsHub(fanout_backend=InMemoryWsFanout(worker_id="worker-b", bus=bus))
        await hub_a.start_fanout()
        await hub_b.start_fanout()

        alice_id = uuid4()
        bob_id = uuid4()
        ch_id = uuid4()
        ws_a = _DummyWebSocket()
        ws_b = _DummyWebSocket()
        conn_a, _ = hub_a.register(ws_a, alice_id, uuid4(), "jti-a")  # type: ignore[arg-type]
        conn_b, _ = hub_b.register(ws_b, bob_id, uuid4(), "jti-b")  # type: ignore[arg-type]

        # Worker A broadcasts to channel; Worker B's socket receives it; Worker A receives ONCE
        await hub_a.broadcast_channel(
            ch_id,
            {alice_id, bob_id},
            "message_created",
            {"id": "m-1"},
        )
        # Direct send from A -> B (Bob is only on Worker B)
        await hub_a.send_to_user(bob_id, "cek_envelope_available", {"epoch": 2})

        await asyncio.sleep(0.05)
        await hub_a.close_connection(conn_a, drain=True)
        await hub_b.close_connection(conn_b, drain=True)
        await hub_a.stop_fanout()
        await hub_b.stop_fanout()

        assert len(ws_a.sent) == 1, f"Echo loop detected on worker A: {ws_a.sent}"
        assert json.loads(ws_a.sent[0])["type"] == "message_created"
        types_b = [json.loads(frame)["type"] for frame in ws_b.sent]
        assert types_b == ["message_created", "cek_envelope_available"]

    asyncio.run(_run())


def test_postgres_ws_fanout_overflow_and_echo_suppression(tmp_path: Path) -> None:
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "fanout.db")
    try:
        async def _run() -> None:
            delivered_a: list[dict[str, Any]] = []
            delivered_b: list[dict[str, Any]] = []
            wire_frames: list[tuple[str, str]] = []

            async def _send_wire(channel: str, raw_payload: str) -> None:
                wire_frames.append((channel, raw_payload))

            fanout_a = PostgresWsFanout(
                async_factory, worker_id="worker-a", notify_sender=_send_wire
            )
            fanout_b = PostgresWsFanout(
                async_factory, worker_id="worker-b", notify_sender=_send_wire
            )

            async def _handler_a(evt: dict[str, Any]) -> None:
                delivered_a.append(evt)

            async def _handler_b(evt: dict[str, Any]) -> None:
                delivered_b.append(evt)

            await fanout_a.subscribe("campfire_ws_fanout", _handler_a)
            await fanout_b.subscribe("campfire_ws_fanout", _handler_b)

            big_blob = "X" * (NOTIFY_OVERFLOW_THRESHOLD_BYTES + 2048)
            await fanout_a.publish("campfire_ws_fanout", {"op": "broadcast_all", "blob": big_blob})

            assert len(wire_frames) == 1
            chan, wire_raw = wire_frames[0]
            assert len(wire_raw.encode("utf-8")) < 256
            assert "__overflow_id__" in json.loads(wire_raw)

            # Worker A drops its own echo; Worker B loads overflow row and dispatches full payload
            assert await fanout_a.dispatch_raw_notification(chan, wire_raw) is False
            assert await fanout_b.dispatch_raw_notification(chan, wire_raw) is True
            assert delivered_a == []
            assert len(delivered_b) == 1
            assert delivered_b[0]["blob"] == big_blob

            with sync_factory() as db:
                rows = db.execute(select(WsPubsubOverflow)).scalars().all()
                assert len(rows) == 1

            await fanout_a.aclose()
            await fanout_b.aclose()

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_postgres_room_backend_concurrent_seat_claim_conflict(tmp_path: Path) -> None:
    eng, _sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "room.db")
    try:
        async def _run() -> None:
            backend_a = PostgresRoomBackend(async_factory)
            backend_b = PostgresRoomBackend(async_factory)
            ch_id = str(uuid4())

            async def _claim(idx: int) -> bool:
                backend = backend_a if idx % 2 == 0 else backend_b
                return await backend.claim_seat_atomic(ch_id, "log_1", f"user-{idx}")

            results = await asyncio.gather(*(_claim(i) for i in range(8)))
            assert results.count(True) == 1, f"Expected exactly 1 seat winner, got {results}"
            assert results.count(False) == 7

            state = await backend_a.get_room(ch_id)
            assert state is not None
            winner_idx = results.index(True)
            assert state["seats"]["log_1"] == f"user-{winner_idx}"

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_postgres_rate_limiter_cross_worker_429(tmp_path: Path) -> None:
    eng, _sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "rl.db")
    try:
        async def _run() -> None:
            limiter_a = PostgresRateLimiter(async_factory)
            limiter_b = PostgresRateLimiter(async_factory)
            key = "auth_login:198.51.100.7"

            await limiter_a.acheck(key, limit=3, window_seconds=60)
            await limiter_a.acheck(key, limit=3, window_seconds=60)
            await limiter_b.acheck(key, limit=3, window_seconds=60)

            with pytest.raises(HTTPException) as exc_info:
                await limiter_a.acheck(key, limit=3, window_seconds=60)
            assert exc_info.value.status_code == 429
            assert "Retry-After" in (exc_info.value.headers or {})

            # Cleanup with future timestamp removes the row
            deleted = await limiter_b.cleanup_expired(now=time.time() + 120)
            assert deleted == 1

        asyncio.run(_run())
    finally:
        eng.dispose()


def test_pqc_scale_v2_sdk_vectors() -> None:
    vec_path = _SERVER_ROOT.parent / "campfire-sdk" / "vectors" / "pqc_scale_v2_vectors.json"
    if not vec_path.exists():
        pytest.skip(f"Vector file not present: {vec_path}")
    vec = json.loads(vec_path.read_text(encoding="utf-8"))

    # 1. Merkle-batch vector parity
    mb = vec["merkle_batch"]
    leaf_hashes: list[bytes] = []
    for env in mb["envelopes"]:
        sig_payload = build_cek_envelope_sig_payload(
            mb["channel_id"],
            mb["epoch"],
            mb["sender_device_id"],
            env["recipient_device_id"],
            _b64dec(env["kem_ciphertext_b64"]),
            _b64dec(env["wrapped_cek_b64"]),
        )
        lh = compute_merkle_leaf_hash(sig_payload)
        assert lh.hex() == env["leaf_hash_hex"]
        leaf_hashes.append(lh)

    root, proofs = build_merkle_proofs(leaf_hashes)
    assert root.hex() == mb["merkle_root_hex"]
    for idx, env in enumerate(mb["envelopes"]):
        assert proofs[idx] == env["merkle_proof"]
        assert verify_merkle_proof(leaf_hashes[idx], env["merkle_proof"], root) is True

    # Tampered proof rejected
    tampered_idx = int(mb["tampered_proof_envelope_index"])
    assert verify_merkle_proof(leaf_hashes[tampered_idx], mb["tampered_proof"], root) is False

    # 92B root signature payload + valid batch_sig + wrong leaf_count rejection
    root_payload = build_merkle_batch_sig_payload(
        mb["channel_id"],
        mb["epoch"],
        mb["sender_device_id"],
        root,
        mb["leaf_count"],
    )
    assert len(root_payload) == 92
    assert root_payload.hex() == mb["root_sig_payload_hex"]

    sender_pub = _b64dec(mb["sender_ik_sig_pub_b64"])
    batch_sig = _b64dec(mb["batch_sig_b64"])
    assert (
        verify_merkle_batch_sig(
            sender_pub,
            mb["channel_id"],
            mb["epoch"],
            mb["sender_device_id"],
            root,
            mb["leaf_count"],
            batch_sig,
        )
        is True
    )
    assert (
        verify_merkle_batch_sig(
            sender_pub,
            mb["channel_id"],
            mb["epoch"],
            mb["sender_device_id"],
            root,
            mb["tampered_leaf_count"],
            batch_sig,
        )
        is False
    )

    # 2. Hybrid PQ-TreeKEM v2 canonical payload & signature parity
    tk = vec["treekem_v2"]
    cp = tk["commit_payload"]
    canon_bytes = build_treekem_commit_sig_payload(
        channel_id=tk["channel_id"],
        epoch=tk["epoch"],
        sender_device_id=tk["sender_device_id"],
        leaf_count=tk["leaf_count"],
        updated_nodes=cp["updated_nodes"],
        copath_ciphertexts=cp["copath_ciphertexts"],
        removed_leaf_indices=tk["removed_leaf_indices"],
    )
    assert canon_bytes == _b64dec(tk["canonical_sig_payload_b64"])
    assert (
        verify_treekem_commit_sig(
            _b64dec(tk["sender_ik_sig_pub_b64"]),
            channel_id=tk["channel_id"],
            epoch=tk["epoch"],
            sender_device_id=tk["sender_device_id"],
            leaf_count=tk["leaf_count"],
            updated_nodes=cp["updated_nodes"],
            copath_ciphertexts=cp["copath_ciphertexts"],
            removed_leaf_indices=tk["removed_leaf_indices"],
            signature=_b64dec(cp["sender_sig_b64"]),
        )
        is True
    )

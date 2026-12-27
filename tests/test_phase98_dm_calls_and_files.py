"""Phase 9.8 tests: DM LiveKit calling, federated DM attachments & E2EE P2P signaling."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import os
import secrets
import time
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select

from campfire_server.config import Settings
from campfire_server.db.models import (
    Attachment,
    Channel,
    FederatedGuestGrant,
    FederationDmOutbox,
    Message,
)
from campfire_server.federation.crypto import make_federated_dm_id
from campfire_server.federation.service import flush_federation_outbox
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    P2P_SIG_DOMAIN,
    aead_encrypt,
    build_cek_envelope_aad,
    build_message_aad,
    build_p2p_signal_aad,
    kem_encapsulate,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.routers.dm_calls import cleanup_ended_dm_call
from campfire_server.security.tokens import (
    DEVICE_SELF_SIG_DOMAIN,
    b64_encode,
    build_device_self_sig_message,
)
from campfire_server.ws_hub import AppWsHub
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _FakeLiveKitService,
)
from tests.test_phase8_federation import (
    _AsgiMeshFederationClient,
    _make_server,
    _register_user,
    _SqliteTestDb,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64d(val: str) -> bytes:
    return base64.b64decode(val.encode("ascii"))


def _reg(
    client: TestClient,
    db: _SqliteTestDb,
    username: str,
    *,
    role: str = "member",
    display_name: str | None = None,
) -> dict[str, Any]:
    raw = _register_user(client, db, username, role=role, display_name=display_name)
    return {
        "user_id": str(raw["user_id"]),
        "username": raw["username"],
        "role": raw["role"],
        "device_id": str(raw["device_id"]),
        "ik_priv": raw["sig_kp"].private_key,
        "sig_kp": raw["sig_kp"],
        "kem_kp": raw["kem_kp"],
        "headers": raw["headers"],
    }


def _make_bot_headers(
    client: TestClient,
    owner_headers: dict[str, str],
) -> dict[str, str]:
    res = client.post(
        "/api/v1/admin/bots",
        headers=owner_headers,
        json={"username": f"bot_{secrets.token_hex(4)}", "display_name": "Test Bot"},
    )
    assert res.status_code == 201, res.text
    bot_data = res.json()
    headers = {"Authorization": f"Bearer {bot_data['token']}"}
    device_id = UUID(bot_data["device_id"])
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(device_id, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    key_res = client.post(
        "/api/v1/keys/devices",
        headers=headers,
        json={
            "device_id": str(device_id),
            "device_label_ciphertext": b64_encode(b"bot-device"),
            "ik_sig_pub": b64_encode(sig_kp.public_key),
            "dk_kem_pub": b64_encode(kem_kp.public_key),
            "device_self_sig": b64_encode(self_sig),
        },
    )
    assert key_res.status_code in (200, 201), key_res.text
    return headers


def _bootstrap_dm_epoch(
    client: TestClient,
    dm_id: str,
    sender: dict[str, Any],
    *,
    epoch: int = 1,
) -> bytes:
    dm_keys_res = client.get(f"/api/v1/dms/{dm_id}/keys", headers=sender["headers"])
    assert dm_keys_res.status_code == 200, dm_keys_res.text
    dm_keys = dm_keys_res.json()

    ep_res = client.post(
        f"/api/v1/channels/{dm_id}/epochs",
        headers=sender["headers"],
        json={
            "epoch": epoch,
            "sender_device_id": sender["device_id"],
            "rotation_reason": "phase98_test",
        },
    )
    assert ep_res.status_code in (200, 201), ep_res.text

    cek = os.urandom(32)
    envelopes = []
    for k in dm_keys:
        kem_ct, shared = kem_encapsulate(_b64d(k["dk_kem_pub"]))
        aad = build_cek_envelope_aad(dm_id, epoch, sender["device_id"], k["device_id"])
        nonce = os.urandom(12)
        ct = aead_encrypt(shared, nonce, cek, aad)
        wrapped = nonce + ct
        sig = sig_sign(
            sender["ik_priv"],
            aad + b"|" + kem_ct + wrapped,
            domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
        )
        envelopes.append(
            {
                "recipient_device_id": k["device_id"],
                "kem_ciphertext": b64_encode(kem_ct),
                "wrapped_cek": b64_encode(wrapped),
                "sender_sig": b64_encode(sig),
            }
        )
    env_res = client.post(
        f"/api/v1/channels/{dm_id}/envelopes",
        headers=sender["headers"],
        json={
            "epoch": epoch,
            "sender_device_id": sender["device_id"],
            "envelopes": envelopes,
        },
    )
    assert env_res.status_code in (200, 201), env_res.text
    return cek


def _sign_p2p_signal(
    *,
    dm_id: str,
    transfer_id: str,
    sender: dict[str, Any],
    epoch: int,
    plaintext: bytes,
) -> tuple[str, str, str]:
    key = os.urandom(32)
    nonce = os.urandom(12)
    aad = build_p2p_signal_aad(dm_id, transfer_id, sender["user_id"], epoch)
    ct = aead_encrypt(key, nonce, plaintext, aad)
    sig = sig_sign(
        sender["ik_priv"],
        aad + b"|" + nonce + ct,
        domain_prefix=P2P_SIG_DOMAIN,
    )
    return b64_encode(nonce), b64_encode(ct), b64_encode(sig)


def _setup_peered_servers(tmp_path: Path):
    mesh = _AsgiMeshFederationClient()
    app_a, db_a, ws_a, lk_a, cfg_a = _make_server(tmp_path, mesh, "alpha.test", "Alpha")
    app_b, db_b, ws_b, lk_b, cfg_b = _make_server(tmp_path, mesh, "beta.test", "Beta")
    client_a = TestClient(app_a)
    client_b = TestClient(app_b)
    client_a.__enter__()
    client_b.__enter__()

    owner_a = _reg(client_a, db_a, "owner_a", role="owner", display_name="Owner A")
    owner_b = _reg(client_b, db_b, "owner_b", role="owner", display_name="Owner B")

    assert (
        client_a.post(
            "/api/v1/admin/federation/peers",
            headers=owner_a["headers"],
            json={
                "domain": "beta.test",
                "base_url": "http://beta.test",
                "allow_campfires": False,
                "allow_text_channels": False,
                "allow_stream_broadcast": False,
            },
        ).status_code
        == 201
    )
    assert (
        client_b.post(
            "/api/v1/admin/federation/peers",
            headers=owner_b["headers"],
            json={
                "domain": "alpha.test",
                "base_url": "http://alpha.test",
                "allow_campfires": False,
                "allow_text_channels": False,
                "allow_stream_broadcast": False,
            },
        ).status_code
        == 201
    )

    alice = _reg(client_a, db_a, "alice", role="member", display_name="Alice")
    bob = _reg(client_b, db_b, "bob", role="member", display_name="Bob")
    return (
        mesh,
        (app_a, client_a, db_a, ws_a, lk_a, cfg_a, owner_a, alice),
        (app_b, client_b, db_b, ws_b, lk_b, cfg_b, owner_b, bob),
    )


def _make_federated_friends(
    client_a: TestClient,
    alice: dict[str, Any],
    client_b: TestClient,
    bob: dict[str, Any],
) -> None:
    req_res = client_a.post(
        "/api/v1/friends/request",
        headers=alice["headers"],
        json={"handle": "bob@beta.test"},
    )
    assert req_res.status_code in (200, 201), req_res.text

    bob_friends = client_b.get("/api/v1/friends", headers=bob["headers"]).json()
    edge = next(f for f in bob_friends if f["peer_handle"] == "alice@alpha.test")
    acc_res = client_b.post(
        f"/api/v1/friends/{edge['peer_user_id']}/accept", headers=bob["headers"]
    )
    assert acc_res.status_code == 200, acc_res.text


# ---------------------------------------------------------------------------
# 1. Capabilities & Local 1:1 DM Call Lifecycle + Stream/Seat Guards
# ---------------------------------------------------------------------------


def test_dm_call_lifecycle_guards_and_streams(tmp_path: Path) -> None:
    mesh = _AsgiMeshFederationClient()
    app, db, ws_hub, _lk, _cfg = _make_server(tmp_path, mesh, "alpha.test", "Alpha")
    client = TestClient(app)

    owner = _reg(client, db, "owner", role="owner")
    alice = _reg(client, db, "alice", role="member")
    bob = _reg(client, db, "bob", role="member")
    carol = _reg(client, db, "carol", role="member")
    bot_headers = _make_bot_headers(client, owner["headers"])

    info = client.get("/api/v1/info").json()
    for cap in ("dm_calling_v1", "federated_dm_attachments_v1", "p2p_file_transfer_v1"):
        assert cap in info["capabilities"]

    dm_res = client.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_user_id": bob["user_id"]},
    )
    assert dm_res.status_code == 201, dm_res.text
    dm_id = dm_res.json()["dm_id"]

    # Initially no active call -> /join MUST return 400!
    assert client.get(f"/api/v1/dms/{dm_id}/call", headers=alice["headers"]).json() is None
    assert (
        client.post(f"/api/v1/channels/{dm_id}/join", headers=alice["headers"]).status_code
        == 400
    )

    # Non-member (owner/carol) & bot rejected with 403.
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/call/ring",
            headers=owner["headers"],
            json={"call_type": "audio"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/call/ring",
            headers=carol["headers"],
            json={"call_type": "audio"},
        ).status_code
        == 403
    )
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/call/ring",
            headers=bot_headers,
            json={"call_type": "audio"},
        ).status_code
        == 403
    )

    # Alice rings Bob.
    ring_res = client.post(
        f"/api/v1/dms/{dm_id}/call/ring",
        headers=alice["headers"],
        json={"call_type": "video"},
    )
    assert ring_res.status_code == 200, ring_res.text
    call_id = ring_res.json()["call_id"]
    assert ring_res.json()["status"] == "ringing"
    assert any(evt == "dm_call_ring" for _, evt, _ in ws_hub.user_events)

    # Double ring -> 409 Conflict.
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/call/ring",
            headers=bob["headers"],
            json={"call_type": "audio"},
        ).status_code
        == 409
    )

    # Wrong call_id -> 409.
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/call/accept",
            headers=bob["headers"],
            json={"call_id": str(uuid4())},
        ).status_code
        == 409
    )

    # Bob accepts.
    acc_res = client.post(
        f"/api/v1/dms/{dm_id}/call/accept",
        headers=bob["headers"],
        json={"call_id": call_id},
    )
    assert acc_res.status_code == 200, acc_res.text
    assert acc_res.json()["call"]["status"] == "active"
    assert acc_res.json()["federated_join"] is None

    # Alice and Bob join LiveKit DM call room (max_participants == 2).
    join_a = client.post(f"/api/v1/channels/{dm_id}/join", headers=alice["headers"])
    assert join_a.status_code == 200, join_a.text
    assert join_a.json()["room_snapshot"]["max_occupants"] == 2
    join_b = client.post(f"/api/v1/channels/{dm_id}/join", headers=bob["headers"])
    assert join_b.status_code == 200, join_b.text

    # Streams allowed on DM call; seats & toast rejected.
    st_res = client.post(
        f"/api/v1/channels/{dm_id}/streams/start",
        headers=alice["headers"],
        json={"stream_type": "screen", "preset": "720p30", "has_audio": False},
    )
    assert st_res.status_code == 200, st_res.text
    stop_res = client.post(f"/api/v1/channels/{dm_id}/streams/stop", headers=alice["headers"])
    assert stop_res.status_code == 200, stop_res.text
    assert (
        client.post(
            f"/api/v1/channels/{dm_id}/seats/claim",
            headers=alice["headers"],
            json={"seat_id": "seat_1"},
        ).status_code
        == 422
    )
    assert (
        client.post(
            f"/api/v1/channels/{dm_id}/toast",
            headers=owner["headers"],
            json={"active": True},
        ).status_code
        == 403
    )

    # End call.
    end_res = client.post(
        f"/api/v1/dms/{dm_id}/call/end",
        headers=alice["headers"],
        json={"call_id": call_id},
    )
    assert end_res.status_code == 200, end_res.text
    assert end_res.json()["ended"] is True
    assert client.get(f"/api/v1/dms/{dm_id}/call", headers=alice["headers"]).json() is None
    assert (
        client.post(f"/api/v1/channels/{dm_id}/join", headers=alice["headers"]).status_code
        == 400
    )

    # Ring + decline flow.
    ring2 = client.post(
        f"/api/v1/dms/{dm_id}/call/ring",
        headers=alice["headers"],
        json={"call_type": "audio"},
    ).json()
    dec_res = client.post(
        f"/api/v1/dms/{dm_id}/call/decline",
        headers=bob["headers"],
        json={"call_id": ring2["call_id"], "reason": "busy"},
    )
    assert dec_res.status_code == 200, dec_res.text
    assert dec_res.json()["ended"] is True
    assert any(evt == "dm_call_decline" for _, evt, _ in ws_hub.user_events)

    # Ring timeout reaper test.
    ring3 = client.post(
        f"/api/v1/dms/{dm_id}/call/ring",
        headers=alice["headers"],
        json={"call_type": "audio"},
    ).json()
    assert ring3["status"] == "ringing"

    async def _expire():
        expired = await app.state.dm_calls.expire_stale_rings(
            now_monotonic=time.monotonic() + 120.0
        )
        assert len(expired) == 1
        await cleanup_ended_dm_call(
            app.state,
            db.session_factory,
            expired[0],
            local_user_ids=[UUID(alice["user_id"]), UUID(bob["user_id"])],
            extra_event_types=["dm_call_timeout"],
            reason="timeout",
            notify_remote=False,
        )

    asyncio.run(_expire())
    assert any(evt == "dm_call_timeout" for _, evt, _ in ws_hub.user_events)
    assert client.get(f"/api/v1/dms/{dm_id}/call", headers=alice["headers"]).json() is None
    db.dispose()


def test_block_ends_active_dm_call_and_rotates_cek(tmp_path: Path) -> None:
    mesh = _AsgiMeshFederationClient()
    app, db, ws_hub, lk, _cfg = _make_server(tmp_path, mesh, "alpha.test", "Alpha")
    client = TestClient(app)

    alice = _reg(client, db, "alice", role="member")
    bob = _reg(client, db, "bob", role="member")
    dm_id = client.post(
        "/api/v1/dms", headers=alice["headers"], json={"peer_user_id": bob["user_id"]}
    ).json()["dm_id"]

    ring = client.post(
        f"/api/v1/dms/{dm_id}/call/ring",
        headers=alice["headers"],
        json={"call_type": "audio"},
    ).json()
    client.post(
        f"/api/v1/dms/{dm_id}/call/accept",
        headers=bob["headers"],
        json={"call_id": ring["call_id"]},
    )
    client.post(f"/api/v1/channels/{dm_id}/join", headers=alice["headers"])
    client.post(f"/api/v1/channels/{dm_id}/join", headers=bob["headers"])

    ws_hub.user_events.clear()
    ws_hub.channel_events.clear()
    lk.removed_calls.clear()

    blk = client.post(f"/api/v1/friends/{bob['user_id']}/block", headers=alice["headers"])
    assert blk.status_code == 200, blk.text

    assert client.get(f"/api/v1/dms/{dm_id}/call", headers=alice["headers"]).status_code == 403
    assert app.state.dm_calls.get_call(UUID(dm_id)) is None
    assert any(
        evt == "dm_call_end" and payload.get("reason") == "blocked"
        for _, evt, payload in ws_hub.user_events
    )
    assert any(evt == "cek_rotation_required" for _, _, evt, _ in ws_hub.channel_events)
    assert len(lk.removed_calls) >= 2

    with db.sync_session() as s:
        ch = s.get(Channel, UUID(dm_id))
        assert ch is not None and ch.cek_rotation_pending is True
    db.dispose()


def test_group_dm_remove_member_evicts_from_call(tmp_path: Path) -> None:
    mesh = _AsgiMeshFederationClient()
    app, db, ws_hub, lk, _cfg = _make_server(tmp_path, mesh, "alpha.test", "Alpha")
    client = TestClient(app)

    alice = _reg(client, db, "alice", role="member")
    bob = _reg(client, db, "bob", role="member")
    carol = _reg(client, db, "carol", role="member")

    gdm = client.post(
        "/api/v1/dms/group",
        headers=alice["headers"],
        json={"member_user_ids": [bob["user_id"], carol["user_id"]]},
    )
    assert gdm.status_code == 201, gdm.text
    dm_id = gdm.json()["dm_id"]

    ring = client.post(
        f"/api/v1/dms/{dm_id}/call/ring",
        headers=alice["headers"],
        json={"call_type": "video"},
    ).json()
    call_id = ring["call_id"]
    client.post(
        f"/api/v1/dms/{dm_id}/call/accept",
        headers=bob["headers"],
        json={"call_id": call_id},
    )
    client.post(
        f"/api/v1/dms/{dm_id}/call/accept",
        headers=carol["headers"],
        json={"call_id": call_id},
    )

    # Removing Carol leaves 2 callers -> call stays alive, Carol evicted from LiveKit.
    lk.removed_calls.clear()
    rm1 = client.delete(f"/api/v1/dms/{dm_id}/members/{carol['user_id']}", headers=alice["headers"])
    assert rm1.status_code == 204
    assert app.state.dm_calls.get_call(UUID(dm_id)) is not None
    assert any(uid == carol["user_id"].lower() for _, uid in lk.removed_calls)

    # Removing Bob leaves 1 caller -> call ends with reason="member_removed".
    ws_hub.user_events.clear()
    rm2 = client.delete(f"/api/v1/dms/{dm_id}/members/{bob['user_id']}", headers=alice["headers"])
    assert rm2.status_code == 204
    assert app.state.dm_calls.get_call(UUID(dm_id)) is None
    assert any(
        evt == "dm_call_end" and payload.get("reason") == "member_removed"
        for _, evt, payload in ws_hub.user_events
    )
    db.dispose()


# ---------------------------------------------------------------------------
# 2. Federated Two-Server DM Call (ring -> grant -> passport -> exchange -> join -> end)
# ---------------------------------------------------------------------------


def test_federated_dm_call_full_lifecycle(tmp_path: Path) -> None:
    (
        _mesh,
        (_app_a, client_a, db_a, _ws_a, lk_a, _cfg_a, _owner_a, alice),
        (_app_b, client_b, db_b, ws_b, _lk_b, _cfg_b, _owner_b, bob),
    ) = _setup_peered_servers(tmp_path)
    _make_federated_friends(client_a, alice, client_b, bob)

    dm_res = client_a.post(
        "/api/v1/dms",
        headers=alice["headers"],
        json={"peer_handle": "bob@beta.test"},
    )
    assert dm_res.status_code == 201, dm_res.text
    dm_id = dm_res.json()["dm_id"]
    expected_dm_id = str(make_federated_dm_id("alice@alpha.test", "bob@beta.test"))
    assert dm_id == expected_dm_id

    # Alice rings Bob across servers.
    ring_res = client_a.post(
        f"/api/v1/dms/{dm_id}/call/ring",
        headers=alice["headers"],
        json={"call_type": "video"},
    )
    assert ring_res.status_code == 200, ring_res.text
    call_id = ring_res.json()["call_id"]
    assert ring_res.json()["is_federated"] is True
    assert any(evt == "dm_call_ring" for _, evt, _ in ws_b.user_events)

    # Host A created a FederatedGuestGrant scoped to dm_id for Bob.
    with db_a.sync_session() as s:
        grant = s.get(FederatedGuestGrant, (UUID(bob["user_id"]), UUID(dm_id)))
        assert grant is not None

    # Bob accepts on Server B -> gets cfp1 Guest Passport scoped to dm_id.
    acc_res = client_b.post(
        f"/api/v1/dms/{dm_id}/call/accept",
        headers=bob["headers"],
        json={"call_id": call_id},
    )
    assert acc_res.status_code == 200, acc_res.text
    fed_join = acc_res.json()["federated_join"]
    assert fed_join is not None
    assert fed_join["host_domain"] == "alpha.test"
    assert fed_join["dm_id"] == dm_id
    assert fed_join["passport"].startswith("cfp1.")

    # Bob exchanges passport on Server A -> receives gch-scoped guest JWT listing dm_id.
    ex_res = client_a.post(
        "/api/v1/federation/guest/exchange",
        json={"passport": fed_join["passport"]},
    )
    assert ex_res.status_code == 200, ex_res.text
    guest_tok = ex_res.json()["access_token"]
    assert [c["id"] for c in ex_res.json()["accessible_channels"]] == [dm_id]
    guest_headers = {"Authorization": f"Bearer {guest_tok}"}

    # Alice and Bob (as remote guest) both join Server A's LiveKit DM room.
    join_a = client_a.post(f"/api/v1/channels/{dm_id}/join", headers=alice["headers"])
    assert join_a.status_code == 200, join_a.text
    join_b = client_a.post(f"/api/v1/channels/{dm_id}/join", headers=guest_headers)
    assert join_b.status_code == 200, join_b.text

    # Alice ends call -> grant revoked & Server B notified.
    lk_a.removed_calls.clear()
    end_res = client_a.post(
        f"/api/v1/dms/{dm_id}/call/end",
        headers=alice["headers"],
        json={"call_id": call_id},
    )
    assert end_res.status_code == 200, end_res.text
    assert end_res.json()["ended"] is True
    with db_a.sync_session() as s:
        assert s.get(FederatedGuestGrant, (UUID(bob["user_id"]), UUID(dm_id))) is None
    assert any(evt == "dm_call_end" for _, evt, _ in ws_b.user_events)
    assert any(uid == bob["user_id"].lower() for _, uid in lk_a.removed_calls)
    client_a.__exit__(None, None, None)
    client_b.__exit__(None, None, None)
    db_a.dispose()
    db_b.dispose()


# ---------------------------------------------------------------------------
# 3. Federated Two-Server Encrypted DM Attachments (blinded proxy, zero leaks)
# ---------------------------------------------------------------------------


def test_federated_dm_attachment_proxy_and_guards(tmp_path: Path) -> None:
    (
        _mesh,
        (app_a, client_a, db_a, _ws_a, _lk_a, _cfg_a, _owner_a, alice),
        (_app_b, client_b, db_b, ws_b, _lk_b, _cfg_b, _owner_b, bob),
    ) = _setup_peered_servers(tmp_path)
    _make_federated_friends(client_a, alice, client_b, bob)

    dm_id = client_a.post(
        "/api/v1/dms", headers=alice["headers"], json={"peer_handle": "bob@beta.test"}
    ).json()["dm_id"]
    cek = _bootstrap_dm_epoch(client_a, dm_id, alice, epoch=1)

    # Flush CEK envelope to Server B.
    asyncio.run(flush_federation_outbox(app_a.state, db_a.session_factory))

    # Alice uploads opaque ciphertext blob + preview to Server A.
    opaque_blob = b"ENCBLOB-" + os.urandom(512)
    opaque_prev = b"ENCPREV-" + os.urandom(128)
    up_res = client_a.post(
        f"/api/v1/channels/{dm_id}/attachments",
        headers=alice["headers"],
        content=opaque_blob,
    )
    assert up_res.status_code == 201, up_res.text
    att_id = up_res.json()["attachment_id"]
    prev_res = client_a.post(
        f"/api/v1/attachments/{att_id}/preview",
        headers=alice["headers"],
        content=opaque_prev,
    )
    assert prev_res.status_code == 201, prev_res.text

    # Alice sends DM message referencing attachment_id.
    msg_id = str(uuid4())
    aad = build_message_aad(dm_id, msg_id, alice["user_id"], 1, None)
    nonce = os.urandom(12)
    ct = aead_encrypt(cek, nonce, b"secret file msg", aad)
    sig = sig_sign(
        alice["ik_priv"], aad + b"|" + nonce + ct, domain_prefix=MSG_SIG_DOMAIN
    )
    msg_res = client_a.post(
        f"/api/v1/channels/{dm_id}/messages",
        headers=alice["headers"],
        json={
            "id": msg_id,
            "sender_device_id": alice["device_id"],
            "epoch": 1,
            "message_type": "default",
            "nonce": b64_encode(nonce),
            "ciphertext": b64_encode(ct),
            "sender_sig": b64_encode(sig),
            "attachment_ids": [att_id],
        },
    )
    assert msg_res.status_code == 201, msg_res.text

    # Inspect outbox payload: strictly zero filename/MIME/file_key!
    with db_a.sync_session() as s:
        ob = (
            s.execute(
                select(FederationDmOutbox).order_by(FederationDmOutbox.created_at.desc())
            )
            .scalars()
            .first()
        )
        assert ob is not None
        atts = ob.payload_json.get("attachments")
        assert isinstance(atts, list) and len(atts) == 1
        assert set(atts[0].keys()) == {"attachment_id", "ciphertext_byte_size", "has_preview"}
        assert atts[0]["has_preview"] is True

    # Ensure delivered to Server B.
    asyncio.run(flush_federation_outbox(app_a.state, db_a.session_factory))

    # Server B created reference row with origin_domain='alpha.test' and origin_has_preview=True.
    with db_b.sync_session() as s:
        ref = s.get(Attachment, UUID(att_id))
        assert ref is not None
        assert ref.origin_domain == "alpha.test"
        assert ref.origin_has_preview is True
        assert ref.storage_uuid_path == ""

    # Bob's WS event populated real attachment metadata.
    msg_evts = [p for _, evt, p in ws_b.user_events if evt == "message_created"]
    assert msg_evts
    assert msg_evts[-1]["attachments"][0]["attachment_id"] == att_id
    assert msg_evts[-1]["attachments"][0]["origin_domain"] == "alpha.test"

    # Bob downloads full blob & preview via Server B proxy (with security headers).
    dl_res = client_b.get(f"/api/v1/attachments/{att_id}", headers=bob["headers"])
    assert dl_res.status_code == 200, dl_res.text
    assert dl_res.content == opaque_blob
    assert dl_res.headers["x-content-type-options"] == "nosniff"
    assert dl_res.headers["content-security-policy"] == "default-src 'none'"

    dl_prev = client_b.get(f"/api/v1/attachments/{att_id}/preview", headers=bob["headers"])
    assert dl_prev.status_code == 200, dl_prev.text
    assert dl_prev.content == opaque_prev

    # Non-transitive rule: Server B (reference holder) refuses to re-proxy over S2S.
    from campfire_server.federation.crypto import sign_s2s_request

    s2s_path = f"/api/v1/federation/dm/{dm_id}/attachments/{att_id}"
    sig_hdrs = asyncio.run(
        sign_s2s_request(
            server_sig_priv=app_a.state.server_identity.private_key,
            server_sig_fp_hex=app_a.state.server_sig_fingerprint_sha384,
            method="GET",
            path_with_query=s2s_path,
            origin_domain="alpha.test",
            target_domain="beta.test",
            raw_body=b"",
        )
    )
    nt_res = client_b.get(s2s_path, headers=sig_hdrs)
    assert nt_res.status_code == 404

    # Block check: if Bob blocks Alice, download returns 403.
    blk = client_b.post(f"/api/v1/friends/{alice['user_id']}/block", headers=bob["headers"])
    assert blk.status_code == 200
    assert client_b.get(f"/api/v1/attachments/{att_id}", headers=bob["headers"]).status_code == 403
    client_a.__exit__(None, None, None)
    client_b.__exit__(None, None, None)
    db_a.dispose()
    db_b.dispose()


# ---------------------------------------------------------------------------
# 4. P2P File Transfer Signaling (friends-only, PQ-signed, ephemeral, federated)
# ---------------------------------------------------------------------------


def test_p2p_signal_friends_only_pq_sig_and_ephemeral(tmp_path: Path) -> None:
    mesh = _AsgiMeshFederationClient()
    app, db, ws_hub, _lk, _cfg = _make_server(tmp_path, mesh, "alpha.test", "Alpha")
    client = TestClient(app)

    owner = _reg(client, db, "owner", role="owner")
    alice = _reg(client, db, "alice", role="member")
    bob = _reg(client, db, "bob", role="member")
    bot_headers = _make_bot_headers(client, owner["headers"])

    dm_id = client.post(
        "/api/v1/dms", headers=alice["headers"], json={"peer_user_id": bob["user_id"]}
    ).json()["dm_id"]
    tx_id = str(uuid4())
    nonce_b64, ct_b64, sig_b64 = _sign_p2p_signal(
        dm_id=dm_id, transfer_id=tx_id, sender=alice, epoch=1, plaintext=b'{"file":"test"}'
    )
    body = {
        "transfer_id": tx_id,
        "target_user_id": bob["user_id"],
        "signal_type": "offer",
        "epoch": 1,
        "sender_device_id": alice["device_id"],
        "nonce": nonce_b64,
        "ciphertext": ct_b64,
        "sender_sig": sig_b64,
    }

    # Not friends yet -> 403!
    r_nf = client.post(f"/api/v1/dms/{dm_id}/p2p-signal", headers=alice["headers"], json=body)
    assert r_nf.status_code == 403
    # Bot -> 403!
    r_bot = client.post(f"/api/v1/dms/{dm_id}/p2p-signal", headers=bot_headers, json=body)
    assert r_bot.status_code == 403
    # Non-participant -> 403!
    r_np = client.post(f"/api/v1/dms/{dm_id}/p2p-signal", headers=owner["headers"], json=body)
    assert r_np.status_code == 403

    # Become accepted friends.
    fr = client.post(
        "/api/v1/friends/request", headers=alice["headers"], json={"handle": "bob"}
    ).json()
    acc = client.post(f"/api/v1/friends/{alice['user_id']}/accept", headers=bob["headers"])
    assert acc.status_code == 200
    assert fr["status"] == "pending_out"

    # Tampered signature -> 400!
    bad_sig = bytearray(_b64d(sig_b64))
    bad_sig[0] ^= 0xFF
    bad_body = {**body, "sender_sig": b64_encode(bytes(bad_sig))}
    assert (
        client.post(
            f"/api/v1/dms/{dm_id}/p2p-signal", headers=alice["headers"], json=bad_body
        ).status_code
        == 400
    )

    # Valid signal succeeds & emits WS dm_p2p_signal WITHOUT persisting to messages table.
    ws_hub.user_events.clear()
    ok_res = client.post(
        f"/api/v1/dms/{dm_id}/p2p-signal", headers=alice["headers"], json=body
    )
    assert ok_res.status_code == 200, ok_res.text
    assert ok_res.json() == {"ok": True, "relayed": "local"}
    assert any(
        uid == bob["user_id"].lower() and evt == "dm_p2p_signal"
        for uid, evt, _ in ws_hub.user_events
    )
    with db.sync_session() as s:
        assert s.execute(select(Message).where(Message.channel_id == UUID(dm_id))).all() == []

    # Blocked peer -> 403!
    client.post(f"/api/v1/friends/{bob['user_id']}/block", headers=alice["headers"])
    r_blk = client.post(f"/api/v1/dms/{dm_id}/p2p-signal", headers=alice["headers"], json=body)
    assert r_blk.status_code == 403
    db.dispose()


def test_federated_p2p_signal_relay(tmp_path: Path) -> None:
    (
        _mesh,
        (_app_a, client_a, db_a, _ws_a, _lk_a, _cfg_a, _owner_a, alice),
        (_app_b, client_b, db_b, ws_b, _lk_b, _cfg_b, _owner_b, bob),
    ) = _setup_peered_servers(tmp_path)
    _make_federated_friends(client_a, alice, client_b, bob)

    dm_id = client_a.post(
        "/api/v1/dms", headers=alice["headers"], json={"peer_handle": "bob@beta.test"}
    ).json()["dm_id"]
    tx_id = str(uuid4())
    nonce_b64, ct_b64, sig_b64 = _sign_p2p_signal(
        dm_id=dm_id, transfer_id=tx_id, sender=alice, epoch=1, plaintext=b'{"sdp":"offer"}'
    )
    res = client_a.post(
        f"/api/v1/dms/{dm_id}/p2p-signal",
        headers=alice["headers"],
        json={
            "transfer_id": tx_id,
            "target_user_id": bob["user_id"],
            "signal_type": "sdp_offer",
            "epoch": 1,
            "sender_device_id": alice["device_id"],
            "nonce": nonce_b64,
            "ciphertext": ct_b64,
            "sender_sig": sig_b64,
        },
    )
    assert res.status_code == 200, res.text
    assert res.json() == {"ok": True, "relayed": "federated"}
    assert any(
        uid == bob["user_id"].lower()
        and evt == "dm_p2p_signal"
        and p["transfer_id"] == tx_id
        for uid, evt, p in ws_b.user_events
    )
    client_a.__exit__(None, None, None)
    client_b.__exit__(None, None, None)
    db_a.dispose()
    db_b.dispose()


# ---------------------------------------------------------------------------
# 5. Optional ICE Servers Config (default [] -> zero STUN leaks)
# ---------------------------------------------------------------------------


def test_p2p_ice_servers_defaults_empty_and_hmac_turn(tmp_path: Path) -> None:
    mesh = _AsgiMeshFederationClient()
    app, db, _ws, _lk, _cfg = _make_server(tmp_path, mesh, "alpha.test", "Alpha")
    client = TestClient(app)
    alice = _reg(client, db, "alice", role="member")

    # Default empty -> zero third-party STUN leaks.
    res = client.get("/api/v1/p2p/ice-servers", headers=alice["headers"])
    assert res.status_code == 200
    assert res.json() == {"ice_servers": []}

    # Configure STUN + TURN secret -> valid coturn HMAC-SHA1 credentials.
    turn_secret = "super-secret-coturn-key"
    cfg_turn = Settings(
        community_name="Alpha",
        home_domain="alpha.test",
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        uploads_dir=tmp_path / "uploads-turn",
        p2p_stun_urls="stun:stun.example.org:3478",
        p2p_turn_urls="turn:turn.example.org:3478?transport=udp,turns:turn.example.org:5349",
        p2p_turn_secret=turn_secret,
        p2p_turn_ttl_seconds=1800,
    )
    app_turn = create_app(
        cfg_turn,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKitService(),
        ws_hub=AppWsHub(),
    )
    client_turn = TestClient(app_turn)
    alice_turn = _reg(client_turn, db, "alice_t", role="member")
    res_turn = client_turn.get("/api/v1/p2p/ice-servers", headers=alice_turn["headers"])
    assert res_turn.status_code == 200
    ice = res_turn.json()["ice_servers"]
    assert len(ice) == 2
    assert ice[0]["urls"] == ["stun:stun.example.org:3478"]
    turn_entry = ice[1]
    assert len(turn_entry["urls"]) == 2
    exp_str, uid_str = turn_entry["username"].split(":", 1)
    assert uid_str == alice_turn["user_id"]
    assert int(exp_str) > int(time.time())
    expected_cred = base64.b64encode(
        hmac.new(
            turn_secret.encode("utf-8"),
            turn_entry["username"].encode("utf-8"),
            hashlib.sha1,
        ).digest()
    ).decode("ascii")
    assert turn_entry["credential"] == expected_cred
    db.dispose()


# ---------------------------------------------------------------------------
# 6. Alembic Migration 0019 (Single-Head + SQLite Round-Trip + PG Offline DDL)
# ---------------------------------------------------------------------------


def test_migration_0019_single_head_sqlite_and_pg_sql(tmp_path: Path, capsys) -> None:
    ini_path = _SERVER_ROOT / "alembic.ini"
    alembic_cfg = AlembicConfig(str(ini_path))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))

    script_dir = ScriptDirectory.from_config(alembic_cfg)
    heads = script_dir.get_heads()
    assert heads == ["0019_phase98_dm_attachments"]

    db_file = tmp_path / "mig0019.db"
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")
    command.upgrade(alembic_cfg, "head")

    engine = create_engine(f"sqlite:///{db_file}")
    cols = {c["name"] for c in inspect(engine).get_columns("attachments")}
    assert "origin_domain" in cols
    assert "origin_has_preview" in cols
    engine.dispose()

    command.downgrade(alembic_cfg, "0018_phase91_scalability_indexes")
    engine = create_engine(f"sqlite:///{db_file}")
    cols_down = {c["name"] for c in inspect(engine).get_columns("attachments")}
    assert "origin_domain" not in cols_down
    assert "origin_has_preview" not in cols_down
    engine.dispose()

    command.upgrade(alembic_cfg, "head")
    engine = create_engine(f"sqlite:///{db_file}")
    cols_up2 = {c["name"] for c in inspect(engine).get_columns("attachments")}
    assert "origin_domain" in cols_up2
    assert "origin_has_preview" in cols_up2
    engine.dispose()

    # PostgreSQL offline DDL check
    capsys.readouterr()
    pg_cfg = AlembicConfig(str(ini_path))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option("sqlalchemy.url", "postgresql+psycopg://u:p@localhost/db")
    command.upgrade(
        pg_cfg,
        "0018_phase91_scalability_indexes:0019_phase98_dm_attachments",
        sql=True,
    )
    ddl = capsys.readouterr().out
    assert "origin_domain" in ddl
    assert "origin_has_preview" in ddl

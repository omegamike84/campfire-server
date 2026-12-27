"""Phase 11 Wave 5 regression tests for Three-Pillar Audit findings."""

from __future__ import annotations

import asyncio
import json
import os
import secrets
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import SimpleNamespace
from uuid import UUID, uuid4

from fastapi.testclient import TestClient
from sqlalchemy.orm import Session as SyncSession

from campfire_server.db.models import (
    Channel,
    FederatedGuestGrant,
    FederatedPeer,
    Session,
    User,
    UserIdentityKey,
)
from campfire_server.federation.service import (
    GuestEvictionPlan,
    execute_guest_eviction_post_commit,
)
from campfire_server.pqc import (
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomStateManager
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    create_access_token,
    hash_opaque_token,
)
from tests.test_phase11_wave1_crypto_booths import (
    _b64,
    _bearer,
    _drain_ws_until,
    _make_test_env,
    _register_user,
    _wrap_booth_envelope,
    _ws_auth,
)


def _register_user_with_secret(
    client: TestClient,
    username: str,
    *,
    role_override: tuple | None = None,
) -> dict:
    device_id = str(uuid4())
    ik = sig_keygen()
    dk = kem_keygen()
    auth_secret = os.urandom(ARGON2_HASH_LEN)
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "auth_secret_b64": _b64(auth_secret),
            "recovery_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "recovery_auth_secret_b64": _b64(os.urandom(ARGON2_HASH_LEN)),
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label-ct-0001"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(os.urandom(64)),
                "recovery_wrapped_vault": _b64(os.urandom(64)),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    if role_override is not None:
        eng, new_role = role_override
        with SyncSession(eng) as s:
            u = s.get(User, UUID(data["user"]["id"]))
            assert u is not None
            u.role = new_role
            s.commit()
    return {
        "username": username,
        "user_id": data["user"]["id"],
        "device_id": device_id,
        "access_token": data["access_token"],
        "auth_secret_b64": _b64(auth_secret),
        "ik": ik,
        "dk": dk,
    }


def _add_second_device(client: TestClient, user: dict) -> dict:
    device_id = str(uuid4())
    ik = sig_keygen()
    dk = kem_keygen()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/login",
        json={
            "username": user["username"],
            "auth_secret_b64": user["auth_secret_b64"],
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label-ct-0002"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
        },
    )
    assert resp.status_code == 200, resp.text
    data = resp.json()
    return {
        "user_id": user["user_id"],
        "device_id": device_id,
        "access_token": data["access_token"],
        "ik": ik,
        "dk": dk,
    }


def _create_remote_guest(
    engine,
    settings,
    *,
    channel_id: UUID | None = None,
    grant_expired: bool = False,
    scoped_channel_id: UUID | None = None,
) -> dict:
    uid = uuid4()
    dev_id = uuid4()
    sess_id = uuid4()
    ik = sig_keygen()
    dk = kem_keygen()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(dev_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    now = datetime.now(UTC)
    with SyncSession(engine) as s:
        if s.get(FederatedPeer, "beta.test") is None:
            s.add(
                FederatedPeer(
                    domain="beta.test",
                    base_url="https://beta.test",
                    community_name="Beta Camp",
                    server_sig_public_key=sig_keygen().public_key,
                    fingerprint_sha384="a" * 96,
                    status="peered",
                    allow_campfires=True,
                )
            )
            s.flush()
        s.add(
            User(
                id=uid,
                username=f"guest-{uid.hex[:8]}",
                remote_username=f"rg{uid.hex[:6]}",
                home_domain="beta.test",
                display_name="Guest",
                role="guest",
                status="active",
                is_remote=True,
                is_bot=False,
                is_banned=False,
                auth_salt=b"\x00" * 16,
            )
        )
        s.flush()
        s.add(
            UserIdentityKey(
                id=uuid4(),
                user_id=uid,
                device_id=dev_id,
                device_label_ciphertext=b"remote",
                ik_sig_pub=ik.public_key,
                dk_kem_pub=dk.public_key,
                device_self_sig=self_sig,
                fingerprint_sha384="b" * 96,
            )
        )
        s.add(
            Session(
                id=sess_id,
                user_id=uid,
                device_id=dev_id,
                refresh_token_hash=hash_opaque_token(secrets.token_hex(24)),
                token_family_id=uuid4(),
                expires_at=now + timedelta(hours=1),
                last_seen_at=now,
            )
        )
        if channel_id is not None:
            exp = now - timedelta(minutes=1) if grant_expired else now + timedelta(minutes=30)
            s.add(
                FederatedGuestGrant(
                    user_id=uid,
                    channel_id=channel_id,
                    peer_domain="beta.test",
                    min_epoch=1,
                    expires_at=exp,
                )
            )
        s.commit()

    token, _ = create_access_token(
        secret_key_bytes=settings.secret_key_bytes,
        user_id=uid,
        device_id=dev_id,
        session_id=sess_id,
        role="guest",
        ttl_seconds=900,
        scoped_channel_id=scoped_channel_id,
    )
    return {
        "user_id": str(uid),
        "device_id": str(dev_id),
        "access_token": token,
        "ik": ik,
        "dk": dk,
    }


def test_booth_leader_only_anti_overwrite_and_device_ws_delivery(tmp_path: Path) -> None:
    app, engine, ws_hub, _lk, _rs, _reg = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            alice = _register_user_with_secret(client, "alice", role_override=(engine, "owner"))
            bob = _register_user_with_secret(client, "bob")
            charlie = _register_user_with_secret(client, "charlie")

            cf = client.post(
                "/api/v1/channels",
                headers=_bearer(alice["access_token"]),
                json={
                    "name": "booth-audit",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                },
            )
            assert cf.status_code == 201
            ch_id = cf.json()["id"]
            booth_id = "AudioZone_table_01"

            for u in (alice, bob, charlie):
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/join",
                        headers=_bearer(u["access_token"]),
                    ).status_code
                    == 200
                )
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                        headers=_bearer(u["access_token"]),
                    ).status_code
                    == 200
                )

            ordered = sorted([alice, bob, charlie], key=lambda u: u["user_id"].lower())
            leader, follower, third = ordered
            epoch = 3

            # 1. Non-leader upload rejected with 403 not_booth_leader
            non_leader_env = _wrap_booth_envelope(
                sender=follower,
                recipient=leader,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch,
                booth_secret=os.urandom(32),
            )
            r_non_leader = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(follower["access_token"]),
                json={
                    "booth_epoch": epoch,
                    "sender_device_id": follower["device_id"],
                    "envelopes": [non_leader_env],
                },
            )
            assert r_non_leader.status_code == 403
            assert r_non_leader.json()["detail"] == "not_booth_leader"

            # 2. Add a second device for follower; WS delivery must target ONLY recipient_device_id
            follower_dev2 = _add_second_device(client, follower)
            secret_1 = os.urandom(32)
            env_dev1 = _wrap_booth_envelope(
                sender=leader,
                recipient=follower,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch,
                booth_secret=secret_1,
            )

            with (
                client.websocket_connect("/api/v1/ws") as ws_dev1,
                client.websocket_connect("/api/v1/ws") as ws_dev2,
            ):
                _ws_auth(ws_dev1, follower["access_token"])
                _ws_auth(ws_dev2, follower_dev2["access_token"])

                ws_hub.events.clear()
                r_ok = client.post(
                    f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                    headers=_bearer(leader["access_token"]),
                    json={
                        "booth_epoch": epoch,
                        "sender_device_id": leader["device_id"],
                        "envelopes": [env_dev1],
                    },
                )
                assert r_ok.status_code == 201, r_ok.text

                evt = _drain_ws_until(ws_dev1, "booth_key_envelope")
                assert evt["payload"]["recipient_device_id"] == follower["device_id"].lower()

                ws_dev2.send_text(json.dumps({"type": "ping"}))
                seen_dev2: list[str] = []
                for _ in range(10):
                    msg = ws_dev2.receive_json()
                    seen_dev2.append(msg["type"])
                    if msg["type"] == "pong":
                        break
                assert "pong" in seen_dev2
                assert "booth_key_envelope" not in seen_dev2

            # 3. Identical re-upload is idempotent (201)
            r_dup = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(leader["access_token"]),
                json={
                    "booth_epoch": epoch,
                    "sender_device_id": leader["device_id"],
                    "envelopes": [env_dev1],
                },
            )
            assert r_dup.status_code == 201

            # 4. Conflicting overwrite for same (epoch, recipient_device_id) rejected with 409
            env_dev1_conflict = _wrap_booth_envelope(
                sender=leader,
                recipient=follower,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch,
                booth_secret=os.urandom(32),
            )
            env_third = _wrap_booth_envelope(
                sender=leader,
                recipient=third,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=epoch,
                booth_secret=secret_1,
            )
            r_conflict = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(leader["access_token"]),
                json={
                    "booth_epoch": epoch,
                    "sender_device_id": leader["device_id"],
                    "envelopes": [env_third, env_dev1_conflict],
                },
            )
            assert r_conflict.status_code == 409
            assert r_conflict.json()["detail"] == "booth_envelope_already_exists"

            # Atomic rollback: third's envelope from conflicting batch was NOT stored
            r_third = client.get(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(third["access_token"]),
                params={"epoch": epoch, "device_id": third["device_id"]},
            )
            assert r_third.status_code == 200
            assert r_third.json() == []
    finally:
        engine.dispose()


def test_booth_exited_broadcast_on_ban_delete_and_federation_revoke(tmp_path: Path) -> None:
    app, engine, ws_hub, _lk, room_state, _reg = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user_with_secret(client, "owner", role_override=(engine, "owner"))
            banned_u = _register_user_with_secret(client, "bantarget")
            del_u = _register_user_with_secret(client, "deltarget")

            cf = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "hearth",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                },
            )
            assert cf.status_code == 201
            ch_id = cf.json()["id"]
            booth_id = "AudioZone_table_01"

            for u in (owner, banned_u, del_u):
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/join",
                        headers=_bearer(u["access_token"]),
                    ).status_code
                    == 200
                )
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                        headers=_bearer(u["access_token"]),
                    ).status_code
                    == 200
                )

            # 1. Admin ban broadcasts booth_state_changed exit
            ws_hub.events.clear()
            r_ban = client.post(
                f"/api/v1/admin/users/{banned_u['user_id']}/ban",
                headers=_bearer(owner["access_token"]),
                json={"reason": "audit test"},
            )
            assert r_ban.status_code == 200, r_ban.text
            ban_evts = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(ban_evts) == 1
            assert ban_evts[0]["action"] == "leave"
            assert ban_evts[0]["actor_user_id"] == banned_u["user_id"].lower()
            assert ban_evts[0]["booth_epoch"] == 4
            assert banned_u["user_id"].lower() not in ban_evts[0]["occupant_ids"]

            # 2. Account delete broadcasts booth_state_changed exit
            ws_hub.events.clear()
            r_del = client.request(
                "DELETE",
                "/api/v1/auth/me",
                headers=_bearer(del_u["access_token"]),
                json={
                    "confirm_username": "deltarget",
                    "auth_secret_b64": del_u["auth_secret_b64"],
                },
            )
            assert r_del.status_code == 200, r_del.text
            del_evts = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(del_evts) == 1
            assert del_evts[0]["action"] == "leave"
            assert del_evts[0]["actor_user_id"] == del_u["user_id"].lower()
            assert del_evts[0]["booth_epoch"] == 5
            assert del_u["user_id"].lower() not in del_evts[0]["occupant_ids"]

            # 3. Federation revocation broadcasts booth_state_changed exit
            guest_uid = uuid4()
            ch_uuid = UUID(ch_id)
            asyncio.run(room_state.reserve_slot(ch_uuid, guest_uid, 16))
            asyncio.run(room_state.enter_booth(ch_uuid, guest_uid, booth_id))
            ws_hub.events.clear()
            plan = GuestEvictionPlan(
                affected_channels=[(ch_uuid, 1)],
                revoked_user_ids=[guest_uid],
                per_channel_users={ch_uuid: {guest_uid}},
            )
            asyncio.run(
                execute_guest_eviction_post_commit(
                    app.state,
                    plan,
                    reason="peer_suspended",
                    disconnect_users=True,
                )
            )
            fed_evts = [e[2] for e in ws_hub.events if e[1] == "booth_state_changed"]
            assert len(fed_evts) == 1
            assert fed_evts[0]["action"] == "leave"
            assert fed_evts[0]["actor_user_id"] == str(guest_uid).lower()
            assert fed_evts[0]["booth_epoch"] == 7
            assert str(guest_uid).lower() not in fed_evts[0]["occupant_ids"]
    finally:
        engine.dispose()


def test_revoked_device_and_guest_grant_defense_in_depth(tmp_path: Path) -> None:
    app, engine, _ws_hub, _lk, room_state, _reg = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, "owner", role_override=(engine, "owner"))
            cf = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "hearth",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                },
            )
            assert cf.status_code == 201
            ch_id = cf.json()["id"]
            ch_uuid = UUID(ch_id)
            booth_id = "AudioZone_table_01"

            # Owner joins and enters booth
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/join",
                    headers=_bearer(owner["access_token"]),
                ).status_code
                == 200
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/booths/{booth_id}/enter",
                    headers=_bearer(owner["access_token"]),
                ).status_code
                == 200
            )

            # Create a second device for owner and revoke it directly in DB
            revoked_dev_id = uuid4()
            rev_ik = sig_keygen()
            rev_dk = kem_keygen()
            rev_sig = sig_sign(
                rev_ik.private_key,
                build_device_self_sig_message(revoked_dev_id, rev_ik.public_key, rev_dk.public_key),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            with SyncSession(engine) as s:
                s.add(
                    UserIdentityKey(
                        id=uuid4(),
                        user_id=UUID(owner["user_id"]),
                        device_id=revoked_dev_id,
                        device_label_ciphertext=b"revoked",
                        ik_sig_pub=rev_ik.public_key,
                        dk_kem_pub=rev_dk.public_key,
                        device_self_sig=rev_sig,
                        fingerprint_sha384="c" * 96,
                        revoked_at=datetime.now(UTC),
                    )
                )
                s.commit()

            r_rev = client.get(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(owner["access_token"]),
                params={"device_id": str(revoked_dev_id)},
            )
            assert r_rev.status_code == 403

            # Guest with expired grant is rejected on BOTH upload and get envelopes
            guest = _create_remote_guest(
                engine,
                app.state.settings,
                channel_id=ch_uuid,
                grant_expired=True,
                scoped_channel_id=ch_uuid,
            )
            with SyncSession(engine) as s:
                ch = s.get(Channel, ch_uuid)
                assert ch is not None
                ch.federation_access = "federated_public"
                s.commit()
            asyncio.run(room_state.reserve_slot(ch_uuid, guest["user_id"], 16))
            asyncio.run(room_state.enter_booth(ch_uuid, guest["user_id"], booth_id))

            g_env = _wrap_booth_envelope(
                sender=guest,
                recipient=owner,
                channel_id=ch_id,
                booth_id=booth_id,
                booth_epoch=2,
                booth_secret=os.urandom(32),
            )
            r_g_post = client.post(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(guest["access_token"]),
                json={
                    "booth_epoch": 2,
                    "sender_device_id": guest["device_id"],
                    "envelopes": [g_env],
                },
            )
            assert r_g_post.status_code == 403

            r_g_get = client.get(
                f"/api/v1/channels/{ch_id}/booths/{booth_id}/envelopes",
                headers=_bearer(guest["access_token"]),
                params={"epoch": 2, "device_id": guest["device_id"]},
            )
            assert r_g_get.status_code == 403
    finally:
        engine.dispose()


def test_ws_set_posture_fail_closed_and_drains_booth_exits(tmp_path: Path) -> None:
    app, engine, ws_hub, _lk, room_state, _reg = _make_test_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, "owner", role_override=(engine, "owner"))
            outsider = _register_user(client, "outsider")

            cf = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "hearth",
                    "type": "campfire",
                    "scene_id": "retro_forest_camp_2d_v1",
                },
            )
            assert cf.status_code == 201
            ch_id = cf.json()["id"]

            priv_cf = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={
                    "name": "secret-camp",
                    "type": "campfire",
                    "is_private": True,
                    "scene_id": "retro_forest_camp_2d_v1",
                },
            )
            assert priv_cf.status_code == 201
            priv_ch_id = priv_cf.json()["id"]

            txt = client.post(
                "/api/v1/channels",
                headers=_bearer(owner["access_token"]),
                json={"name": "general", "type": "text"},
            )
            assert txt.status_code == 201
            txt_id = txt.json()["id"]

            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/join",
                    headers=_bearer(owner["access_token"]),
                ).status_code
                == 200
            )

            with client.websocket_connect("/api/v1/ws") as ws:
                _ws_auth(ws, owner["access_token"])

                # Non-campfire channel rejected
                ws.send_text(
                    json.dumps(
                        {"type": "set_posture", "channel_id": txt_id, "posture": "listening"}
                    )
                )
                err = _drain_ws_until(ws, "error")
                assert err["code"] == "invalid_channel_type"

                # Missing channel fails closed
                ws.send_text(
                    json.dumps(
                        {"type": "set_posture", "channel_id": str(uuid4()), "posture": "listening"}
                    )
                )
                err = _drain_ws_until(ws, "error")
                assert err["code"] == "forbidden"

                # Queue a pruned booth exit and verify set_posture drains and broadcasts it
                async def _seed_pending_exit() -> None:
                    await room_state.enter_booth(ch_id, owner["user_id"], "AudioZone_table_01")
                    room = room_state._rooms[ch_id.lower()]
                    room.pending_booth_exits.append(
                        {
                            "channel_id": ch_id.lower(),
                            "booth_id": "AudioZone_table_01",
                            "booth_epoch": 99,
                            "occupant_ids": [],
                            "key_leader_user_id": None,
                            "action": "leave",
                            "actor_user_id": str(uuid4()),
                        }
                    )

                asyncio.run(_seed_pending_exit())
                ws_hub.events.clear()
                ws.send_text(
                    json.dumps(
                        {"type": "set_posture", "channel_id": ch_id, "posture": "heads_down"}
                    )
                )
                drained = _drain_ws_until(ws, "booth_state_changed")
                assert drained["payload"]["booth_epoch"] == 99
                posture_evt = _drain_ws_until(ws, "posture_updated")
                assert posture_evt["payload"]["posture"] == "heads_down"

            # Private channel non-member fails closed
            asyncio.run(room_state.reserve_slot(priv_ch_id, outsider["user_id"], 16))
            with client.websocket_connect("/api/v1/ws") as ws_out:
                _ws_auth(ws_out, outsider["access_token"])
                ws_out.send_text(
                    json.dumps(
                        {"type": "set_posture", "channel_id": priv_ch_id, "posture": "listening"}
                    )
                )
                err = _drain_ws_until(ws_out, "error")
                assert err["code"] == "forbidden"

            # Guest scoped_channel_id mismatch fails closed
            guest = _create_remote_guest(
                engine,
                app.state.settings,
                channel_id=UUID(ch_id),
                grant_expired=False,
                scoped_channel_id=UUID(ch_id),
            )
            with client.websocket_connect("/api/v1/ws") as ws_g:
                _ws_auth(ws_g, guest["access_token"])
                ws_g.send_text(
                    json.dumps(
                        {"type": "set_posture", "channel_id": priv_ch_id, "posture": "listening"}
                    )
                )
                err = _drain_ws_until(ws_g, "error")
                assert err["code"] == "forbidden"
                assert err["detail"] == "passport_channel_scope_mismatch"

            # Missing db_session_factory fails closed
            with client.websocket_connect("/api/v1/ws") as ws_no_db:
                _ws_auth(ws_no_db, owner["access_token"])
                orig_sf = app.state.db_session_factory
                app.state.db_session_factory = None
                try:
                    ws_no_db.send_text(
                        json.dumps(
                            {"type": "set_posture", "channel_id": ch_id, "posture": "open"}
                        )
                    )
                    err = _drain_ws_until(ws_no_db, "error")
                    assert err["code"] == "forbidden"
                finally:
                    app.state.db_session_factory = orig_sf
    finally:
        engine.dispose()


def test_booth_epoch_monotonic_across_room_finished_and_prune_idle(tmp_path: Path) -> None:
    now = [100.0]
    rs = RoomStateManager(clock=lambda: now[0])
    ch = uuid4()
    u1 = uuid4()
    booth_id = "AudioZone_table_01"

    async def _run() -> None:
        assert await rs.reserve_slot(ch, u1, 16)
        r1 = await rs.enter_booth(ch, u1, booth_id)
        assert r1.entered_booth is not None and r1.entered_booth["booth_epoch"] == 1

        fin = await rs.mark_room_finished(ch)
        assert len(fin.cleared_booths) == 1
        assert fin.cleared_booths[0]["booth_epoch"] == 2

        # Re-entering after room_finished MUST continue monotonically (3, not 1)
        assert await rs.reserve_slot(ch, u1, 16)
        r2 = await rs.enter_booth(ch, u1, booth_id)
        assert r2.entered_booth is not None and r2.entered_booth["booth_epoch"] == 3

        # Expire reservation and prune_idle_rooms
        now[0] += 60.0
        pruned = await rs.prune_idle_rooms()
        assert pruned == 1

        # Re-entering after prune_idle_rooms MUST continue monotonically (5, not 1)
        # (epoch 4 was emitted by _prune_expired_reservations)
        assert await rs.reserve_slot(ch, u1, 16)
        r3 = await rs.enter_booth(ch, u1, booth_id)
        assert r3.entered_booth is not None and r3.entered_booth["booth_epoch"] == 5

    asyncio.run(_run())
    assert SimpleNamespace(tmp=tmp_path).tmp == tmp_path

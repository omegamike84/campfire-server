"""Wave 1A security audit remediation tests.

Covers:
1. Persisted ``channels.cek_rotation_pending`` set & cleared flows
2. Private-channel LiveKit SFU & ``room_state`` eviction on remove and flip-to-private
3. ``MAX_ACTIVE_DEVICES_PER_USER`` (32) enforcement on ``POST /api/v1/auth/login``
4. ``kick_member(ban=True)`` on ``pending_claim`` accounts + cross-channel LiveKit eviction
5. ``claim_seat`` occupancy & kick-exclusion enforcement + expired reservation seat pruning
6. Soft-delete scrubbing of polls and message reactions
7. ``Content-Security-Policy: default-src 'none'`` header on ``GET /api/v1/server-icon``
8. ``Dockerfile`` ``--ws-max-size 16384``, WS frame > 4096 rejection, and universal rate limiting
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import struct
import zlib
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db import (
    AccountClaimToken,
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    MessageReaction,
    PasswordResetToken,
    Poll,
    PollOption,
    PollVote,
    User,
    UserIdentityKey,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    POLL_SIG_DOMAIN,
    build_poll_sig_payload,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomManifestRegistry, RoomStateManager, build_room_name
from campfire_server.routers.keys import MAX_ACTIVE_DEVICES_PER_USER
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    b64_encode,
    build_device_self_sig_message,
    generate_opaque_token,
    hash_opaque_token,
)
from campfire_server.ws_hub import AppWsHub
from tests.test_rooms_and_ws import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    FakeClock,
    FakeLiveKitService,
    _register_user,
    _set_role_sync,
    _SqliteTestDb,
)


def _build_env(*, dev_mode: bool = False):
    db = _SqliteTestDb()
    settings = Settings(
        dev_mode=dev_mode,
        secret_key=secrets.token_hex(32),
        community_name="Wave1 Test Camp",
        home_domain="wave1.test",
        require_invite=False,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url="wss://lk.wave1.test",
    )
    fake_lk = FakeLiveKitService(settings)
    fake_clock = FakeClock()
    room_state = RoomStateManager(clock=fake_clock)
    manifests = RoomManifestRegistry()
    ws_hub = AppWsHub()
    app = create_app(
        settings,
        session_factory=db.session_factory,
        livekit_service=fake_lk,
        room_manifests=manifests,
        room_state=room_state,
        ws_hub=ws_hub,
    )
    app.state.rate_limiter = SlidingWindowRateLimiter()
    return db, settings, fake_lk, fake_clock, room_state, ws_hub, app


def _make_channel_sync(
    db: _SqliteTestDb,
    *,
    name: str,
    ch_type: str = "campfire",
    is_private: bool = False,
    seed_epoch: bool = False,
    creator_device_id: UUID | None = None,
) -> UUID:
    cid = uuid4()
    with SyncSession(db.engine) as s:
        s.add(
            Channel(
                id=cid,
                name=name,
                type=ch_type,
                position=0,
                is_private=is_private,
                current_key_epoch=1,
                scene_id="forest_camp_v1" if ch_type == "campfire" else None,
                max_occupants=16,
            )
        )
        s.flush()
        if seed_epoch:
            s.add(
                ChannelKeyEpoch(
                    channel_id=cid,
                    epoch=1,
                    created_by_device_id=creator_device_id or uuid4(),
                    rotation_reason="initial",
                )
            )
        s.commit()
    return cid


def _make_device_bundle() -> dict[str, Any]:
    dev_id = uuid4()
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    msg = build_device_self_sig_message(dev_id, sig_kp.public_key, kem_kp.public_key)
    self_sig = sig_sign(sig_kp.private_key, msg, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    return {
        "device_id": dev_id,
        "sig_kp": sig_kp,
        "kem_kp": kem_kp,
        "payload": {
            "device_id": str(dev_id),
            "device_label_ciphertext": b64_encode(os.urandom(32)),
            "ik_sig_pub": b64_encode(sig_kp.public_key),
            "dk_kem_pub": b64_encode(kem_kp.public_key),
            "device_self_sig": b64_encode(self_sig),
        },
    }


def _make_png(width: int = 32, height: int = 32) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw = b"".join(b"\x00" + bytes((20, 40, 80)) * width for _ in range(height))
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", zlib.compress(raw))
        + _chunk(b"IEND", b"")
    )


def _get_cek_pending(db: _SqliteTestDb, channel_id: UUID) -> bool:
    with SyncSession(db.engine) as s:
        ch = s.get(Channel, channel_id)
        assert ch is not None
        return bool(ch.cek_rotation_pending)


def _reset_cek_pending(db: _SqliteTestDb, channel_id: UUID) -> None:
    with SyncSession(db.engine) as s:
        ch = s.get(Channel, channel_id)
        assert ch is not None
        ch.cek_rotation_pending = False
        s.commit()


def _add_member_sync(db: _SqliteTestDb, channel_id: UUID, user_id: UUID) -> None:
    with SyncSession(db.engine) as s:
        s.add(ChannelMember(channel_id=channel_id, user_id=user_id))
        s.commit()


def _drain_ws_types(ws: Any, expected: set[str], max_frames: int = 20) -> list[dict[str, Any]]:
    seen: list[dict[str, Any]] = []
    remaining = set(expected)
    for _ in range(max_frames):
        frame = ws.receive_json()
        seen.append(frame)
        remaining.discard(frame.get("type"))
        if not remaining:
            return seen
    raise AssertionError(f"Missing WS event types {remaining}; got {[f.get('type') for f in seen]}")


def test_cek_rotation_pending_set_and_cleared_across_all_paths() -> None:
    db, _settings, _lk, _clock, _room_state, _ws_hub, app = _build_env()
    try:
        pub_ch = _make_channel_sync(db, name="pub-chat", ch_type="text", is_private=False)
        priv_member_ch = _make_channel_sync(
            db, name="priv-member", ch_type="campfire", is_private=True
        )
        priv_other_ch = _make_channel_sync(
            db, name="priv-other", ch_type="text", is_private=True
        )
        flip_ch = _make_channel_sync(db, name="to-flip", ch_type="text", is_private=False)

        with TestClient(app) as client:
            owner = _register_user(client, username="owner")
            alice = _register_user(client, username="alice")
            bob = _register_user(client, username="bob")
            _set_role_sync(db, owner["user_id"], "owner")

            _add_member_sync(db, priv_member_ch, owner["user_id"])
            _add_member_sync(db, priv_member_ch, alice["user_id"])
            _add_member_sync(db, priv_other_ch, owner["user_id"])
            with SyncSession(db.engine) as s:
                s.add(
                    ChannelKeyEpoch(
                        channel_id=pub_ch,
                        epoch=1,
                        created_by_device_id=owner["device_id"],
                        rotation_reason="initial",
                    )
                )
                s.commit()

            # Default is false and exposed in ChannelPublic.
            listed = client.get("/api/v1/channels", headers=owner["headers"])
            assert listed.status_code == 200
            by_id = {c["id"]: c for c in listed.json()}
            assert by_id[str(pub_ch)]["cek_rotation_pending"] is False

            # 1) update_channel flipping to private sets cek_rotation_pending = True.
            r_flip = client.patch(
                f"/api/v1/channels/{flip_ch}",
                headers=owner["headers"],
                json={"is_private": True},
            )
            assert r_flip.status_code == 200
            assert r_flip.json()["cek_rotation_pending"] is True
            assert _get_cek_pending(db, flip_ch) is True

            # Clearing via epoch 1 bootstrap works.
            r_ep1 = client.post(
                f"/api/v1/channels/{flip_ch}/epochs",
                headers=owner["headers"],
                json={
                    "epoch": 1,
                    "sender_device_id": str(owner["device_id"]),
                    "rotation_reason": "visibility_changed",
                },
            )
            assert r_ep1.status_code == 201
            assert _get_cek_pending(db, flip_ch) is False

            # 2) remove_channel_member sets cek_rotation_pending = True.
            r_rem = client.delete(
                f"/api/v1/channels/{priv_member_ch}/members/{alice['user_id']}",
                headers=owner["headers"],
            )
            assert r_rem.status_code == 204
            assert _get_cek_pending(db, priv_member_ch) is True
            _reset_cek_pending(db, priv_member_ch)

            # Re-add alice for later device revoke / token reset checks.
            _add_member_sync(db, priv_member_ch, alice["user_id"])

            # 3) revoke_device sets cek_rotation_pending on public + member private channels only.
            extra_dev = _make_device_bundle()
            r_dev = client.post(
                "/api/v1/keys/devices",
                headers=alice["headers"],
                json=extra_dev["payload"],
            )
            assert r_dev.status_code == 201
            r_rev = client.post(
                f"/api/v1/keys/devices/{extra_dev['device_id']}/revoke",
                headers=alice["headers"],
            )
            assert r_rev.status_code == 200
            assert _get_cek_pending(db, pub_ch) is True
            assert _get_cek_pending(db, priv_member_ch) is True
            assert _get_cek_pending(db, priv_other_ch) is False

            # Advance epoch clears cek_rotation_pending.
            r_ep2 = client.post(
                f"/api/v1/channels/{pub_ch}/epochs",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "rotation_reason": "device_revoked",
                },
            )
            assert r_ep2.status_code == 201
            assert _get_cek_pending(db, pub_ch) is False
            _reset_cek_pending(db, priv_member_ch)

            # 4) _complete_token_reset sets cek_rotation_pending on public + member private ch.
            raw_reset = generate_opaque_token(32)
            with SyncSession(db.engine) as s:
                s.add(
                    PasswordResetToken(
                        id=uuid4(),
                        user_id=alice["user_id"],
                        source="admin",
                        token_hash=hash_opaque_token(raw_reset),
                        created_by_admin_id=owner["user_id"],
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                    )
                )
                s.commit()

            new_dev = _make_device_bundle()
            pw_salt = os.urandom(16)
            rec_salt = os.urandom(16)
            pw_keys = derive_password_keys(b"NewStrongPass!99", pw_salt)
            rec_keys = derive_recovery_keys(b"\x11" * 32, rec_salt)
            r_reset = client.post(
                "/api/v1/auth/admin-reset",
                json={
                    "reset_token": raw_reset,
                    "auth_salt": b64_encode(pw_salt),
                    "auth_secret_b64": b64_encode(pw_keys.auth_secret),
                    "recovery_salt": b64_encode(rec_salt),
                    "recovery_auth_secret_b64": b64_encode(rec_keys.recovery_auth_secret),
                    **new_dev["payload"],
                    "key_backup": {
                        "kdf_params_json": DEFAULT_KDF_PARAMS,
                        "password_wrapped_vault": b64_encode(os.urandom(48)),
                        "recovery_wrapped_vault": b64_encode(os.urandom(48)),
                    },
                },
            )
            assert r_reset.status_code == 200, r_reset.text
            assert _get_cek_pending(db, pub_ch) is True
            assert _get_cek_pending(db, priv_member_ch) is True
            assert _get_cek_pending(db, priv_other_ch) is False
            _reset_cek_pending(db, pub_ch)
            _reset_cek_pending(db, priv_member_ch)

            # 5) kick_member sets cek_rotation_pending on target channel.
            r_kick = client.post(
                f"/api/v1/channels/{pub_ch}/moderation/kick",
                headers=owner["headers"],
                json={"target_user_id": str(bob["user_id"]), "ban": False},
            )
            assert r_kick.status_code == 200
            assert _get_cek_pending(db, pub_ch) is True
            _reset_cek_pending(db, pub_ch)

            # 6) admin.ban_user sets cek_rotation_pending on all affected channels.
            r_ban = client.post(
                f"/api/v1/admin/users/{alice['user_id']}/ban",
                headers=owner["headers"],
                json={"reason": "test"},
            )
            assert r_ban.status_code == 200
            assert _get_cek_pending(db, pub_ch) is True
            assert _get_cek_pending(db, priv_member_ch) is True
            assert _get_cek_pending(db, priv_other_ch) is False
    finally:
        db.dispose()


@pytest.mark.asyncio
async def test_private_channel_remove_and_flip_evict_livekit_and_room_state() -> None:
    db, _settings, fake_lk, _clock, room_state, _ws_hub, app = _build_env()
    try:
        priv_camp = _make_channel_sync(db, name="priv-camp", ch_type="campfire", is_private=True)
        pub_video = _make_channel_sync(db, name="pub-video", ch_type="video", is_private=False)

        with TestClient(app) as client:
            owner = _register_user(client, username="owner")
            alice = _register_user(client, username="alice")
            bob = _register_user(client, username="bob")
            _set_role_sync(db, owner["user_id"], "owner")

            _add_member_sync(db, priv_camp, owner["user_id"])
            _add_member_sync(db, priv_camp, alice["user_id"])

            # Put alice in priv_camp as an active occupant holding a seat.
            await room_state.mark_joined(priv_camp, alice["user_id"], {"display_name": "Alice"})
            await room_state.claim_seat(
                priv_camp, alice["user_id"], "Seat_bench_01", {"Seat_bench_01"}
            )

            with client.websocket_connect("/api/v1/ws") as owner_ws:
                owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert owner_ws.receive_json()["type"] == "auth_ok"

                # Remove alice from private campfire channel -> LiveKit + room_state evicted + WS.
                r_rem = client.delete(
                    f"/api/v1/channels/{priv_camp}/members/{alice['user_id']}",
                    headers=owner["headers"],
                )
                assert r_rem.status_code == 204
                assert (
                    build_room_name(priv_camp),
                    str(alice["user_id"]).lower(),
                ) in fake_lk.removed_participants
                assert room_state.occupancy_count(priv_camp) == 0
                snap = await room_state.snapshot(priv_camp, 16, scene_id="forest_camp_v1")
                assert snap["seats"] == {}

                events = _drain_ws_types(
                    owner_ws,
                    {"member_kicked", "seat_updated", "occupancy_update", "cek_rotation_required"},
                )
                assert any(
                    e["type"] == "member_kicked"
                    and e.get("payload", {}).get("target_user_id") == str(alice["user_id"])
                    for e in events
                )

            # Put owner (will stay) and bob (non-member, will be evicted) in pub_video.
            fake_lk.removed_participants.clear()
            await room_state.mark_joined(pub_video, owner["user_id"], {"display_name": "Owner"})
            await room_state.mark_joined(pub_video, bob["user_id"], {"display_name": "Bob"})
            await room_state.reserve_slot(pub_video, alice["user_id"], 16)

            with client.websocket_connect("/api/v1/ws") as owner_ws:
                owner_ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert owner_ws.receive_json()["type"] == "auth_ok"

                r_flip = client.patch(
                    f"/api/v1/channels/{pub_video}",
                    headers=owner["headers"],
                    json={"is_private": True},
                )
                assert r_flip.status_code == 200

                video_room = build_room_name(pub_video)
                assert (video_room, str(bob["user_id"]).lower()) in fake_lk.removed_participants
                assert (video_room, str(alice["user_id"]).lower()) in fake_lk.removed_participants
                assert (
                    video_room,
                    str(owner["user_id"]).lower(),
                ) not in fake_lk.removed_participants
                assert room_state.occupancy_count(pub_video) == 1
                assert str(owner["user_id"]).lower() in room_state.occupant_ids(pub_video)
                assert str(bob["user_id"]).lower() not in room_state.occupant_ids(pub_video)
                assert str(alice["user_id"]).lower() not in room_state.occupant_ids(pub_video)

                _drain_ws_types(
                    owner_ws,
                    {
                        "member_kicked",
                        "occupancy_update",
                        "channel_updated",
                        "cek_rotation_required",
                    },
                )
    finally:
        db.dispose()


def test_login_enforces_max_active_devices_per_user() -> None:
    db, _settings, _lk, _clock, _room_state, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, username="alice")
            pw_salt = base64.b64decode(
                client.post("/api/v1/auth/login-challenge", json={"username": "alice"}).json()[
                    "auth_salt"
                ]
            )
            auth_secret_b64 = b64_encode(derive_password_keys(b"pw-alice", pw_salt).auth_secret)

            # Seed devices #2..#32 directly so the test runs fast without 31 slow PQC verifies.
            with SyncSession(db.engine) as s:
                for _ in range(MAX_ACTIVE_DEVICES_PER_USER - 1):
                    s.add(
                        UserIdentityKey(
                            id=uuid4(),
                            user_id=alice["user_id"],
                            device_id=uuid4(),
                            device_label_ciphertext=b"x" * 32,
                            ik_sig_pub=b"\x01" * 1984,
                            dk_kem_pub=b"\x02" * 1216,
                            device_self_sig=b"\x03" * 3373,
                            fingerprint_sha384="a" * 96,
                        )
                    )
                s.commit()

            # 33rd device via /auth/login must fail with 409.
            extra_dev = _make_device_bundle()
            r_cap = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": auth_secret_b64,
                    **extra_dev["payload"],
                },
            )
            assert r_cap.status_code == 409, r_cap.text
            assert str(MAX_ACTIVE_DEVICES_PER_USER) in r_cap.json()["detail"]

            # Revoke one existing device -> login with the new device now succeeds.
            with SyncSession(db.engine) as s:
                one_dev = s.execute(
                    select(UserIdentityKey).where(
                        UserIdentityKey.user_id == alice["user_id"],
                        UserIdentityKey.device_id != alice["device_id"],
                    )
                ).scalars().first()
                assert one_dev is not None
                one_dev.revoked_at = datetime.now(UTC)
                s.commit()

            r_ok = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": auth_secret_b64,
                    **extra_dev["payload"],
                },
            )
            assert r_ok.status_code == 200, r_ok.text
    finally:
        db.dispose()


@pytest.mark.asyncio
async def test_kick_member_ban_pending_claim_and_cross_channel_eviction() -> None:
    db, _settings, fake_lk, _clock, room_state, _ws_hub, app = _build_env()
    try:
        camp_a = _make_channel_sync(db, name="camp-a", ch_type="campfire", is_private=False)
        camp_b = _make_channel_sync(db, name="camp-b", ch_type="video", is_private=False)
        priv_camp = _make_channel_sync(db, name="priv-c", ch_type="campfire", is_private=True)

        with TestClient(app) as client:
            owner = _register_user(client, username="owner")
            trouble = _register_user(client, username="trouble")
            _set_role_sync(db, owner["user_id"], "owner")
            _add_member_sync(db, priv_camp, owner["user_id"])
            _add_member_sync(db, priv_camp, trouble["user_id"])

            # Provision a pending_claim account (password_hash IS NULL).
            r_prov = client.post(
                "/api/v1/admin/users/provision",
                headers=owner["headers"],
                json={"username": "pendingguy", "display_name": "Pending", "role": "member"},
            )
            assert r_prov.status_code == 201
            pending_id = UUID(r_prov.json()["user"]["id"])

            # Ban pending_claim via rooms kick_member(ban=True) -> must NOT 500!
            r_ban_pending = client.post(
                f"/api/v1/channels/{camp_a}/moderation/kick",
                headers=owner["headers"],
                json={"target_user_id": str(pending_id), "ban": True},
            )
            assert r_ban_pending.status_code == 200
            with SyncSession(db.engine) as s:
                u = s.get(User, pending_id)
                assert u is not None
                assert u.is_banned is True
                assert u.status == "pending_claim"
                claim = s.execute(
                    select(AccountClaimToken).where(AccountClaimToken.user_id == pending_id)
                ).scalar_one()
                assert claim.used_at is not None

            # Now place active user 'trouble' in all three video/campfire rooms and ban via camp_a.
            fake_lk.removed_participants.clear()
            await room_state.mark_joined(camp_a, trouble["user_id"])
            await room_state.mark_joined(camp_b, trouble["user_id"])
            await room_state.mark_joined(priv_camp, trouble["user_id"])

            r_ban = client.post(
                f"/api/v1/channels/{camp_a}/moderation/kick",
                headers=owner["headers"],
                json={"target_user_id": str(trouble["user_id"]), "ban": True},
            )
            assert r_ban.status_code == 200

            tid = str(trouble["user_id"]).lower()
            for cid in (camp_a, camp_b, priv_camp):
                assert (build_room_name(cid), tid) in fake_lk.removed_participants
                assert room_state.occupancy_count(cid) == 0
                assert _get_cek_pending(db, cid) is True
    finally:
        db.dispose()


@pytest.mark.asyncio
async def test_claim_seat_requires_occupancy_checks_kick_exclusion_and_prunes_expired() -> None:
    db, _settings, _lk, fake_clock, room_state, _ws_hub, app = _build_env()
    try:
        ch_id = _make_channel_sync(db, name="camp-seats", ch_type="campfire", is_private=False)
        with TestClient(app) as client:
            alice = _register_user(client, username="alice")

            # Without joining or holding a reservation -> 403.
            r_unjoined = client.post(
                f"/api/v1/channels/{ch_id}/seats/claim",
                headers=alice["headers"],
                json={"seat_id": "Seat_bench_01"},
            )
            assert r_unjoined.status_code == 403

            # Join (creates 30s reservation) -> claim succeeds.
            r_join = client.post(f"/api/v1/channels/{ch_id}/join", headers=alice["headers"])
            assert r_join.status_code == 200
            r_claim = client.post(
                f"/api/v1/channels/{ch_id}/seats/claim",
                headers=alice["headers"],
                json={"seat_id": "Seat_bench_01"},
            )
            assert r_claim.status_code == 200

            # Let reservation expire without upgrading to occupant -> seat is pruned.
            fake_clock.advance(60.0)
            snap = await room_state.snapshot(ch_id, 16, scene_id="forest_camp_v1")
            assert snap["seats"] == {}

            # Kick-excluded user cannot claim a seat even if somehow present.
            await room_state.record_kick_exclusion(ch_id, alice["user_id"])
            await room_state.mark_joined(ch_id, alice["user_id"])
            r_excluded = client.post(
                f"/api/v1/channels/{ch_id}/seats/claim",
                headers=alice["headers"],
                json={"seat_id": "Seat_bench_01"},
            )
            assert r_excluded.status_code == 403
    finally:
        db.dispose()


def test_delete_message_scrubs_poll_and_reactions() -> None:
    db, _settings, _lk, _clock, _room_state, _ws_hub, app = _build_env()
    try:
        ch_id = _make_channel_sync(
            db, name="poll-ch", ch_type="text", is_private=False, seed_epoch=True
        )
        with TestClient(app) as client:
            alice = _register_user(client, username="alice")

            # Create a poll message.
            poll_id = str(uuid4())
            msg_id = str(uuid4())
            opt1_id = str(uuid4())
            opt2_id = str(uuid4())
            q_nonce = os.urandom(12)
            q_ct = os.urandom(48)
            o1_nonce = os.urandom(12)
            o1_ct = os.urandom(32)
            o2_nonce = os.urandom(12)
            o2_ct = os.urandom(32)
            poll_sig = sig_sign(
                alice["sig_kp"].private_key,
                build_poll_sig_payload(
                    str(ch_id),
                    poll_id,
                    msg_id,
                    1,
                    q_nonce,
                    q_ct,
                    [
                        (opt1_id, 0, o1_nonce, o1_ct),
                        (opt2_id, 1, o2_nonce, o2_ct),
                    ],
                ),
                domain_prefix=POLL_SIG_DOMAIN,
            )
            r_poll = client.post(
                f"/api/v1/channels/{ch_id}/polls",
                headers=alice["headers"],
                json={
                    "id": poll_id,
                    "message_id": msg_id,
                    "sender_device_id": str(alice["device_id"]),
                    "epoch": 1,
                    "question_ciphertext": b64_encode(q_ct),
                    "question_nonce": b64_encode(q_nonce),
                    "options": [
                        {
                            "id": opt1_id,
                            "position": 0,
                            "label_ciphertext": b64_encode(o1_ct),
                            "label_nonce": b64_encode(o1_nonce),
                        },
                        {
                            "id": opt2_id,
                            "position": 1,
                            "label_ciphertext": b64_encode(o2_ct),
                            "label_nonce": b64_encode(o2_nonce),
                        },
                    ],
                    "sender_sig": b64_encode(poll_sig),
                },
            )
            assert r_poll.status_code == 201, r_poll.text

            # Cast a vote and add a reaction.
            r_vote = client.post(
                f"/api/v1/polls/{poll_id}/vote",
                headers=alice["headers"],
                json={"option_id": opt1_id},
            )
            assert r_vote.status_code == 200, r_vote.text
            r_react = client.post(
                f"/api/v1/channels/{ch_id}/messages/{msg_id}/reactions",
                headers=alice["headers"],
                json={
                    "reaction_slot_id": "a" * 64,
                    "ciphertext_emoji": b64_encode(os.urandom(32)),
                    "nonce": b64_encode(os.urandom(12)),
                    "epoch": 1,
                },
            )
            assert r_react.status_code == 200, r_react.text

            # Delete the message -> Poll, PollOption, PollVote, and MessageReaction are scrubbed.
            r_del = client.delete(
                f"/api/v1/channels/{ch_id}/messages/{msg_id}",
                headers=alice["headers"],
            )
            assert r_del.status_code == 204

            with SyncSession(db.engine) as s:
                assert (
                    s.execute(select(Poll).where(Poll.message_id == UUID(msg_id))).scalars().all()
                    == []
                )
                assert (
                    s.execute(select(PollOption).where(PollOption.poll_id == UUID(poll_id)))
                    .scalars()
                    .all()
                    == []
                )
                assert (
                    s.execute(select(PollVote).where(PollVote.poll_id == UUID(poll_id)))
                    .scalars()
                    .all()
                    == []
                )
                assert (
                    s.execute(
                        select(MessageReaction).where(MessageReaction.message_id == UUID(msg_id))
                    )
                    .scalars()
                    .all()
                    == []
                )
    finally:
        db.dispose()


def test_server_icon_csp_header_and_dockerfile_ws_max_size() -> None:
    dockerfile = (Path(__file__).resolve().parents[1] / "Dockerfile").read_text(encoding="utf-8")
    assert "--ws-max-size 16384" in dockerfile

    db, _settings, _lk, _clock, _room_state, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register_user(client, username="owner")
            _set_role_sync(db, owner["user_id"], "owner")

            png_b64 = base64.b64encode(_make_png(32, 32)).decode("ascii")
            r_put = client.put(
                "/api/v1/admin/server-icon",
                headers=owner["headers"],
                json={"image_b64": png_b64},
            )
            assert r_put.status_code == 200

            r_get = client.get("/api/v1/server-icon")
            assert r_get.status_code == 200
            assert r_get.headers.get("Content-Security-Policy") == "default-src 'none'"
            assert r_get.headers.get("X-Content-Type-Options") == "nosniff"
    finally:
        db.dispose()


def test_ws_rejects_oversized_frame_and_rate_limits_all_frames() -> None:
    db, _settings, _lk, _clock, _room_state, _ws_hub, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, username="alice")
            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": alice["access_token"]})
                assert ws.receive_json()["type"] == "auth_ok"
                # Drain initial self presence_update broadcast.
                assert ws.receive_json()["type"] == "presence_update"

                # Frame > 4096 bytes rejected with frame_too_large.
                ws.send_text(json.dumps({"type": "noop", "pad": "x" * 4200}))
                err = ws.receive_json()
                assert err["type"] == "error"
                assert err["code"] == "frame_too_large"

                # Send 29 unknown frames (total 30 with the oversized frame above) -> allowed.
                for _ in range(29):
                    ws.send_text(json.dumps({"type": "unknown_spam"}))

                # 31st frame (even invalid JSON / non-ping) must trigger rate_limited!
                ws.send_text("{not valid json")
                rl = ws.receive_json()
                assert rl["type"] == "error"
                assert rl["code"] == "rate_limited"
    finally:
        db.dispose()

"""Focused security regression tests for Batch 1 remediation (H1/H2/H4/H6/M4/M7/M8/M10/L1/L6)."""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import tempfile
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic.migration import MigrationContext
from alembic.operations import Operations
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session as SyncSession
from starlette.websockets import WebSocketDisconnect

from campfire_server.config import Settings
from campfire_server.db import (
    Channel,
    ChannelKeyEpoch,
    Invite,
    PasswordResetToken,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.logging_config import REDACTED, redact_mapping, scrub_text
from campfire_server.main import create_app
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    MSG_SIG_DOMAIN,
    RECOVERY_RESET_SIG_DOMAIN,
    RECOVERY_RESET_SIG_DOMAIN_V2,
    aead_encrypt,
    build_cek_envelope_aad,
    build_recovery_reset_message,
    build_recovery_reset_message_v2,
    derive_password_keys,
    encrypt_message,
    kem_encapsulate,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomManifestRegistry, RoomStateManager
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    hash_opaque_token,
    invite_code_prefix,
)
from campfire_server.ws_hub import AppWsHub
from tests.test_security_fixes import (
    _b64,
    _bearer,
    _build_env,
    _FakeLiveKit,
    _make_reg_payload,
    _register,
    _SqliteTestDb,
)


class _FakeClock:
    def __init__(self, start: float = 1000.0) -> None:
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _set_role(db: _SqliteTestDb, user_id: UUID, role: str) -> None:
    with SyncSession(db.engine) as s:
        u = s.get(User, user_id)
        assert u is not None
        u.role = role
        s.commit()


def _create_public_channel(
    db: _SqliteTestDb,
    creator_device_id: UUID,
    *,
    name: str = "lobby",
    channel_type: str = "campfire",
    current_key_epoch: int = 1,
) -> UUID:
    ch_id = uuid4()
    with SyncSession(db.engine) as s:
        s.add(
            Channel(
                id=ch_id,
                name=name,
                type=channel_type,
                is_private=False,
                current_key_epoch=current_key_epoch,
                scene_id="forest_camp_v1" if channel_type == "campfire" else None,
                max_occupants=16,
            )
        )
        s.add(
            ChannelKeyEpoch(
                channel_id=ch_id,
                epoch=current_key_epoch,
                created_by_device_id=creator_device_id,
                rotation_reason="initial",
            )
        )
        s.commit()
    return ch_id


def _make_device_bundle(device_id: UUID | None = None) -> dict[str, Any]:
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    did = device_id or uuid4()
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(did, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    return {
        "device_id": str(did),
        "device_label_ciphertext": _b64(os.urandom(32)),
        "ik_sig_pub": _b64(sig_kp.public_key),
        "dk_kem_pub": _b64(kem_kp.public_key),
        "device_self_sig": _b64(self_sig),
        "_did": did,
        "_sig_kp": sig_kp,
        "_kem_kp": kem_kp,
    }


def _sign_envelope(
    *,
    channel_id: UUID,
    epoch: int,
    sender_device_id: UUID,
    sender_sig_priv: bytes,
    recipient_device_id: UUID,
    recipient_kem_pub: bytes,
    cek: bytes,
) -> dict[str, str]:
    kem_ct, kem_ss = kem_encapsulate(recipient_kem_pub)
    env_aad = build_cek_envelope_aad(
        str(channel_id), epoch, str(sender_device_id), str(recipient_device_id)
    )
    nonce = os.urandom(12)
    wrapped = nonce + aead_encrypt(kem_ss, nonce, cek, env_aad)
    env_sig = sig_sign(
        sender_sig_priv,
        env_aad + b"|" + kem_ct + wrapped,
        domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
    )
    return {
        "recipient_device_id": str(recipient_device_id),
        "kem_ciphertext": _b64(kem_ct),
        "wrapped_cek": _b64(wrapped),
        "sender_sig": _b64(env_sig),
    }


def _sign_message(
    *,
    channel_id: UUID,
    author_id: UUID,
    sender_device_id: UUID,
    sender_sig_priv: bytes,
    epoch: int,
    cek: bytes,
    plaintext: bytes = b"hello campfire",
) -> dict[str, Any]:
    msg_id = uuid4()
    enc = encrypt_message(
        cek=cek,
        channel_id=str(channel_id),
        obj_uuid=str(msg_id),
        author_id=str(author_id),
        epoch=epoch,
        plaintext=plaintext,
    )
    sig = sig_sign(
        sender_sig_priv,
        enc.aad + b"|" + enc.nonce + enc.ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return {
        "id": str(msg_id),
        "sender_device_id": str(sender_device_id),
        "epoch": epoch,
        "nonce": _b64(enc.nonce),
        "ciphertext": _b64(enc.ciphertext),
        "sender_sig": _b64(sig),
    }


# ---------------------------------------------------------------------------
# H1, H2, L1: sender_user_id on envelopes, device binding on epochs/envelopes
# ---------------------------------------------------------------------------


def test_h1_h2_l1_envelope_sender_user_id_and_epoch_creator_binding() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            owner = _register(client, "owner")
            admin = _register(client, "admin")
            member = _register(client, "member")
            _set_role(db, owner["user_id"], "owner")
            _set_role(db, admin["user_id"], "admin")

            ch_id = _create_public_channel(db, owner["device_id"], current_key_epoch=1)

            # H2: create_channel_epoch rejects sender_device_id != auth.device_id (403)
            spoof_epoch = client.post(
                f"/api/v1/channels/{ch_id}/epochs",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(admin["device_id"]),
                    "rotation_reason": "manual",
                },
            )
            assert spoof_epoch.status_code == 403

            # Owner legitimately creates epoch 2
            ep2 = client.post(
                f"/api/v1/channels/{ch_id}/epochs",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "rotation_reason": "manual",
                },
            )
            assert ep2.status_code == 201

            cek = os.urandom(32)
            # H2: upload_cek_envelopes rejects stale epoch 1 (409)
            stale_env = _sign_envelope(
                channel_id=ch_id,
                epoch=1,
                sender_device_id=owner["device_id"],
                sender_sig_priv=owner["sig_kp"].private_key,
                recipient_device_id=member["device_id"],
                recipient_kem_pub=member["kem_kp"].public_key,
                cek=cek,
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=owner["headers"],
                    json={
                        "epoch": 1,
                        "sender_device_id": str(owner["device_id"]),
                        "envelopes": [stale_env],
                    },
                ).status_code
                == 409
            )

            # H2: upload_cek_envelopes rejects future epoch 3 (409)
            future_env = _sign_envelope(
                channel_id=ch_id,
                epoch=3,
                sender_device_id=owner["device_id"],
                sender_sig_priv=owner["sig_kp"].private_key,
                recipient_device_id=member["device_id"],
                recipient_kem_pub=member["kem_kp"].public_key,
                cek=cek,
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=owner["headers"],
                    json={
                        "epoch": 3,
                        "sender_device_id": str(owner["device_id"]),
                        "envelopes": [future_env],
                    },
                ).status_code
                == 409
            )

            # L1: non-creator device (even admin!) cannot upload envelopes for owner's epoch (403)
            other_env = _sign_envelope(
                channel_id=ch_id,
                epoch=2,
                sender_device_id=admin["device_id"],
                sender_sig_priv=admin["sig_kp"].private_key,
                recipient_device_id=member["device_id"],
                recipient_kem_pub=member["kem_kp"].public_key,
                cek=cek,
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=admin["headers"],
                    json={
                        "epoch": 2,
                        "sender_device_id": str(admin["device_id"]),
                        "envelopes": [other_env],
                    },
                ).status_code
                == 403
            )

            # Owner uploads valid epoch 2 envelope; member fetches and sees sender_user_id (H1)
            good_env = _sign_envelope(
                channel_id=ch_id,
                epoch=2,
                sender_device_id=owner["device_id"],
                sender_sig_priv=owner["sig_kp"].private_key,
                recipient_device_id=member["device_id"],
                recipient_kem_pub=member["kem_kp"].public_key,
                cek=cek,
            )
            up = client.post(
                f"/api/v1/channels/{ch_id}/envelopes",
                headers=owner["headers"],
                json={
                    "epoch": 2,
                    "sender_device_id": str(owner["device_id"]),
                    "envelopes": [good_env],
                },
            )
            assert up.status_code == 201

            fetched = client.get(
                f"/api/v1/channels/{ch_id}/envelopes/me?epoch=2",
                headers=member["headers"],
            )
            assert fetched.status_code == 200
            items = fetched.json()
            assert len(items) == 1
            assert items[0]["sender_user_id"] == str(owner["user_id"])
            assert items[0]["sender_device_id"] == str(owner["device_id"])
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# H4: MFA fail-closed
# ---------------------------------------------------------------------------


def test_h4_mfa_fail_closed_across_login_recovery_and_admin_reset() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            staff = _register(client, "staffuser", password="staff-pw-12345")
            member = _register(client, "memberuser", password="member-pw-12345")
            _set_role(db, staff["user_id"], "admin")

            # Enable require_mfa_for_staff -> staff login succeeds with mfa_enrollment_required
            # and privileged admin/staff routes fail closed with 403 mfa_enrollment_required.
            with SyncSession(db.engine) as s:
                ss = s.get(ServerSettings, 1)
                assert ss is not None
                ss.require_mfa_for_staff = True
                s.commit()

            staff_login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "staffuser",
                    "auth_secret_b64": _b64(staff["pw_keys"].auth_secret),
                    "device_id": str(staff["device_id"]),
                },
            )
            assert staff_login.status_code == 200
            staff_body = staff_login.json()
            assert staff_body["mfa_enrollment_required"] is True
            staff_admin_resp = client.get(
                "/api/v1/admin/users",
                headers=_bearer(staff_body["access_token"]),
            )
            assert staff_admin_resp.status_code == 403
            assert staff_admin_resp.json()["detail"] == "mfa_enrollment_required"

            member_login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "memberuser",
                    "auth_secret_b64": _b64(member["pw_keys"].auth_secret),
                    "device_id": str(member["device_id"]),
                },
            )
            assert member_login.status_code == 200
            assert member_login.json()["mfa_enrollment_required"] is False

            # Enable mfa_enabled on member -> login, recovery/challenge, admin-reset fail 401
            # with {"detail": "mfa_required", "mfa_required": true} when no code is provided.
            raw_reset = "admin-reset-token-mfa-test-1234567890"
            with SyncSession(db.engine) as s:
                u = s.get(User, member["user_id"])
                assert u is not None
                u.mfa_enabled = True
                s.add(
                    PasswordResetToken(
                        id=uuid4(),
                        user_id=member["user_id"],
                        source="admin",
                        token_hash=hash_opaque_token(raw_reset),
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                    )
                )
                s.commit()

            mfa_login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "memberuser",
                    "auth_secret_b64": _b64(member["pw_keys"].auth_secret),
                    "device_id": str(member["device_id"]),
                },
            )
            assert mfa_login.status_code == 401
            assert mfa_login.json() == {"detail": "mfa_required", "mfa_required": True}

            mfa_rec = client.post(
                "/api/v1/auth/recovery/challenge",
                json={
                    "username": "memberuser",
                    "recovery_auth_secret_b64": _b64(member["rec_keys"].recovery_auth_secret),
                },
            )
            assert mfa_rec.status_code == 401
            assert mfa_rec.json() == {"detail": "mfa_required", "mfa_required": True}

            fresh_dev = _make_device_bundle()
            mfa_admin_reset = client.post(
                "/api/v1/auth/admin-reset",
                json={
                    "reset_token": raw_reset,
                    "auth_salt": _b64(os.urandom(16)),
                    "auth_secret_b64": _b64(os.urandom(32)),
                    "recovery_salt": _b64(os.urandom(16)),
                    "recovery_auth_secret_b64": _b64(os.urandom(32)),
                    "device_id": fresh_dev["device_id"],
                    "device_label_ciphertext": fresh_dev["device_label_ciphertext"],
                    "ik_sig_pub": fresh_dev["ik_sig_pub"],
                    "dk_kem_pub": fresh_dev["dk_kem_pub"],
                    "device_self_sig": fresh_dev["device_self_sig"],
                    "key_backup": {
                        "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                        "password_wrapped_vault": _b64(os.urandom(40)),
                        "recovery_wrapped_vault": _b64(os.urandom(40)),
                    },
                },
            )
            assert mfa_admin_reset.status_code == 401
            assert mfa_admin_reset.json() == {"detail": "mfa_required", "mfa_required": True}
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# H6: strict current epoch on messages + timed public-channel kick exclusions
# ---------------------------------------------------------------------------


def test_h6_stale_message_epoch_and_public_kick_exclusion_ttl() -> None:
    db = _SqliteTestDb()
    clock = _FakeClock()
    room_state = RoomStateManager(clock=clock)
    settings = Settings(
        secret_key="a" * 64,
        dev_mode=False,
        require_invite=False,
        livekit_public_url="wss://campfire.test/livekit",
        livekit_api_key="lkkey",
        livekit_api_secret="lksecret-campfire-test-32bytes-minimum",
        log_level="WARNING",
    )
    app = create_app(
        settings,
        session_factory=db.session_factory,
        livekit_service=_FakeLiveKit(),
        room_manifests=RoomManifestRegistry(),
        room_state=room_state,
        ws_hub=AppWsHub(),
    )
    app.state.rate_limiter = SlidingWindowRateLimiter()
    try:
        with TestClient(app) as client:
            owner = _register(client, "owner")
            alice = _register(client, "alice")
            _set_role(db, owner["user_id"], "owner")
            _set_role(db, alice["user_id"], "moderator")

            ch_id = _create_public_channel(db, owner["device_id"], current_key_epoch=1)
            # Advance to epoch 2
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/epochs",
                    headers=owner["headers"],
                    json={
                        "epoch": 2,
                        "sender_device_id": str(owner["device_id"]),
                        "rotation_reason": "manual",
                    },
                ).status_code
                == 201
            )

            cek = os.urandom(32)
            # Stale epoch 1 -> 409 Conflict
            stale_msg = _sign_message(
                channel_id=ch_id,
                author_id=owner["user_id"],
                sender_device_id=owner["device_id"],
                sender_sig_priv=owner["sig_kp"].private_key,
                epoch=1,
                cek=cek,
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/messages",
                    headers=owner["headers"],
                    json=stale_msg,
                ).status_code
                == 409
            )

            # Future epoch 3 -> 400 Bad Request
            future_msg = _sign_message(
                channel_id=ch_id,
                author_id=owner["user_id"],
                sender_device_id=owner["device_id"],
                sender_sig_priv=owner["sig_kp"].private_key,
                epoch=3,
                cek=cek,
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/messages",
                    headers=owner["headers"],
                    json=future_msg,
                ).status_code
                == 400
            )

            # Non-ban kick of Alice from public channel
            kick = client.post(
                f"/api/v1/channels/{ch_id}/moderation/kick",
                headers=owner["headers"],
                json={"target_user_id": str(alice["user_id"]), "ban": False},
            )
            assert kick.status_code == 200
            assert room_state.is_kicked_excluded(ch_id, alice["user_id"]) is True

            # Owner fetching channel keys does NOT receive excluded Alice's keys
            owner_keys = client.get(f"/api/v1/channels/{ch_id}/keys", headers=owner["headers"])
            assert owner_keys.status_code == 200
            assert {k["user_id"] for k in owner_keys.json()} == {str(owner["user_id"])}

            # Alice re-logs in (kick revoked session, not account)
            alice_login = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["pw_keys"].auth_secret),
                    "device_id": str(alice["device_id"]),
                },
            )
            assert alice_login.status_code == 200
            alice_headers = _bearer(alice_login.json()["access_token"])

            # All 4 channel actions blocked with 403 during exclusion TTL
            assert (
                client.post(f"/api/v1/channels/{ch_id}/join", headers=alice_headers).status_code
                == 403
            )
            assert (
                client.get(f"/api/v1/channels/{ch_id}/keys", headers=alice_headers).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=alice_headers,
                    json={
                        "epoch": 2,
                        "sender_device_id": str(alice["device_id"]),
                        "envelopes": [
                            _sign_envelope(
                                channel_id=ch_id,
                                epoch=2,
                                sender_device_id=alice["device_id"],
                                sender_sig_priv=alice["sig_kp"].private_key,
                                recipient_device_id=owner["device_id"],
                                recipient_kem_pub=owner["kem_kp"].public_key,
                                cek=cek,
                            )
                        ],
                    },
                ).status_code
                == 403
            )
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/messages",
                    headers=alice_headers,
                    json=_sign_message(
                        channel_id=ch_id,
                        author_id=alice["user_id"],
                        sender_device_id=alice["device_id"],
                        sender_sig_priv=alice["sig_kp"].private_key,
                        epoch=2,
                        cek=cek,
                    ),
                ).status_code
                == 403
            )

            # Advance clock past 900s default TTL -> access restored
            clock.advance(901.0)
            assert room_state.is_kicked_excluded(ch_id, alice["user_id"]) is False
            assert (
                client.post(f"/api/v1/channels/{ch_id}/join", headers=alice_headers).status_code
                == 200
            )
            assert (
                client.get(f"/api/v1/channels/{ch_id}/keys", headers=alice_headers).status_code
                == 200
            )
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# M4: Recovery reset v2 signature binds vault hash and canonical KDF JSON
# ---------------------------------------------------------------------------


def test_m4_recovery_reset_v2_canonical_format_and_rejection_of_v1_or_tamper() -> None:
    vault_bytes = b"wrapped-vault-bytes-for-v2"
    expected_hash = hashlib.sha384(vault_bytes).hexdigest()
    msg_v2 = build_recovery_reset_message_v2(
        "cid",
        "nonce==",
        "salt==",
        "secret==",
        vault_bytes,
        {"alg": "argon2id", "time_cost": 3, "memory_kib": 65536, "parallelism": 4},
    )
    assert msg_v2 == (
        f"cid|nonce==|salt==|secret==|{expected_hash}|"
        '{"memory_kib":65536,"parallelism":4,"time_cost":3}'
    ).encode()

    with pytest.raises(ValueError):
        build_recovery_reset_message_v2(
            "cid", "n", "s", "k", b"", {"memory_kib": 65536, "parallelism": 4, "time_cost": 3}
        )
    with pytest.raises(ValueError):
        build_recovery_reset_message_v2(
            "cid",
            "n",
            "s",
            "k",
            vault_bytes,
            {"memory_kib": True, "parallelism": 4, "time_cost": 3},
        )

    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            carol = _register(client, "carol")
            ch = client.post(
                "/api/v1/auth/recovery/challenge",
                json={
                    "username": "carol",
                    "recovery_auth_secret_b64": _b64(carol["rec_keys"].recovery_auth_secret),
                },
            )
            assert ch.status_code == 200
            cd = ch.json()

            new_salt = os.urandom(16)
            new_pw = derive_password_keys(b"carol-new-pw-v2", new_salt)
            nonce = os.urandom(12)
            new_vault = nonce + aead_encrypt(new_pw.vault_key, nonce, carol["vault"], b"")

            # v1 signature MUST be rejected with 401
            v1_msg = build_recovery_reset_message(
                cd["challenge_id"],
                cd["challenge_nonce_b64"],
                _b64(new_salt),
                _b64(new_pw.auth_secret),
            )
            v1_sig = sig_sign(
                carol["sig_kp"].private_key, v1_msg, domain_prefix=RECOVERY_RESET_SIG_DOMAIN
            )
            assert (
                client.post(
                    "/api/v1/auth/recovery/complete",
                    json={
                        "challenge_id": cd["challenge_id"],
                        "device_id": str(carol["device_id"]),
                        "new_auth_salt_b64": _b64(new_salt),
                        "new_auth_secret_b64": _b64(new_pw.auth_secret),
                        "new_password_wrapped_vault": _b64(new_vault),
                        "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                        "signature_b64": _b64(v1_sig),
                    },
                ).status_code
                == 401
            )

            # Valid v2 signature with tampered vault blob -> 401
            v2_msg = build_recovery_reset_message_v2(
                cd["challenge_id"],
                cd["challenge_nonce_b64"],
                _b64(new_salt),
                _b64(new_pw.auth_secret),
                new_vault,
                dict(DEFAULT_KDF_PARAMS),
            )
            v2_sig = sig_sign(
                carol["sig_kp"].private_key, v2_msg, domain_prefix=RECOVERY_RESET_SIG_DOMAIN_V2
            )
            tampered_vault = bytearray(new_vault)
            tampered_vault[-1] ^= 0xFF
            assert (
                client.post(
                    "/api/v1/auth/recovery/complete",
                    json={
                        "challenge_id": cd["challenge_id"],
                        "device_id": str(carol["device_id"]),
                        "new_auth_salt_b64": _b64(new_salt),
                        "new_auth_secret_b64": _b64(new_pw.auth_secret),
                        "new_password_wrapped_vault": _b64(bytes(tampered_vault)),
                        "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                        "signature_b64": _b64(v2_sig),
                    },
                ).status_code
                == 401
            )

            # Valid v2 signature with tampered kdf_params_json -> 401
            tampered_kdf = dict(DEFAULT_KDF_PARAMS)
            tampered_kdf["time_cost"] = 4
            assert (
                client.post(
                    "/api/v1/auth/recovery/complete",
                    json={
                        "challenge_id": cd["challenge_id"],
                        "device_id": str(carol["device_id"]),
                        "new_auth_salt_b64": _b64(new_salt),
                        "new_auth_secret_b64": _b64(new_pw.auth_secret),
                        "new_password_wrapped_vault": _b64(new_vault),
                        "kdf_params_json": tampered_kdf,
                        "signature_b64": _b64(v2_sig),
                    },
                ).status_code
                == 401
            )

            # Exact untampered v2 request succeeds
            ok = client.post(
                "/api/v1/auth/recovery/complete",
                json={
                    "challenge_id": cd["challenge_id"],
                    "device_id": str(carol["device_id"]),
                    "new_auth_salt_b64": _b64(new_salt),
                    "new_auth_secret_b64": _b64(new_pw.auth_secret),
                    "new_password_wrapped_vault": _b64(new_vault),
                    "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                    "signature_b64": _b64(v2_sig),
                },
            )
            assert ok.status_code == 200
            assert ok.json()["vault_version"] == 2
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# M7: Hashed invites API + Alembic migration 0002 roundtrip
# ---------------------------------------------------------------------------


def test_m7_hashed_invites_api_and_migration_0002_roundtrip() -> None:
    db, _settings, app = _build_env(require_invite=True)
    try:
        raw_owner_code = "owner-bootstrap-code-secret"
        with SyncSession(db.engine) as s:
            s.add(
                Invite(
                    id=uuid4(),
                    code_hash=hash_invite_code(raw_owner_code),
                    code_prefix=invite_code_prefix(raw_owner_code),
                    grants_role="owner",
                    max_uses=1,
                    use_count=0,
                )
            )
            s.commit()

        with TestClient(app) as client:
            owner = _register(client, "owner", invite_code=raw_owner_code)

            created = client.post(
                "/api/v1/invites",
                headers=owner["headers"],
                json={"grants_role": "member", "max_uses": 2, "expires_in_hours": 24},
            )
            assert created.status_code == 201
            body = created.json()
            assert "id" in body and UUID(body["id"])
            raw_code = body["code"]
            assert body["code_prefix"] == f"{raw_code[:8]}..."

            # DB stores only SHA-384 hash and prefix, never plaintext code
            with SyncSession(db.engine) as s:
                row = s.get(Invite, UUID(body["id"]))
                assert row is not None
                assert row.code_hash == hash_invite_code(raw_code)
                assert row.code_hash != raw_code
                assert row.code_prefix == body["code_prefix"]

            # GET /invites never exposes plaintext code
            listed = client.get("/api/v1/invites", headers=owner["headers"])
            assert listed.status_code == 200
            for item in listed.json():
                assert "code" not in item
                assert "code_prefix" in item
                assert "id" in item

            # DELETE by UUID revokes invite and prevents registration
            deleted = client.delete(
                f"/api/v1/invites/{body['id']}",
                headers=owner["headers"],
            )
            assert deleted.status_code == 204
            bad_reg, _ = _make_reg_payload(username="lateuser", invite_code=raw_code)
            assert client.post("/api/v1/auth/register", json=bad_reg).status_code == 403
    finally:
        db.dispose()

    # Verify Alembic migration 0002 online upgrade/downgrade on SQLite
    repo_root = Path(__file__).resolve().parent.parent
    spec = importlib.util.spec_from_file_location(
        "m0002", repo_root / "alembic/versions/0002_phase1_security_hardening.py"
    )
    assert spec is not None and spec.loader is not None
    m0002 = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(m0002)

    with tempfile.TemporaryDirectory() as td:
        engine = create_engine(f"sqlite:///{td}/mig.db")
        try:
            with engine.begin() as conn:
                conn.execute(text("CREATE TABLE users (id CHAR(32) PRIMARY KEY)"))
                conn.execute(
                    text(
                        """
                        CREATE TABLE invites (
                            code VARCHAR(128) NOT NULL,
                            created_by CHAR(32),
                            grants_role VARCHAR(16) NOT NULL DEFAULT 'member',
                            expires_at DATETIME,
                            max_uses INTEGER,
                            use_count INTEGER NOT NULL DEFAULT 0,
                            revoked BOOLEAN NOT NULL DEFAULT 0,
                            created_at DATETIME NOT NULL,
                            CONSTRAINT pk_invites PRIMARY KEY (code),
                            CONSTRAINT ck_invites_grants_role_valid
                                CHECK (grants_role IN ('owner','admin','moderator','member')),
                            CONSTRAINT ck_invites_use_count_non_negative CHECK (use_count >= 0),
                            CONSTRAINT ck_invites_max_uses_positive
                                CHECK (max_uses IS NULL OR max_uses >= 1),
                            CONSTRAINT fk_invites_created_by_users
                                FOREIGN KEY (created_by) REFERENCES users(id) ON DELETE SET NULL
                        )
                        """
                    )
                )
                legacy_code = "legacy-plain-invite-987654"
                conn.execute(
                    text(
                        "INSERT INTO invites (code, grants_role, use_count, revoked, created_at) "
                        "VALUES (:c, 'admin', 1, 0, '2026-01-01T00:00:00')"
                    ),
                    {"c": legacy_code},
                )
                ctx = MigrationContext.configure(conn, opts={"target_metadata": None})
                m0002.op = Operations(ctx)
                m0002.upgrade()
                cols = {c["name"] for c in inspect(conn).get_columns("invites")}
                assert "code" not in cols
                assert {"id", "code_hash", "code_prefix"}.issubset(cols)
                row = conn.execute(
                    text("SELECT code_hash, code_prefix, grants_role FROM invites")
                ).fetchone()
                assert row is not None
                assert row[0] == hash_invite_code(legacy_code)
                assert row[1] == invite_code_prefix(legacy_code)
                assert row[2] == "admin"

                m0002.downgrade()
                cols_down = {c["name"] for c in inspect(conn).get_columns("invites")}
                assert "code" in cols_down
                assert "code_hash" not in cols_down
                assert inspect(conn).get_pk_constraint("invites")["constrained_columns"] == ["code"]
        finally:
            engine.dispose()


# ---------------------------------------------------------------------------
# M8: Device cap (32), route rate limits, WS conn cap (8) & control rate limit
# ---------------------------------------------------------------------------


def test_m8_device_cap_and_rate_limits() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register(client, "alice")
            # Seed 31 more active devices directly (total = 32)
            with SyncSession(db.engine) as s:
                base_dev = s.execute(
                    select(UserIdentityKey).where(UserIdentityKey.user_id == alice["user_id"])
                ).scalar_one()
                for _ in range(31):
                    s.add(
                        UserIdentityKey(
                            id=uuid4(),
                            user_id=alice["user_id"],
                            device_id=uuid4(),
                            device_label_ciphertext=base_dev.device_label_ciphertext,
                            ik_sig_pub=base_dev.ik_sig_pub,
                            dk_kem_pub=base_dev.dk_kem_pub,
                            device_self_sig=base_dev.device_self_sig,
                            fingerprint_sha384=base_dev.fingerprint_sha384,
                        )
                    )
                s.commit()

            # 33rd device rejected with 409 Conflict
            extra_dev = _make_device_bundle()
            r_cap = client.post(
                "/api/v1/keys/devices",
                headers=alice["headers"],
                json={
                    "device_id": extra_dev["device_id"],
                    "device_label_ciphertext": extra_dev["device_label_ciphertext"],
                    "ik_sig_pub": extra_dev["ik_sig_pub"],
                    "dk_kem_pub": extra_dev["dk_kem_pub"],
                    "device_self_sig": extra_dev["device_self_sig"],
                },
            )
            assert r_cap.status_code == 409

            # Rate limit on register_device: 10/min -> 11th returns 429
            app.state.rate_limiter = SlidingWindowRateLimiter()
            for _ in range(10):
                # Use duplicate device_id to avoid hitting cap first
                r = client.post(
                    "/api/v1/keys/devices",
                    headers=alice["headers"],
                    json={
                        "device_id": str(alice["device_id"]),
                        "device_label_ciphertext": extra_dev["device_label_ciphertext"],
                        "ik_sig_pub": extra_dev["ik_sig_pub"],
                        "dk_kem_pub": extra_dev["dk_kem_pub"],
                        "device_self_sig": extra_dev["device_self_sig"],
                    },
                )
                assert r.status_code == 409
            r_rl = client.post(
                "/api/v1/keys/devices",
                headers=alice["headers"],
                json={
                    "device_id": str(alice["device_id"]),
                    "device_label_ciphertext": extra_dev["device_label_ciphertext"],
                    "ik_sig_pub": extra_dev["ik_sig_pub"],
                    "dk_kem_pub": extra_dev["dk_kem_pub"],
                    "device_self_sig": extra_dev["device_self_sig"],
                },
            )
            assert r_rl.status_code == 429

            # Rate limit on join_channel: 30/min -> 31st returns 429
            _set_role(db, alice["user_id"], "owner")
            app.state.auth_cache.clear()
            ch_id = _create_public_channel(db, alice["device_id"])
            app.state.rate_limiter = SlidingWindowRateLimiter()
            for _ in range(30):
                assert (
                    client.post(
                        f"/api/v1/channels/{ch_id}/join", headers=alice["headers"]
                    ).status_code
                    == 200
                )
            assert (
                client.post(f"/api/v1/channels/{ch_id}/join", headers=alice["headers"]).status_code
                == 429
            )

            # Rate limit on upload_cek_envelopes: 120/min -> 121st returns 429
            app.state.rate_limiter = SlidingWindowRateLimiter()
            dummy_env = {
                "epoch": 1,
                "sender_device_id": str(alice["device_id"]),
                "envelopes": [
                    {
                        "recipient_device_id": str(alice["device_id"]),
                        "kem_ciphertext": _b64(b"\x00" * 10),
                        "wrapped_cek": _b64(b"\x00" * 40),
                        "sender_sig": _b64(b"\x00" * 10),
                    }
                ],
            }
            for _ in range(120):
                r_up = client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=alice["headers"],
                    json=dummy_env,
                )
                assert r_up.status_code == 422
            assert (
                client.post(
                    f"/api/v1/channels/{ch_id}/envelopes",
                    headers=alice["headers"],
                    json=dummy_env,
                ).status_code
                == 429
            )
    finally:
        db.dispose()


def test_m8_ws_connection_cap_and_control_rate_limit() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            bob = _register(client, "bob")

            # Open 8 concurrent WS connections -> all succeed; 9th closed with 4429
            sockets = []
            try:
                for _ in range(8):
                    ws = client.websocket_connect("/api/v1/ws")
                    ws.__enter__()
                    ws.send_json({"type": "auth", "token": bob["access_token"]})
                    assert ws.receive_json()["type"] == "auth_ok"
                    sockets.append(ws)

                with client.websocket_connect("/api/v1/ws") as ws9:
                    ws9.send_json({"type": "auth", "token": bob["access_token"]})
                    with pytest.raises(WebSocketDisconnect) as exc_info:
                        ws9.receive_json()
                    assert exc_info.value.code == 4429
            finally:
                for ws in sockets:
                    ws.__exit__(None, None, None)

            # Control frame rate limit: 30/min on ping/presence -> 31st gets error frame
            app.state.rate_limiter = SlidingWindowRateLimiter()
            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": bob["access_token"]})
                assert ws.receive_json()["type"] == "auth_ok"
                # Server emits presence_update when first connection comes online.
                assert ws.receive_json()["type"] == "presence_update"
                for _ in range(30):
                    ws.send_json({"type": "ping"})
                    assert ws.receive_json()["type"] == "pong"
                ws.send_json({"type": "ping"})
                err = ws.receive_json()
                assert err["type"] == "error"
                assert err["code"] == "rate_limited"
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# M10 + L6: docker-compose network isolation & log redaction
# ---------------------------------------------------------------------------


def test_m10_docker_compose_network_isolation() -> None:
    repo_root = Path(__file__).resolve().parent.parent
    compose = (repo_root / "docker-compose.yml").read_text(encoding="utf-8")
    assert "edge_net:" in compose
    assert "internal_db_net:" in compose
    assert "internal: true" in compose
    assert "campfire_net" not in compose

    # Parse top-level service sections (anchored to exact 2-space YAML indent)
    services_section = compose.split("\nnetworks:\n", 1)[0]
    caddy_block = services_section.split("\n  caddy:\n", 1)[1].split("\n  postgres:\n", 1)[0]
    pg_block = services_section.split("\n  postgres:\n", 1)[1].split("\n  api:\n", 1)[0]
    api_block = services_section.split("\n  api:\n", 1)[1].split("\n  livekit:\n", 1)[0]
    lk_block = services_section.split("\n  livekit:\n", 1)[1].split("\n  companion:\n", 1)[0]
    redis_block = services_section.split("\n  redis:\n", 1)[1]

    assert "edge_net:" in caddy_block and "172.28.0.10" in caddy_block
    assert "internal_db_net" not in caddy_block
    assert "internal_db_net" in pg_block and "edge_net" not in pg_block
    assert "edge_net" in api_block and "internal_db_net" in api_block
    assert "edge_net" in lk_block and "internal_db_net" not in lk_block
    assert "internal_db_net" in redis_block and "edge_net" not in redis_block


def test_l6_logging_scrubs_jwt_auth_query_and_totp_invite_keys() -> None:
    line = "GET /api/v1/ws?jwt=abc123&auth=xyz789&author=alice&token=t1 HTTP/1.1"
    scrubbed = scrub_text(line)
    assert "abc123" not in scrubbed
    assert "xyz789" not in scrubbed
    assert "t1" not in scrubbed
    assert "author=alice" in scrubbed
    assert f"jwt={REDACTED}" in scrubbed
    assert f"auth={REDACTED}" in scrubbed

    redacted = redact_mapping(
        {
            "totp_code": "123456",
            "invite_code": "secret-inv",
            "normal": json.dumps({"ok": True}),
        }
    )
    assert redacted["totp_code"] == REDACTED
    assert redacted["invite_code"] == REDACTED
    assert redacted["normal"] == '{"ok": true}'

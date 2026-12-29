"""Phase 18 tests: Enumeration-safe recovery salt lookup (POST /api/v1/auth/recovery/params)."""

from __future__ import annotations

import base64
import os
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import select

from campfire_server.db import User
from campfire_server.pqc import (
    ARGON2_SALT_LEN,
    RECOVERY_RESET_SIG_DOMAIN_V2,
    aead_decrypt,
    aead_encrypt,
    build_recovery_reset_message_v2,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from tests.test_phase2_mfa_and_reset import _build_env


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _register_user(client: TestClient, username: str, password: str, recovery_phrase: str):
    auth_salt = os.urandom(ARGON2_SALT_LEN)
    recovery_salt = os.urandom(ARGON2_SALT_LEN)
    pw_keys = derive_password_keys(password.encode("utf-8"), auth_salt)
    rec_keys = derive_recovery_keys(recovery_phrase.encode("utf-8"), recovery_salt)
    device_id = uuid4()
    ik = sig_keygen()
    dk = kem_keygen()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    pw_nonce = os.urandom(12)
    rec_nonce = os.urandom(12)
    vault_bytes = b'{"device":"laptop"}'
    pw_wrapped = pw_nonce + aead_encrypt(pw_keys.vault_key, pw_nonce, vault_bytes)
    rec_wrapped = rec_nonce + aead_encrypt(rec_keys.recovery_vault_key, rec_nonce, vault_bytes)
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": username.capitalize(),
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(recovery_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(os.urandom(36)),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                "password_wrapped_vault": _b64(pw_wrapped),
                "recovery_wrapped_vault": _b64(rec_wrapped),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    return {
        "auth_salt": auth_salt,
        "recovery_salt": recovery_salt,
        "device_id": device_id,
        "ik": ik,
        "vault_bytes": vault_bytes,
    }


def test_recovery_params_enumeration_safe_and_distinct() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            meta = _register_user(client, "alice", "InitialPass!1234", "word1 word2 word3")

            # Active local user receives exact registered recovery salt & KDF params.
            r_real = client.post("/api/v1/auth/recovery/params", json={"username": "  Alice  "})
            assert r_real.status_code == 200
            real_body = r_real.json()
            assert set(real_body.keys()) == {"recovery_salt", "kdf_params_json"}
            assert base64.b64decode(real_body["recovery_salt"]) == meta["recovery_salt"]
            assert real_body["kdf_params_json"] == DEFAULT_KDF_PARAMS

            # Unknown user returns identical HTTP 200 schema with deterministic 16-byte salt.
            r_unk1 = client.post("/api/v1/auth/recovery/params", json={"username": "nobody-here"})
            r_unk2 = client.post("/api/v1/auth/recovery/params", json={"username": "NOBODY-HERE"})
            assert r_unk1.status_code == 200
            assert r_unk2.status_code == 200
            assert r_unk1.json() == r_unk2.json()
            assert set(r_unk1.json().keys()) == {"recovery_salt", "kdf_params_json"}
            dummy_rec_salt = base64.b64decode(r_unk1.json()["recovery_salt"])
            assert len(dummy_rec_salt) == ARGON2_SALT_LEN
            assert r_unk1.json()["kdf_params_json"] == DEFAULT_KDF_PARAMS

            # Recovery dummy salt MUST be domain-separated from login-challenge dummy auth salt.
            r_login = client.post("/api/v1/auth/login-challenge", json={"username": "nobody-here"})
            assert r_login.status_code == 200
            dummy_auth_salt = base64.b64decode(r_login.json()["auth_salt"])
            assert dummy_rec_salt != dummy_auth_salt

            # Extra fields are rejected strictly (`extra="forbid"`).
            r_extra = client.post(
                "/api/v1/auth/recovery/params",
                json={"username": "alice", "unexpected": True},
            )
            assert r_extra.status_code == 422

            # Inactive/disabled and remote users also receive deterministic dummy salt.
            _register_user(client, "bob_disabled", "PassBob!123456", "bob words")
            _register_user(client, "eve_remote", "PassEve!123456", "eve words")
            with db.sync_session() as s:
                bob = s.execute(select(User).where(User.username == "bob_disabled")).scalar_one()
                bob_real_salt = bob.recovery_salt
                bob.status = "pending_claim"
                eve = s.execute(select(User).where(User.username == "eve_remote")).scalar_one()
                eve_real_salt = eve.recovery_salt
                eve.is_remote = True
                s.commit()

            r_bob = client.post("/api/v1/auth/recovery/params", json={"username": "bob_disabled"})
            assert r_bob.status_code == 200
            assert base64.b64decode(r_bob.json()["recovery_salt"]) != bob_real_salt
            assert len(base64.b64decode(r_bob.json()["recovery_salt"])) == ARGON2_SALT_LEN

            r_eve = client.post("/api/v1/auth/recovery/params", json={"username": "eve_remote"})
            assert r_eve.status_code == 200
            assert base64.b64decode(r_eve.json()["recovery_salt"]) != eve_real_salt
            assert len(base64.b64decode(r_eve.json()["recovery_salt"])) == ARGON2_SALT_LEN

            # Legacy all-zero recovery_salt, banned, and bot users return dummy non-zero salt.
            _register_user(client, "dave_zero", "PassDave!123456", "dave words")
            _register_user(client, "mallory_ban", "PassMal!123456", "mal words")
            with db.sync_session() as s:
                dave = s.execute(select(User).where(User.username == "dave_zero")).scalar_one()
                dave.recovery_salt = b"\x00" * ARGON2_SALT_LEN
                mal = s.execute(select(User).where(User.username == "mallory_ban")).scalar_one()
                mal_real_salt = mal.recovery_salt
                mal.is_banned = True
                s.commit()

            r_dave = client.post("/api/v1/auth/recovery/params", json={"username": "dave_zero"})
            assert r_dave.status_code == 200
            dave_salt = base64.b64decode(r_dave.json()["recovery_salt"])
            assert dave_salt != b"\x00" * ARGON2_SALT_LEN
            assert len(dave_salt) == ARGON2_SALT_LEN

            r_mal = client.post("/api/v1/auth/recovery/params", json={"username": "mallory_ban"})
            assert r_mal.status_code == 200
            assert base64.b64decode(r_mal.json()["recovery_salt"]) != mal_real_salt
    finally:
        db.dispose()


def test_recovery_params_full_zero_salt_recovery_flow() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            phrase = (
                "abandon ability able about above absent absorb abstract "
                "absurd abuse access accident"
            )
            meta = _register_user(client, "carol_zs", "OldPassword!123", phrase)

            # Client knows ONLY username + mnemonic — fetches recovery salt dynamically.
            params_resp = client.post("/api/v1/auth/recovery/params", json={"username": "carol_zs"})
            assert params_resp.status_code == 200
            fetched_salt = base64.b64decode(params_resp.json()["recovery_salt"])
            kdf = params_resp.json()["kdf_params_json"]

            rec_keys = derive_recovery_keys(
                phrase.encode("utf-8"),
                fetched_salt,
                memory_kib=int(kdf["memory_kib"]),
                time_cost=int(kdf["time_cost"]),
                parallelism=int(kdf["parallelism"]),
            )
            ch_resp = client.post(
                "/api/v1/auth/recovery/challenge",
                json={
                    "username": "carol_zs",
                    "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
                },
            )
            assert ch_resp.status_code == 200
            ch = ch_resp.json()

            # Unwrap vault using derived recovery key.
            wrapped = base64.b64decode(ch["recovery_wrapped_vault"])
            vault_plain = aead_decrypt(rec_keys.recovery_vault_key, wrapped[:12], wrapped[12:])
            assert vault_plain == meta["vault_bytes"]

            # Complete password rotation.
            new_salt = os.urandom(ARGON2_SALT_LEN)
            new_pw_keys = derive_password_keys(b"NewPassword!9876", new_salt)
            new_nonce = os.urandom(12)
            new_wrapped = new_nonce + aead_encrypt(new_pw_keys.vault_key, new_nonce, vault_plain)
            msg = build_recovery_reset_message_v2(
                ch["challenge_id"],
                ch["challenge_nonce_b64"],
                _b64(new_salt),
                _b64(new_pw_keys.auth_secret),
                new_wrapped,
                dict(DEFAULT_KDF_PARAMS),
            )
            sig = sig_sign(meta["ik"].private_key, msg, domain_prefix=RECOVERY_RESET_SIG_DOMAIN_V2)

            done_resp = client.post(
                "/api/v1/auth/recovery/complete",
                json={
                    "challenge_id": ch["challenge_id"],
                    "device_id": str(meta["device_id"]),
                    "new_auth_salt_b64": _b64(new_salt),
                    "new_auth_secret_b64": _b64(new_pw_keys.auth_secret),
                    "new_password_wrapped_vault": _b64(new_wrapped),
                    "kdf_params_json": dict(DEFAULT_KDF_PARAMS),
                    "signature_b64": _b64(sig),
                },
            )
            assert done_resp.status_code == 200
            assert done_resp.json()["vault_version"] == 2

            # Verify login succeeds with new password.
            login_resp = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "carol_zs",
                    "auth_secret_b64": _b64(new_pw_keys.auth_secret),
                    "device_id": str(meta["device_id"]),
                },
            )
            assert login_resp.status_code == 200
            assert "access_token" in login_resp.json()
    finally:
        db.dispose()


def test_recovery_params_rate_limit() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            for i in range(30):
                r = client.post("/api/v1/auth/recovery/params", json={"username": f"user_{i}"})
                assert r.status_code == 200
            r_limited = client.post("/api/v1/auth/recovery/params", json={"username": "user_31"})
            assert r_limited.status_code == 429
    finally:
        db.dispose()

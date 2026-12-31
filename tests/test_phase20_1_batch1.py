"""Phase 20.1 Batch 1 regression tests: distributed rate limits, login & WS hardening."""

from __future__ import annotations

import asyncio
import base64
import os
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient
from sqlalchemy import select

from campfire_server.db import User
from campfire_server.pqc import (
    ARGON2_SALT_LEN,
    aead_encrypt,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.routers import auth as auth_router
from campfire_server.scale import PostgresRateLimiter
from campfire_server.security.rate_limit import (
    SlidingWindowRateLimiter,
    acheck_not_limited,
    acheck_rate_limit,
    arecord_rate_limit_hit,
    is_security_bucket,
)
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from tests.test_phase2_mfa_and_reset import _build_env
from tests.test_phase16_scale_pq_and_workers import _make_sqlite_async_factory


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _register_user(client: TestClient, username: str, password: str) -> dict[str, object]:
    auth_salt = os.urandom(ARGON2_SALT_LEN)
    recovery_salt = os.urandom(ARGON2_SALT_LEN)
    pw_keys = derive_password_keys(password.encode("utf-8"), auth_salt)
    rec_keys = derive_recovery_keys(f"rec-{username}".encode(), recovery_salt)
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
    vault_bytes = b'{"device":"test"}'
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
        "username": username,
        "auth_salt": auth_salt,
        "auth_secret": pw_keys.auth_secret,
        "device_id": device_id,
    }


def _fake_conn(state: SimpleNamespace, host: str = "198.51.100.10") -> SimpleNamespace:
    return SimpleNamespace(
        app=SimpleNamespace(state=state),
        client=SimpleNamespace(host=host),
    )


async def test_distributed_rate_limiter_enforces_security_buckets_and_isolates_s2s_churn(
    tmp_path: Path,
) -> None:
    assert is_security_bucket("auth_login") is True
    assert is_security_bucket("auth_register") is True
    assert is_security_bucket("auth_mfa_verify_user") is True
    assert is_security_bucket("ws_auth_connect") is True
    assert is_security_bucket("ws_auth_failed") is True
    assert is_security_bucket("federation_s2s") is False

    eng, _sf, af = _make_sqlite_async_factory(tmp_path, "rl_dist.db")
    try:
        dist = PostgresRateLimiter(af)
        local = SlidingWindowRateLimiter(max_keys=64)
        state = SimpleNamespace(rate_limiter=local, distributed_rate_limiter=dist)

        # Auth and ws_auth security buckets MUST route through distributed backend across IPs.
        r1 = _fake_conn(state, "198.51.100.1")
        r2 = _fake_conn(state, "198.51.100.2")
        await acheck_rate_limit(
            r1, "auth_login", limit=2, window_seconds=60, extra_key="alice", include_ip=False
        )  # type: ignore[arg-type]
        await acheck_rate_limit(
            r2, "auth_login", limit=2, window_seconds=60, extra_key="alice", include_ip=False
        )  # type: ignore[arg-type]
        with pytest.raises(HTTPException) as exc_auth:
            await acheck_rate_limit(
                r2, "auth_login", limit=2, window_seconds=60, extra_key="alice", include_ip=False
            )  # type: ignore[arg-type]
        assert exc_auth.value.status_code == 429

        await acheck_rate_limit(r1, "ws_auth_connect", limit=1, window_seconds=60)  # type: ignore[arg-type]
        with pytest.raises(HTTPException) as exc_ws:
            await acheck_rate_limit(r1, "ws_auth_connect", limit=1, window_seconds=60)  # type: ignore[arg-type]
        assert exc_ws.value.status_code == 429

        # acheck_not_limited must NOT consume quota until arecord_rate_limit_hit is called.
        await acheck_not_limited(
            r1,
            "auth_login_user_failed",
            limit=1,
            window_seconds=60,
            extra_key="bob",
            include_ip=False,
        )  # type: ignore[arg-type]
        await acheck_not_limited(
            r1,
            "auth_login_user_failed",
            limit=1,
            window_seconds=60,
            extra_key="bob",
            include_ip=False,
        )  # type: ignore[arg-type]
        await arecord_rate_limit_hit(
            r1,
            "auth_login_user_failed",
            window_seconds=60,
            extra_key="bob",
            include_ip=False,
        )  # type: ignore[arg-type]
        with pytest.raises(HTTPException) as exc_nl:
            await acheck_not_limited(
                r2,
                "auth_login_user_failed",
                limit=1,
                window_seconds=60,
                extra_key="bob",
                include_ip=False,
            )  # type: ignore[arg-type]
        assert exc_nl.value.status_code == 429

        # Local fallback isolates auth_* buckets from heavy general/S2S key churn.
        local_only_state = SimpleNamespace(
            rate_limiter=SlidingWindowRateLimiter(max_keys=128),
            distributed_rate_limiter=None,
        )
        req_local = _fake_conn(local_only_state, "203.0.113.5")
        await acheck_rate_limit(
            req_local, "auth_login", limit=1, window_seconds=60, extra_key="carol"
        )  # type: ignore[arg-type]
        for i in range(400):
            await acheck_rate_limit(
                _fake_conn(local_only_state, f"192.0.2.{i % 250}"),
                "federation_s2s_origin",
                limit=5,
                window_seconds=60,
                extra_key=f"spam-{i}.example",
                include_ip=False,
            )  # type: ignore[arg-type]
        with pytest.raises(HTTPException) as exc_iso:
            await acheck_rate_limit(
                req_local, "auth_login", limit=1, window_seconds=60, extra_key="carol"
            )  # type: ignore[arg-type]
        assert exc_iso.value.status_code == 429
    finally:
        eng.dispose()


def test_login_failed_only_global_throttle_and_argon2_concurrency_cap() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            alice = _register_user(client, "alice", "StrongPass!123")
            bob = _register_user(client, "bob", "StrongPass!456")

            # 25 consecutive SUCCESSFUL logins (with per-IP limiter reset between bursts)
            # must NEVER trip auth_login_user_failed.
            for i in range(25):
                if i % 10 == 0:
                    app.state.rate_limiter = SlidingWindowRateLimiter()
                    app.state.security_rate_limiter = SlidingWindowRateLimiter()
                r_ok = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": "alice",
                        "auth_secret_b64": _b64(alice["auth_secret"]),  # type: ignore[arg-type]
                        "device_id": str(alice["device_id"]),
                    },
                )
                assert r_ok.status_code == 200, r_ok.text

            # 20 FAILED logins across distinct IPs trip 429 on attempt 21 for both
            # existing and unknown usernames.
            app.state.rate_limiter = SlidingWindowRateLimiter()
            app.state.security_rate_limiter = SlidingWindowRateLimiter()
            for target_user in ("alice", "nobody_spray"):
                for i in range(20):
                    req_ip = _fake_conn(app.state, f"198.51.100.{i + 1}")
                    asyncio.run(
                        arecord_rate_limit_hit(
                            req_ip,
                            "auth_login_user_failed",
                            window_seconds=300,
                            extra_key=target_user,
                            include_ip=False,
                        )
                    )
                r_blocked = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": target_user,
                        "auth_secret_b64": _b64(os.urandom(32)),
                        "device_id": str(uuid4()),
                    },
                )
                assert r_blocked.status_code == 429, r_blocked.text

            # Per-username Argon2 concurrency cap: 2 in-flight for alice blocks 3rd alice
            # while bob still authenticates.
            app.state.rate_limiter = SlidingWindowRateLimiter()
            app.state.login_argon2_inflight = {"alice": 2}
            r_alice_busy = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "alice",
                    "auth_secret_b64": _b64(alice["auth_secret"]),  # type: ignore[arg-type]
                    "device_id": str(alice["device_id"]),
                },
            )
            assert r_alice_busy.status_code == 429

            r_bob_ok = client.post(
                "/api/v1/auth/login",
                json={
                    "username": "bob",
                    "auth_secret_b64": _b64(bob["auth_secret"]),  # type: ignore[arg-type]
                    "device_id": str(bob["device_id"]),
                },
            )
            assert r_bob_ok.status_code == 200, r_bob_ok.text
            assert "bob" not in app.state.login_argon2_inflight
    finally:
        db.dispose()


def test_banned_and_inactive_login_uniform_401_and_challenge_dummy() -> None:
    db, _settings, app = _build_env()
    try:
        with TestClient(app) as client:
            banned = _register_user(client, "banned_u", "ValidPass!123")
            inactive = _register_user(client, "inactive_u", "ValidPass!456")

            with db.sync_session() as s:
                u1 = s.execute(select(User).where(User.username == "banned_u")).scalar_one()
                u1.is_banned = True
                u2 = s.execute(select(User).where(User.username == "inactive_u")).scalar_one()
                u2.status = "pending_claim"
                s.commit()

            # Valid passwords for banned and inactive accounts MUST return uniform 401.
            for meta in (banned, inactive):
                r_login = client.post(
                    "/api/v1/auth/login",
                    json={
                        "username": meta["username"],
                        "auth_secret_b64": _b64(meta["auth_secret"]),  # type: ignore[arg-type]
                        "device_id": str(meta["device_id"]),
                    },
                )
                assert r_login.status_code == 401, r_login.text
                assert r_login.json()["detail"] == "Invalid username or credentials"

                # login-challenge returns deterministic dummy salt and canonical kdf_params_json.
                r_ch1 = client.post(
                    "/api/v1/auth/login-challenge",
                    json={"username": meta["username"]},
                )
                r_ch2 = client.post(
                    "/api/v1/auth/login-challenge",
                    json={"username": meta["username"]},
                )
                assert r_ch1.status_code == 200
                assert r_ch1.json() == r_ch2.json()
                assert base64.b64decode(r_ch1.json()["auth_salt"]) != meta["auth_salt"]
                assert set(r_ch1.json()["kdf_params_json"].keys()) == set(DEFAULT_KDF_PARAMS.keys())

            # Ensure login helper symbol exists (sanity import check).
            assert auth_router._LOGIN_USER_MAX_CONCURRENT_ARGON2 == 2
    finally:
        db.dispose()

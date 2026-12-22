"""Phase 0 API & security posture tests for campfire-server."""

from __future__ import annotations

import base64
import json
import logging
import secrets
import sys
from pathlib import Path
from uuid import uuid4

import httpx
import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError

from campfire_server.config import Settings
from campfire_server.logging_config import (
    REDACTED,
    JsonLogFormatter,
    configure_logging,
    redact_mapping,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    HYBRID_SIG_PUB_LEN,
    PQC_SUITE_VERSION,
    sig_fingerprint_sha384,
)

TEST_LK_KEY = "campfire-pytest-lk-key"
TEST_LK_SECRET = "campfire-pytest-livekit-secret-not-placeholder-32ch"


def _make_settings(**overrides: object) -> Settings:
    defaults: dict[str, object] = {
        "community_name": "The Green Dragon Test",
        "require_invite": True,
        "secret_key": secrets.token_hex(32),
        "server_key_path": None,
        "dev_mode": False,
        "livekit_internal_url": None,
        "livekit_public_url": "wss://campfire.local/livekit",
        "livekit_api_key": TEST_LK_KEY,
        "livekit_api_secret": TEST_LK_SECRET,
    }
    defaults.update(overrides)
    return Settings(**defaults)


def test_get_api_v1_info_contract_and_pq_key() -> None:
    app = create_app(_make_settings())
    with TestClient(app) as client:
        resp = client.get("/api/v1/info")
        assert resp.status_code == 200
        body = resp.json()

        assert body["api_version"] == "v1"
        assert body["pqc_suite_version"] == PQC_SUITE_VERSION
        assert body["community_name"] == "The Green Dragon Test"
        assert body["require_invite"] is True
        assert "green_dragon_v1" in body["scene_ids"]
        assert "e2ee_pqc_v1" in body["capabilities"]

        raw_pub = base64.b64decode(body["server_sig_public_key"])
        assert len(raw_pub) == HYBRID_SIG_PUB_LEN == 1984
        assert body["server_sig_fingerprint_sha384"] == sig_fingerprint_sha384(raw_pub).hex()


def test_server_identity_key_persists_encrypted_across_restarts(tmp_path: Path) -> None:
    key_file = tmp_path / "server_identity.key.enc"
    shared_secret = secrets.token_hex(32)

    app1 = create_app(_make_settings(secret_key=shared_secret, server_key_path=key_file))
    app2 = create_app(_make_settings(secret_key=shared_secret, server_key_path=key_file))

    assert key_file.exists()
    # Ensure private key is encrypted on disk, not stored raw.
    raw_blob = key_file.read_bytes()
    assert app1.state.server_identity.private_key not in raw_blob
    assert app1.state.server_sig_public_key_b64 == app2.state.server_sig_public_key_b64
    assert (
        app1.state.server_sig_fingerprint_sha384 == app2.state.server_sig_fingerprint_sha384
    )


def test_healthz_unconfigured_ok() -> None:
    app = create_app(_make_settings(livekit_internal_url=None))
    with TestClient(app) as client:
        resp = client.get("/healthz")
        assert resp.status_code == 200
        assert resp.json() == {
            "status": "ok",
            "checks": {"app": "ok", "livekit": "unconfigured"},
        }


@pytest.mark.asyncio
async def test_healthz_livekit_ok_and_degraded_without_secret_leakage() -> None:
    # 1. Reachable LiveKit returns 200 OK
    app_ok = create_app(_make_settings(livekit_internal_url="http://livekit.internal:7880"))
    transport_ok = httpx.MockTransport(lambda request: httpx.Response(200, text="OK"))
    async with httpx.AsyncClient(transport=transport_ok) as mock_http:
        app_ok.state.http_client = mock_http
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_ok), base_url="http://test"
        ) as api_client:
            resp = await api_client.get("/healthz")
            assert resp.status_code == 200
            assert resp.json() == {"status": "ok", "checks": {"app": "ok", "livekit": "ok"}}

    # 2. Unreachable LiveKit returns 503 degraded and leaks no URL/secret
    def _fail(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("connection refused", request=request)

    app_down = create_app(_make_settings(livekit_internal_url="http://livekit.internal:7880"))
    transport_down = httpx.MockTransport(_fail)
    async with httpx.AsyncClient(transport=transport_down) as mock_http:
        app_down.state.http_client = mock_http
        async with httpx.AsyncClient(
            transport=httpx.ASGITransport(app=app_down), base_url="http://test"
        ) as api_client:
            resp = await api_client.get("/healthz")
            assert resp.status_code == 503
            assert resp.json() == {
                "status": "degraded",
                "checks": {"app": "ok", "livekit": "unreachable"},
            }
            assert TEST_LK_SECRET not in resp.text
            assert "livekit.internal" not in resp.text


def test_dev_livekit_token_disabled_by_default() -> None:
    app = create_app(_make_settings(dev_mode=False))
    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/dev/livekit-token",
            json={
                "channel_id": str(uuid4()),
                "user_id": str(uuid4()),
                "device_id": str(uuid4()),
                "display_name": "Alice",
                "ik_fingerprint": "a" * 96,
            },
        )
        assert resp.status_code == 404


def test_dev_livekit_token_enabled_mints_10m_restricted_jwt() -> None:
    app = create_app(_make_settings(dev_mode=True))
    ch_id = str(uuid4())
    user_id = str(uuid4())
    device_id = str(uuid4())
    ik_fp = "ab" * 48

    with TestClient(app) as client:
        resp = client.post(
            "/api/v1/dev/livekit-token",
            json={
                "channel_id": ch_id,
                "user_id": user_id,
                "device_id": device_id,
                "display_name": "CampfireHost",
                "ik_fingerprint": ik_fp,
                "role": "moderator",
                "current_key_epoch": 3,
            },
        )
        assert resp.status_code == 200
        body = resp.json()
        assert body["livekit_url"] == "wss://campfire.local/livekit"
        assert body["room_name"] == f"channel:{ch_id}"
        assert body["expires_in_seconds"] == 600
        assert body["current_key_epoch"] == 3

        # Verify JWT signature with LiveKit API secret & inspect claims
        claims = jwt.decode(body["token"], TEST_LK_SECRET, algorithms=["HS256"])
        assert claims["iss"] == TEST_LK_KEY
        assert claims["sub"] == user_id
        assert claims["name"] == "CampfireHost"
        issued_at = claims.get("iat", claims["nbf"])
        assert claims["exp"] - issued_at == 600

        video = claims["video"]
        assert video["roomJoin"] is True
        assert video["room"] == f"channel:{ch_id}"
        assert video["canUpdateOwnMetadata"] is False

        attrs = claims["attributes"]
        assert attrs == {
            "user_id": user_id,
            "device_id": device_id,
            "ik_fingerprint": ik_fp,
            "display_name": "CampfireHost",
            "role": "moderator",
            "seat_id": "",
            "toast_active": "false",
        }
        # Compact JWT size guardrail (no multi-KB PQ keys inside LiveKit tokens)
        assert len(body["token"]) < 1024


def test_dev_livekit_token_validates_fingerprint_and_credentials() -> None:
    app = create_app(_make_settings(dev_mode=True))
    with TestClient(app) as client:
        bad_fp = client.post(
            "/api/v1/dev/livekit-token",
            json={
                "channel_id": str(uuid4()),
                "user_id": str(uuid4()),
                "device_id": str(uuid4()),
                "display_name": "Bob",
                "ik_fingerprint": "z" * 96,  # non-hex
            },
        )
        assert bad_fp.status_code == 422

    app_no_creds = create_app(
        _make_settings(dev_mode=True, livekit_api_key="", livekit_api_secret="")
    )
    with TestClient(app_no_creds) as client:
        resp = client.post(
            "/api/v1/dev/livekit-token",
            json={
                "channel_id": str(uuid4()),
                "user_id": str(uuid4()),
                "device_id": str(uuid4()),
                "display_name": "Bob",
                "ik_fingerprint": "0" * 96,
            },
        )
        assert resp.status_code == 503


def test_production_settings_reject_placeholder_secrets_and_ephemeral_key_path(
    tmp_path: Path,
) -> None:
    placeholder_secret_key = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff"

    with pytest.raises(ValidationError, match="CAMPFIRE_SECRET_KEY"):
        _make_settings(dev_mode=False, secret_key=placeholder_secret_key)

    with pytest.raises(ValidationError, match="CAMPFIRE_SECRET_KEY"):
        _make_settings(dev_mode=False, secret_key="0" * 64)

    with pytest.raises(ValidationError, match="CAMPFIRE_LIVEKIT_API_KEY"):
        _make_settings(dev_mode=False, livekit_api_key="devkey")

    with pytest.raises(ValidationError, match="CAMPFIRE_LIVEKIT_API_SECRET"):
        _make_settings(
            dev_mode=False,
            livekit_api_secret="devsecret-campfire-phase0-change-me-32chars",
        )

    with pytest.raises(ValidationError, match="CAMPFIRE_LIVEKIT_API_SECRET"):
        _make_settings(dev_mode=False, livekit_api_secret="some-secret-change-me")

    # Ephemeral default secret_key MUST be rejected when persisting server identity key to disk.
    with pytest.raises(ValidationError, match="CAMPFIRE_SERVER_KEY_PATH"):
        Settings(
            dev_mode=False,
            server_key_path=tmp_path / "server_identity.key.enc",
            livekit_api_key=TEST_LK_KEY,
            livekit_api_secret=TEST_LK_SECRET,
        )

    # In dev_mode=True, .env.example placeholders remain allowed when secret_key is explicit.
    dev_cfg = _make_settings(
        dev_mode=True,
        secret_key=placeholder_secret_key,
        server_key_path=tmp_path / "dev_identity.key.enc",
        livekit_api_key="devkey",
        livekit_api_secret="devsecret-campfire-phase0-change-me-32chars",
    )
    assert dev_cfg.dev_mode is True


def test_json_log_redaction() -> None:
    fake_jwt = "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9.eyJzdWIiOiJ1c2VyLTEifQ.sigvalue123"
    raw = {
        "user_id": "123",
        "access_token": "jwt-secret",
        "nested": {"vault_key": "deadbeef", "safe": "ok"},
        "authorization": "Bearer xyz",
        "api_key": "lk-api-key",
        "shared_key": "sframe-shared",
        "master_key": "mk-123",
        "recovery_words": "alpha beta gamma",
        "user_passphrase": "horse battery staple",
        "session_jwt": fake_jwt,
        "bearer_header": "Bearer abc",
        "items": [
            {"api_key": "nested-api", "safe": "visible"},
            (f"Bearer {fake_jwt}", f"wss://campfire.local/livekit?token={fake_jwt}"),
        ],
    }
    redacted = redact_mapping(raw)
    assert redacted["user_id"] == "123"
    assert redacted["access_token"] == REDACTED
    assert redacted["authorization"] == REDACTED
    assert redacted["api_key"] == REDACTED
    assert redacted["shared_key"] == REDACTED
    assert redacted["master_key"] == REDACTED
    assert redacted["recovery_words"] == REDACTED
    assert redacted["user_passphrase"] == REDACTED
    assert redacted["session_jwt"] == REDACTED
    assert redacted["bearer_header"] == REDACTED
    assert redacted["nested"]["vault_key"] == REDACTED
    assert redacted["nested"]["safe"] == "ok"
    assert redacted["items"][0] == {"api_key": REDACTED, "safe": "visible"}
    assert isinstance(redacted["items"][1], tuple)
    assert fake_jwt not in redacted["items"][1][0]
    assert fake_jwt not in redacted["items"][1][1]
    assert f"Bearer {REDACTED}" in redacted["items"][1][0]
    assert f"?token={REDACTED}" in redacted["items"][1][1]

    formatter = JsonLogFormatter()
    record = logging.LogRecord(
        name="campfire_server",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg=(
            f"request failed with Authorization: Bearer topsecret123, "
            f"jwt={fake_jwt}, url=wss://host/livekit?token=livekittok999"
        ),
        args=(),
        exc_info=None,
    )
    record.livekit_secret = "should-hide"
    line = json.loads(formatter.format(record))
    assert line["extra"]["livekit_secret"] == REDACTED
    assert "topsecret123" not in line["message"]
    assert fake_jwt not in line["message"]
    assert "livekittok999" not in line["message"]
    assert f"Bearer {REDACTED}" in line["message"]
    assert f"?token={REDACTED}" in line["message"]

    # Exception tracebacks must also have inline secrets scrubbed.
    try:
        raise RuntimeError(
            f"upstream error Bearer excsecret456 jwt={fake_jwt} url=https://h/ws?token=qtok777"
        )
    except RuntimeError:
        exc_info = sys.exc_info()

    exc_record = logging.LogRecord(
        name="campfire_server",
        level=logging.ERROR,
        pathname=__file__,
        lineno=2,
        msg="unhandled exception",
        args=(),
        exc_info=exc_info,
    )
    exc_line = json.loads(formatter.format(exc_record))
    assert "excsecret456" not in exc_line["exception"]
    assert fake_jwt not in exc_line["exception"]
    assert "qtok777" not in exc_line["exception"]
    assert f"Bearer {REDACTED}" in exc_line["exception"]
    assert f"?token={REDACTED}" in exc_line["exception"]

    # configure_logging must attach JsonLogFormatter to uvicorn loggers.
    configure_logging("INFO")
    for uv_name in ("uvicorn", "uvicorn.error", "uvicorn.access"):
        uv_logger = logging.getLogger(uv_name)
        assert uv_logger.handlers
        assert isinstance(uv_logger.handlers[0].formatter, JsonLogFormatter)
        assert uv_logger.propagate is False

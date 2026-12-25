"""Tests for optional admin-uploaded server icons and public discovery endpoint."""

from __future__ import annotations

import base64
import hashlib
import secrets
import struct
import zlib
from typing import Any

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from campfire_server.config import Settings
from campfire_server.db import ModerationLog
from campfire_server.main import create_app
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _FakeLiveKitService,
    _register_user,
    _SqliteTestDb,
)


def _make_png(width: int, height: int, rgb: tuple[int, int, int] = (234, 137, 66)) -> bytes:
    def _chunk(ctype: bytes, data: bytes) -> bytes:
        crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        return struct.pack(">I", len(data)) + ctype + data + struct.pack(">I", crc)

    ihdr = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = b"".join(b"\x00" + bytes(rgb) * width for _ in range(height))
    idat = zlib.compress(raw_rows)
    return (
        b"\x89PNG\r\n\x1a\n"
        + _chunk(b"IHDR", ihdr)
        + _chunk(b"IDAT", idat)
        + _chunk(b"IEND", b"")
    )


def _make_webp_vp8x(width: int, height: int) -> bytes:
    w_m1 = (width - 1).to_bytes(3, "little")
    h_m1 = (height - 1).to_bytes(3, "little")
    vp8x_payload = b"\x00\x00\x00\x00" + w_m1 + h_m1
    chunk = b"VP8X" + struct.pack("<I", len(vp8x_payload)) + vp8x_payload
    riff_body = b"WEBP" + chunk
    return b"RIFF" + struct.pack("<I", len(riff_body)) + riff_body


class _RecordingWsHub:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []

    async def broadcast_all(self, event_type: str, payload: dict[str, Any]) -> None:
        self.events.append((event_type, payload))


@pytest.fixture
def icon_env() -> Any:
    db = _SqliteTestDb()
    lk = _FakeLiveKitService()
    hub = _RecordingWsHub()
    cfg = Settings(
        dev_mode=False,
        secret_key=secrets.token_hex(32),
        community_name="Icon Camp",
        home_domain="icon.example",
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url="wss://icon.example/livekit",
    )
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=lk, ws_hub=hub)
    with TestClient(app) as client:
        yield client, app, cfg, db, hub
    db.dispose()


def test_server_icon_default_unset(icon_env: Any) -> None:
    client, _app, _cfg, _db, _hub = icon_env
    info = client.get("/api/v1/info")
    assert info.status_code == 200
    body = info.json()
    assert body["has_server_icon"] is False
    assert body["icon_sha256"] is None

    res = client.get("/api/v1/server-icon")
    assert res.status_code == 404


def test_server_icon_rbac(icon_env: Any) -> None:
    client, _app, _cfg, db, _hub = icon_env
    _register_user(client, db, username="owner", role="owner")
    admin = _register_user(client, db, username="admin", role="admin")
    mod = _register_user(client, db, username="mod", role="moderator")
    member = _register_user(client, db, username="alice", role="member")

    png_b64 = base64.b64encode(_make_png(64, 64)).decode("ascii")

    for user in (mod, member):
        assert (
            client.put(
                "/api/v1/admin/server-icon",
                headers=user["headers"],
                json={"image_b64": png_b64},
            ).status_code
            == 403
        )
        assert (
            client.delete("/api/v1/admin/server-icon", headers=user["headers"]).status_code == 403
        )

    assert (
        client.put(
            "/api/v1/admin/server-icon",
            headers=admin["headers"],
            json={"image_b64": png_b64},
        ).status_code
        == 200
    )
    assert client.delete("/api/v1/admin/server-icon", headers=admin["headers"]).status_code == 200


def test_server_icon_validation_rejects_bad_inputs(icon_env: Any) -> None:
    client, _app, _cfg, db, _hub = icon_env
    owner = _register_user(client, db, username="owner", role="owner")

    bad_payloads = [
        b"<svg xmlns='http://www.w3.org/2000/svg'><script>alert(1)</script></svg>",
        b"\xff\xd8\xff\xe0" + b"\x00" * 64,  # JPEG rejected; must be PNG/WebP
        b"not an image at all " * 4,
        _make_png(8, 8),  # Too small (<16)
        _make_png(513, 64),  # Too wide (>512)
        _make_png(64, 513),  # Too tall (>512)
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 30,  # Malformed PNG without IHDR
    ]
    for raw in bad_payloads:
        resp = client.put(
            "/api/v1/admin/server-icon",
            headers=owner["headers"],
            json={"image_b64": base64.b64encode(raw).decode("ascii")},
        )
        assert resp.status_code == 422, f"Expected 422 for payload len={len(raw)}, got {resp.text}"

    # Oversized payload (> 256 KiB)
    huge = b"\x89PNG\r\n\x1a\n" + b"\x00" * 262_200
    resp = client.put(
        "/api/v1/admin/server-icon",
        headers=owner["headers"],
        json={"image_b64": base64.b64encode(huge).decode("ascii")},
    )
    assert resp.status_code in (400, 422)


def test_server_icon_upload_fetch_etag_ws_audit_and_clear(icon_env: Any) -> None:
    client, _app, _cfg, db, hub = icon_env
    owner = _register_user(client, db, username="owner", role="owner")

    png_bytes = _make_png(128, 128)
    expected_sha = hashlib.sha256(png_bytes).hexdigest()

    put_res = client.put(
        "/api/v1/admin/server-icon",
        headers=owner["headers"],
        json={"image_b64": base64.b64encode(png_bytes).decode("ascii")},
    )
    assert put_res.status_code == 200, put_res.text
    put_body = put_res.json()
    assert put_body["has_server_icon"] is True
    assert put_body["icon_sha256"] == expected_sha

    info_res = client.get("/api/v1/info")
    assert info_res.status_code == 200
    assert info_res.json()["has_server_icon"] is True
    assert info_res.json()["icon_sha256"] == expected_sha

    icon_res = client.get("/api/v1/server-icon")
    assert icon_res.status_code == 200
    assert icon_res.content == png_bytes
    assert icon_res.headers["content-type"] == "image/png"
    assert icon_res.headers["x-content-type-options"] == "nosniff"
    assert icon_res.headers["etag"] == f'"{expected_sha}"'

    not_mod = client.get("/api/v1/server-icon", headers={"If-None-Match": f'"{expected_sha}"'})
    assert not_mod.status_code == 304

    assert hub.events[-1][0] == "server_settings_updated"
    assert hub.events[-1][1]["has_server_icon"] is True
    assert hub.events[-1][1]["icon_sha256"] == expected_sha

    # Also verify valid WebP VP8X header is accepted.
    webp_bytes = _make_webp_vp8x(128, 128)
    webp_res = client.put(
        "/api/v1/admin/server-icon",
        headers=owner["headers"],
        json={"image_b64": base64.b64encode(webp_bytes).decode("ascii")},
    )
    assert webp_res.status_code == 200
    assert webp_res.json()["icon_sha256"] == hashlib.sha256(webp_bytes).hexdigest()
    assert client.get("/api/v1/server-icon").headers["content-type"] == "image/webp"

    # Clear back to default alphanumeric indicator.
    del_res = client.delete("/api/v1/admin/server-icon", headers=owner["headers"])
    assert del_res.status_code == 200
    assert del_res.json()["has_server_icon"] is False
    assert del_res.json()["icon_sha256"] is None
    assert client.get("/api/v1/server-icon").status_code == 404
    assert client.get("/api/v1/info").json()["has_server_icon"] is False
    assert hub.events[-1][0] == "server_settings_updated"
    assert hub.events[-1][1]["has_server_icon"] is False
    assert hub.events[-1][1]["icon_sha256"] is None

    with db.sync_session() as s:
        actions = list(s.execute(select(ModerationLog.action)).scalars().all())
    assert "server_icon_updated" in actions
    assert "server_icon_cleared" in actions

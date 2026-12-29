"""Phase 20 R3: Zero-IP-disclosure relayed 1:1 federated voice/video calls."""

from __future__ import annotations

import asyncio
import base64
import json
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from pydantic import SecretStr

from campfire_server.config import Settings
from campfire_server.rooms.dm_calls import DmCall, DmCallManager
from campfire_server.routers.dm_calls import (
    CallWsRelayRegistry,
    FederatedCallJoinInfo,
    _build_safe_relay_target_url,
    _build_turn_only_ice_servers,
    _handle_call_ws_relay,
    _validate_remote_livekit_ws_url,
    cleanup_ended_dm_call,
)
from campfire_server.security.ssrf import SsrfValidationError


def _make_settings(**overrides: object) -> Settings:
    base = {
        "home_domain": "alpha.example.test",
        "secret_key": SecretStr("aa" * 32),
        "p2p_stun_urls": "stun:stun.example.test:3478",
        "p2p_turn_urls": "",
        "p2p_turn_secret": SecretStr(""),
        "p2p_turn_ttl_seconds": 3600,
        "federation_allowlist_hosts": ("localhost",),
    }
    base.update(overrides)
    return Settings(**base)


def test_turn_only_ice_servers_excludes_stun_and_requires_secret() -> None:
    uid = uuid4()
    assert _build_turn_only_ice_servers(_make_settings(), uid) == []
    assert (
        _build_turn_only_ice_servers(
            _make_settings(
                p2p_turn_urls="stun:stun.example.test:3478",
                p2p_turn_secret=SecretStr("s"),
            ),
            uid,
        )
        == []
    )
    assert (
        _build_turn_only_ice_servers(
            _make_settings(
                p2p_turn_urls="turns:turn.example.test:5349",
                p2p_turn_secret=SecretStr(""),
            ),
            uid,
        )
        == []
    )
    entries = _build_turn_only_ice_servers(
        _make_settings(
            p2p_turn_urls="stun:ignore.test:3478,turn:t1.example.test:3478,turns:t2.example.test:5349",
            p2p_turn_secret=SecretStr("top-secret-hmac-key"),
        ),
        uid,
    )
    assert len(entries) == 1
    assert entries[0].urls == ["turn:t1.example.test:3478", "turns:t2.example.test:5349"]
    assert entries[0].username and entries[0].username.endswith(f":{uid}")
    assert entries[0].credential and len(base64.b64decode(entries[0].credential)) == 20


def test_validate_remote_livekit_ws_url_and_safe_relay_path() -> None:
    norm, _ = _validate_remote_livekit_ws_url(
        "wss://livekit.beta.example.test/rtc/",
        allowlist=(),
        resolve_dns=False,
    )
    assert norm == "wss://livekit.beta.example.test/rtc"

    with pytest.raises(SsrfValidationError):
        _validate_remote_livekit_ws_url(
            "ws://beta.example.test/rtc", allowlist=(), resolve_dns=False
        )
    with pytest.raises(SsrfValidationError):
        _validate_remote_livekit_ws_url(
            "wss://169.254.169.254/rtc", allowlist=(), resolve_dns=False
        )
    with pytest.raises(SsrfValidationError):
        _validate_remote_livekit_ws_url(
            "wss://127.0.0.1:7880/rtc", allowlist=(), resolve_dns=False
        )

    target = _build_safe_relay_target_url(
        "wss://livekit.beta.example.test",
        "rtc",
        "access_token=abc&auto_subscribe=1",
    )
    assert target == "wss://livekit.beta.example.test/rtc?access_token=abc&auto_subscribe=1"
    with pytest.raises(ValueError):
        _build_safe_relay_target_url("wss://livekit.beta.example.test", "../admin", "")
    with pytest.raises(ValueError):
        _build_safe_relay_target_url("wss://livekit.beta.example.test", "evil@other.test/rtc", "")


def test_ws_relay_registry_single_use_cap_and_purge() -> None:
    reg = CallWsRelayRegistry(ttl_seconds=60.0, max_entries=2)
    dm_id = uuid4()
    call_id = uuid4()
    uid = uuid4()
    e1 = reg.register(
        dm_id=dm_id,
        call_id=call_id,
        user_id=uid,
        remote_ws_url="wss://livekit.beta.example.test",
        host_domain="beta.example.test",
    )
    reg.register(
        dm_id=uuid4(),
        call_id=uuid4(),
        user_id=uid,
        remote_ws_url="wss://livekit.beta.example.test",
        host_domain="beta.example.test",
    )
    with pytest.raises(HTTPException) as exc_info:
        reg.register(
            dm_id=uuid4(),
            call_id=uuid4(),
            user_id=uid,
            remote_ws_url="wss://livekit.beta.example.test",
            host_domain="beta.example.test",
        )
    assert exc_info.value.status_code == 503
    assert reg.claim(e1.relay_id, uuid4()) is None
    claimed = reg.claim(e1.relay_id, dm_id)
    assert claimed is not None and claimed.used is True
    assert reg.claim(e1.relay_id, dm_id) is None
    purged = reg.purge_dm(dm_id)
    assert len(purged) == 1 and purged[0].relay_id == e1.relay_id


@pytest.mark.asyncio
async def test_cleanup_ended_dm_call_closes_active_ws_relays() -> None:
    closed_codes: list[int] = []

    class _FakeSock:
        async def close(self, code: int = 1000) -> None:
            closed_codes.append(code)

    dm_id = uuid4()
    call_id = uuid4()
    uid = uuid4()
    reg = CallWsRelayRegistry()
    entry = reg.register(
        dm_id=dm_id,
        call_id=call_id,
        user_id=uid,
        remote_ws_url="wss://livekit.beta.example.test",
        host_domain="beta.example.test",
    )
    entry.active_sockets.add(_FakeSock())
    call = DmCall(
        call_id=call_id,
        dm_id=dm_id,
        initiator_id=uid,
        initiator_handle="alice@alpha.example.test",
        call_type="audio",
        status="active",
        host_domain="beta.example.test",
        host_api_base_url="https://beta.example.test",
        is_federated=True,
        is_group=False,
        ring_expires_at=60.0,
        ringing_user_ids=set(),
        accepted_user_ids={uid},
        declined_user_ids=set(),
    )
    app_state = SimpleNamespace(call_ws_relays=reg)
    await cleanup_ended_dm_call(app_state, None, call, local_user_ids=[])
    assert closed_codes == [1000]
    assert reg.claim(entry.relay_id, dm_id) is None


def test_federated_call_join_info_relayed_fields() -> None:
    info = FederatedCallJoinInfo(
        host_domain="beta.example.test",
        host_api_base_url="https://beta.example.test",
        passport="",
        dm_id=uuid4(),
        relay_only=True,
        proxied_join={"token": "lk-jwt", "livekit_url": ""},
        proxied_ws_path="/api/v1/dms/abc/call/ws-relay/rid",
    )
    dumped = json.loads(info.model_dump_json())
    assert dumped["relay_only"] is True
    assert dumped["passport"] == ""
    assert dumped["proxied_join"]["livekit_url"] == ""
    assert dumped["proxied_ws_path"] == "/api/v1/dms/abc/call/ws-relay/rid"


@pytest.mark.asyncio
async def test_ws_relay_bidirectional_forwarding_and_single_use() -> None:
    dm_id = uuid4()
    uid = uuid4()
    mgr = DmCallManager()
    call = await mgr.start_call(
        dm_id=dm_id,
        initiator_id=uid,
        initiator_handle="alice@alpha.example.test",
        call_type="audio",
        host_domain="beta.example.test",
        host_api_base_url="https://beta.example.test",
        ringing_user_ids={uuid4()},
        is_federated=True,
        is_group=False,
    )
    reg = CallWsRelayRegistry()
    entry = reg.register(
        dm_id=dm_id,
        call_id=call.call_id,
        user_id=uid,
        remote_ws_url="wss://livekit.beta.example.test",
        host_domain="beta.example.test",
    )
    upstream_received: list[str | bytes] = []
    connected_urls: list[str] = []

    class _FakeUpstream:
        def __init__(self) -> None:
            self.closed = False
            self._msgs = ["pong-from-host", b"\x01\x02"]

        async def send(self, data: str | bytes) -> None:
            upstream_received.append(data)

        def __aiter__(self):
            return self

        async def __anext__(self) -> str | bytes:
            if not self._msgs:
                await asyncio.sleep(0.05)
                raise StopAsyncIteration
            return self._msgs.pop(0)

        async def close(self) -> None:
            self.closed = True

    async def _connector(url: str) -> _FakeUpstream:
        connected_urls.append(url)
        return _FakeUpstream()

    client_sent: list[tuple[str, str | bytes]] = []
    inbound = [
        {"type": "websocket.receive", "text": "hello-lk"},
        {"type": "websocket.receive", "bytes": b"\x03\x04"},
        {"type": "websocket.disconnect"},
    ]

    class _FakeClientWs:
        def __init__(self) -> None:
            self.accepted = False
            self.closed_codes: list[int] = []
            self.url = SimpleNamespace(query="access_token=lk-tok")
            self.app = SimpleNamespace(
                state=SimpleNamespace(
                    settings=_make_settings(),
                    call_ws_relays=reg,
                    dm_calls=mgr,
                    ws_relay_connector=_connector,
                )
            )

        async def accept(self) -> None:
            self.accepted = True

        async def receive(self) -> dict[str, object]:
            if inbound:
                return inbound.pop(0)
            return {"type": "websocket.disconnect"}

        async def send_text(self, text: str) -> None:
            client_sent.append(("text", text))

        async def send_bytes(self, data: bytes) -> None:
            client_sent.append(("bytes", data))

        async def close(self, code: int = 1000) -> None:
            self.closed_codes.append(code)

    ws = _FakeClientWs()
    await _handle_call_ws_relay(ws, dm_id, entry.relay_id, subpath="rtc")  # type: ignore[arg-type]
    assert ws.accepted is True
    assert connected_urls == ["wss://livekit.beta.example.test/rtc?access_token=lk-tok"]
    assert upstream_received == ["hello-lk", b"\x03\x04"]
    assert ("text", "pong-from-host") in client_sent
    assert ("bytes", b"\x01\x02") in client_sent

    # Replay of single-use relay_id must be rejected with 4401.
    ws2 = _FakeClientWs()
    await _handle_call_ws_relay(ws2, dm_id, entry.relay_id, subpath="rtc")  # type: ignore[arg-type]
    assert ws2.accepted is False
    assert ws2.closed_codes == [4401]


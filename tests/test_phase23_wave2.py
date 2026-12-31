"""Phase 23 Wave 23.2 tests: RM-7 fed cache, RM-10 client/DNS cache, LOW-2/3/6/10."""

from __future__ import annotations

import asyncio
import hashlib
import secrets
import shutil
import socket
from pathlib import Path
from types import SimpleNamespace
from uuid import uuid4

import pytest
from fastapi import HTTPException
from fastapi.testclient import TestClient

from campfire_server.config import Settings
from campfire_server.db.models import Attachment, Channel, ChannelKeyEpoch, Message, ServerSettings
from campfire_server.federation.transport import (
    FederationStreamResponse,
    HttpFederationClient,
)
from campfire_server.main import create_app
from campfire_server.rooms import LiveKitService
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.attachments import _stream_ensure_free_disk
from campfire_server.routers.webhooks import _check_and_record_webhook_event_id
from campfire_server.security import ssrf as ssrf_mod
from tests.test_phase16_scale_pq_and_workers import (
    _make_sqlite_async_factory,
    _register_user_with_device,
)


class _NoopLk(LiveKitService):
    def __init__(self, cfg: Settings) -> None:
        super().__init__(cfg)


def test_rm7_fed_cache_hit_and_byte_budget(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "p23_rm7.db")
    try:
        cfg = Settings(
            dev_mode=False,
            secret_key=secrets.token_hex(32),
            livekit_api_key="lk_p23_key",
            livekit_api_secret="lk_p23_secret_minimum_len_1234567890",
            uploads_dir=tmp_path / "up",
            home_domain="home23.local",
            require_invite=True,
        )
        app = create_app(
            settings=cfg, session_factory=async_factory, livekit_service=_NoopLk(cfg)
        )
        blob = b"encrypted-fed-attachment-payload-bytes" * 4
        blob_sha = hashlib.sha384(blob).hexdigest()
        s2s_calls = 0

        async def _fake_stream(*_args, **_kwargs) -> FederationStreamResponse:
            nonlocal s2s_calls
            s2s_calls += 1

            async def _gen():
                yield blob

            async def _close() -> None:
                return None

            return FederationStreamResponse(
                status_code=200,
                headers={"x-campfire-blob-sha384": blob_sha},
                body_iter=_gen(),
                close_cb=_close,
            )

        monkeypatch.setattr("campfire_server.routers.attachments.signed_s2s_stream", _fake_stream)

        with TestClient(app) as client:
            owner = _register_user_with_device(
                client, sync_factory, username="fedowner", role="owner"
            )
            ch_id = uuid4()
            msg_id = uuid4()
            att_id = uuid4()
            with sync_factory() as db:
                scfg = db.get(ServerSettings, 1)
                assert scfg is not None
                scfg.federation_enabled = True
                scfg.dm_federation_policy = "open"
                db.add(
                    Channel(
                        id=ch_id,
                        name="fed-ch",
                        type="text",
                        position=0,
                        is_private=False,
                        current_key_epoch=1,
                    )
                )
                db.add(
                    ChannelKeyEpoch(
                        channel_id=ch_id,
                        epoch=1,
                        created_by_device_id=owner["device_id"],
                        rotation_reason="initial",
                    )
                )
                db.flush()
                db.add(
                    Message(
                        id=msg_id,
                        channel_id=ch_id,
                        author_id=owner["user_id"],
                        sender_device_id=owner["device_id"],
                        epoch=1,
                        message_type="default",
                        nonce=b"0" * 12,
                        ciphertext=b"0" * 32,
                        sender_sig=b"0" * 3373,
                    )
                )
                db.flush()
                db.add(
                    Attachment(
                        id=att_id,
                        channel_id=ch_id,
                        message_id=msg_id,
                        uploader_id=owner["user_id"],
                        storage_uuid_path=f"fed/{att_id}.enc",
                        ciphertext_byte_size=len(blob),
                        origin_domain="peer23.example",
                    )
                )
                db.commit()

            r1 = client.get(f"/api/v1/attachments/{att_id}", headers=owner["headers"])
            assert r1.status_code == 200, r1.text
            assert r1.content == blob
            assert r1.headers.get("x-content-type-options") == "nosniff"
            assert s2s_calls == 1

            # Second download MUST hit local fed_cache/ with zero S2S egress!
            r2 = client.get(f"/api/v1/attachments/{att_id}", headers=owner["headers"])
            assert r2.status_code == 200
            assert r2.content == blob
            assert s2s_calls == 1
    finally:
        eng.dispose()


def test_rm10_persistent_client_reuse_and_dns_cache(monkeypatch: pytest.MonkeyPatch) -> None:
    async def _run() -> None:
        fc = HttpFederationClient(max_origins=4)
        e1 = await fc._acquire_transport("example.com", 443, ("93.184.216.34",))
        e2 = await fc._acquire_transport("example.com", 443, ("93.184.216.34",))
        assert e1.client is e2.client
        await fc._release_transport(e1)
        await fc._release_transport(e2)
        await fc.aclose()

    asyncio.run(_run())

    # Verify positive DNS cache populates & clears cleanly.
    ssrf_mod.clear_ssrf_dns_cache()
    orig = ssrf_mod._ORIG_GETADDRINFO
    calls = 0

    def _counting_getaddrinfo(host, port, type=0):  # noqa: A002
        nonlocal calls
        calls += 1
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", ("93.184.216.34", port))]

    ssrf_mod._ORIG_GETADDRINFO = _counting_getaddrinfo
    monkeypatch.setattr(socket, "getaddrinfo", _counting_getaddrinfo)
    try:
        u1, ips1 = ssrf_mod.validate_and_resolve_federation_url("https://cache.example/api")
        u2, ips2 = ssrf_mod.validate_and_resolve_federation_url("https://cache.example/api")
        assert u1 == u2
        assert ips1 == ips2 == ("93.184.216.34",)
        assert calls == 1
    finally:
        ssrf_mod._ORIG_GETADDRINFO = orig
        ssrf_mod.clear_ssrf_dns_cache()


def test_low3_low6_low10_helpers(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # LOW-3: low free disk raises 507.
    monkeypatch.setattr(
        shutil, "disk_usage", lambda _p: SimpleNamespace(total=1000, used=999, free=10)
    )
    with pytest.raises(HTTPException) as exc:
        _stream_ensure_free_disk(tmp_path, 4096)
    assert exc.value.status_code == 507

    # LOW-6: bounded webhook event.id replay cache detects duplicates.
    st = SimpleNamespace()
    assert _check_and_record_webhook_event_id(st, "EV_123") is False
    assert _check_and_record_webhook_event_id(st, "EV_123") is True
    assert _check_and_record_webhook_event_id(st, "EV_124") is False

    # LOW-10: delete_channel_state removes rooms, all 4 epoch floors, and lock.
    async def _run_low10() -> None:
        mgr = RoomStateManager()
        cid = str(uuid4())
        await mgr.reserve_slot(cid, "u1", 16)
        mgr._booth_epoch_floors[(cid, "b1")] = 2
        mgr._table_epoch_floors[(cid, "t1")] = 3
        mgr._party_epoch_floors[(cid, "p1")] = 4
        mgr._visit_epoch_floors[cid] = 5
        assert cid in mgr._locks
        await mgr.delete_channel_state(cid)
        assert cid not in mgr._rooms
        assert cid not in mgr._locks
        assert cid not in mgr._visit_epoch_floors
        assert not any(k[0] == cid for k in mgr._booth_epoch_floors)
        assert not any(k[0] == cid for k in mgr._table_epoch_floors)
        assert not any(k[0] == cid for k in mgr._party_epoch_floors)

    asyncio.run(_run_low10())

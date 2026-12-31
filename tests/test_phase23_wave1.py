"""Phase 23 Wave 23.1 tests: RM-8 2-query post_message, RM-9 info/icon cache, LOW-1 bot cache."""

from __future__ import annotations

import base64
import secrets
from pathlib import Path
from typing import Any
from uuid import uuid4

from fastapi.testclient import TestClient
from sqlalchemy import event

from campfire_server.config import Settings
from campfire_server.db.models import Channel, ChannelKeyEpoch, ServerSettings, UserIdentityKey
from campfire_server.main import create_app
from campfire_server.pqc import (
    MSG_SIG_DOMAIN,
    build_message_aad,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import LiveKitService
from campfire_server.security.tokens import DEVICE_SELF_SIG_DOMAIN, build_device_self_sig_message
from tests.test_phase16_scale_pq_and_workers import (
    _make_sqlite_async_factory,
    _register_user_with_device,
)


class _NoopLk(LiveKitService):
    def __init__(self, cfg: Settings) -> None:
        super().__init__(cfg)


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _signed_msg_payload(
    *,
    channel_id: str,
    user_id: str,
    device_id: str,
    ik_priv: bytes,
    epoch: int = 1,
    msg_id: str | None = None,
) -> dict[str, Any]:
    mid = msg_id or str(uuid4())
    nonce = secrets.token_bytes(12)
    ct = secrets.token_bytes(32)
    aad = build_message_aad(channel_id, mid, user_id, epoch, None)
    sig = sig_sign(ik_priv, aad + b"|" + nonce + ct, domain_prefix=MSG_SIG_DOMAIN)
    return {
        "id": mid,
        "sender_device_id": device_id,
        "epoch": epoch,
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
    }


def test_rm8_post_message_two_query_hot_path_and_conflict(tmp_path: Path) -> None:
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "p23_rm8.db")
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
        with TestClient(app) as client:
            alice = _register_user_with_device(
                client, sync_factory, username="alice23", role="owner"
            )
            bob = _register_user_with_device(
                client, sync_factory, username="bob23", role="member"
            )
            r_ch = client.post(
                "/api/v1/channels",
                headers=alice["headers"],
                json={
                    "name": "fast-chat",
                    "type": "text",
                    "is_private": False,
                    "creator_device_id": str(alice["device_id"]),
                },
            )
            assert r_ch.status_code == 201, r_ch.text
            ch_id = r_ch.json()["id"]

            # Warm auth cache before counting queries on post_message.
            assert client.get("/api/v1/users/me", headers=alice["headers"]).status_code == 200

            statements: list[str] = []

            def _capture(_conn: Any, _cur: Any, stmt: str, *_args: Any) -> None:
                statements.append(stmt.lstrip().upper())

            event.listen(eng, "before_cursor_execute", _capture)
            p1 = _signed_msg_payload(
                channel_id=ch_id,
                user_id=str(alice["user_id"]),
                device_id=str(alice["device_id"]),
                ik_priv=alice["ik_kp"].private_key,
            )
            r1 = client.post(
                f"/api/v1/channels/{ch_id}/messages", headers=alice["headers"], json=p1
            )
            event.remove(eng, "before_cursor_execute", _capture)
            assert r1.status_code == 201, r1.text

            ins_idx = next(i for i, s in enumerate(statements) if s.startswith("INSERT"))
            pre_insert_selects = [s for s in statements[:ins_idx] if s.startswith("SELECT")]
            assert len(pre_insert_selects) <= 2, (
                f"Expected <= 2 pre-insert SELECTs, got {len(pre_insert_selects)}: "
                f"{pre_insert_selects}"
            )

            # Duplicate message ID returns 409 without incrementing last_message_seq.
            with sync_factory() as db:
                seq_before = db.get(Channel, __import__("uuid").UUID(ch_id)).last_message_seq
            r_dup = client.post(
                f"/api/v1/channels/{ch_id}/messages", headers=alice["headers"], json=p1
            )
            assert r_dup.status_code == 409
            with sync_factory() as db:
                seq_after = db.get(Channel, __import__("uuid").UUID(ch_id)).last_message_seq
            assert seq_after == seq_before

            # Also verify standard 1:1 DM send executes <= 2 pre-insert SELECTs.
            r_dm = client.post(
                "/api/v1/dms",
                headers=alice["headers"],
                json={"peer_user_id": str(bob["user_id"])},
            )
            assert r_dm.status_code in (200, 201), r_dm.text
            dm_id = r_dm.json()["channel_id"]
            with sync_factory() as db:
                db.add(
                    ChannelKeyEpoch(
                        channel_id=__import__("uuid").UUID(dm_id),
                        epoch=1,
                        created_by_device_id=alice["device_id"],
                        rotation_reason="initial",
                    )
                )
                db.commit()

            dm_stmts: list[str] = []

            def _capture_dm(_conn: Any, _cur: Any, stmt: str, *_args: Any) -> None:
                dm_stmts.append(stmt.lstrip().upper())

            # Re-warm auth cache for alice right before counting.
            assert client.get("/api/v1/users/me", headers=alice["headers"]).status_code == 200
            dm_stmts.clear()
            event.listen(eng, "before_cursor_execute", _capture_dm)
            p_dm = _signed_msg_payload(
                channel_id=dm_id,
                user_id=str(alice["user_id"]),
                device_id=str(alice["device_id"]),
                ik_priv=alice["ik_kp"].private_key,
            )
            r_dm_msg = client.post(
                f"/api/v1/channels/{dm_id}/messages", headers=alice["headers"], json=p_dm
            )
            event.remove(eng, "before_cursor_execute", _capture_dm)
            assert r_dm_msg.status_code == 201, r_dm_msg.text
            dm_ins_idx = next(i for i, s in enumerate(dm_stmts) if s.startswith("INSERT"))
            dm_pre_selects = [s for s in dm_stmts[:dm_ins_idx] if s.startswith("SELECT")]
            assert len(dm_pre_selects) <= 2, (
                f"Expected <= 2 pre-insert SELECTs for DM, got {len(dm_pre_selects)}: "
                f"{dm_pre_selects}"
            )
    finally:
        eng.dispose()


def test_rm9_info_and_server_icon_cache_invalidation(tmp_path: Path) -> None:
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "p23_rm9.db")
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
        with TestClient(app) as client:
            owner = _register_user_with_device(
                client, sync_factory, username="owner23", role="owner"
            )
            # First /api/v1/info populates cache; second hits cache with 0 DB queries.
            r1 = client.get("/api/v1/info")
            assert r1.status_code == 200
            initial_name = r1.json()["community_name"]

            qcount = 0

            def _count(*_args: Any) -> None:
                nonlocal qcount
                qcount += 1

            event.listen(eng, "before_cursor_execute", _count)
            r2 = client.get("/api/v1/info")
            event.remove(eng, "before_cursor_execute", _count)
            assert r2.status_code == 200
            assert r2.json()["community_name"] == initial_name
            assert qcount == 0, f"Expected 0 DB queries on cached /api/v1/info, got {qcount}"

            # Updating admin settings invalidates /api/v1/info immediately.
            r_patch = client.patch(
                "/api/v1/admin/settings",
                headers=owner["headers"],
                json={"community_name": "Updated Hearth 23"},
            )
            assert r_patch.status_code == 200, r_patch.text
            r3 = client.get("/api/v1/info")
            assert r3.status_code == 200
            assert r3.json()["community_name"] == "Updated Hearth 23"

            # Server icon caching + ETag 304 + 0 DB queries on hit.
            with sync_factory() as db:
                scfg = db.get(ServerSettings, 1)
                assert scfg is not None
                scfg.icon_sha256 = "aa" * 32
                scfg.icon_mime = "image/png"
                scfg.icon_bytes = b"\x89PNG\r\n\x1a\nfakeicon"
                db.commit()
            app.state.info_icon_cache.invalidate_all()

            ri1 = client.get("/api/v1/server-icon")
            assert ri1.status_code == 200
            etag = ri1.headers["etag"]

            iq = 0

            def _icount(*_args: Any) -> None:
                nonlocal iq
                iq += 1

            event.listen(eng, "before_cursor_execute", _icount)
            ri2 = client.get("/api/v1/server-icon")
            ri3 = client.get("/api/v1/server-icon", headers={"If-None-Match": etag})
            event.remove(eng, "before_cursor_execute", _icount)
            assert ri2.status_code == 200
            assert ri3.status_code == 304
            assert iq == 0, f"Expected 0 DB queries on cached /server-icon, got {iq}"
    finally:
        eng.dispose()


def test_low1_bot_token_cache_and_immediate_revocation(tmp_path: Path) -> None:
    eng, sync_factory, async_factory = _make_sqlite_async_factory(tmp_path, "p23_low1.db")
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
        with TestClient(app) as client:
            owner = _register_user_with_device(
                client, sync_factory, username="botowner23", role="owner"
            )
            r_bot = client.post(
                "/api/v1/admin/bots",
                headers=owner["headers"],
                json={
                    "username": "fastbot23",
                    "display_name": "Fast Bot 23",
                    "token_label": "run1",
                },
            )
            assert r_bot.status_code == 201, r_bot.text
            bot_body = r_bot.json()
            bot_id = bot_body["bot"]["id"]
            token = bot_body["token"]
            token_id = bot_body["token_id"]
            dev_id = bot_body["device_id"]
            bot_headers = {"Authorization": f"Bearer {token}"}

            # Seed bot device identity key so allow_unregistered_bot=False routes succeed.
            ik = sig_keygen()
            dk = kem_keygen()
            from uuid import UUID

            self_sig = sig_sign(
                ik.private_key,
                build_device_self_sig_message(UUID(dev_id), ik.public_key, dk.public_key),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            with sync_factory() as db:
                db.add(
                    UserIdentityKey(
                        user_id=UUID(bot_id),
                        device_id=UUID(dev_id),
                        device_label_ciphertext=b"0" * 28,
                        ik_sig_pub=ik.public_key,
                        dk_kem_pub=dk.public_key,
                        device_self_sig=self_sig,
                        fingerprint_sha384="ab" * 48,
                    )
                )
                db.commit()

            # First bot request populates 5s cache; second avoids bot_tokens SELECT!
            assert client.get("/api/v1/users/me", headers=bot_headers).status_code == 200
            seen_sql: list[str] = []

            def _cap(_c: Any, _cur: Any, stmt: str, *_a: Any) -> None:
                seen_sql.append(stmt.upper())

            event.listen(eng, "before_cursor_execute", _cap)
            r_hit = client.get("/api/v1/users/me", headers=bot_headers)
            event.remove(eng, "before_cursor_execute", _cap)
            assert r_hit.status_code == 200
            assert not any("BOT_TOKENS" in s for s in seen_sql), (
                f"Expected cached bot token auth with no BOT_TOKENS query, got {seen_sql}"
            )

            # Revoking the token immediately invalidates cache -> 401!
            r_rev = client.delete(
                f"/api/v1/admin/bots/{bot_id}/tokens/{token_id}",
                headers=owner["headers"],
            )
            assert r_rev.status_code == 204
            assert client.get("/api/v1/users/me", headers=bot_headers).status_code == 401

            # Verify DELETE /admin/bots/{bot_id} also invalidates cached tokens.
            r_tok2 = client.post(
                f"/api/v1/admin/bots/{bot_id}/tokens",
                headers=owner["headers"],
                json={"label": "runner2"},
            )
            assert r_tok2.status_code == 201
            bot_headers2 = {"Authorization": f"Bearer {r_tok2.json()['token']}"}
            assert client.get("/api/v1/users/me", headers=bot_headers2).status_code == 200
            assert (
                client.delete(f"/api/v1/admin/bots/{bot_id}", headers=owner["headers"]).status_code
                == 204
            )
            assert client.get("/api/v1/users/me", headers=bot_headers2).status_code == 401
    finally:
        eng.dispose()

"""Phase 9.1 regression tests: shadow-user isolation, guest WS/reaper, PQ executor
isolation, Alembic 0018 indexes, concurrent outbox & SSL pool, pagination/ETag,
minor guards, and Caddy CSP."""

from __future__ import annotations

import asyncio
import base64
import hashlib
import io
import json
import secrets
from contextlib import asynccontextmanager, redirect_stdout
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from unittest.mock import AsyncMock, patch
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session as SyncSession

from campfire_server import pqc
from campfire_server.config import Settings
from campfire_server.db.models import (
    BotChannelGrant,
    BotToken,
    Channel,
    ChannelKeyEnvelope,
    ChannelReadState,
    CustomJukeboxTrack,
    FederatedGuestGrant,
    FederatedPeer,
    FederationDmOutbox,
    Invite,
    User,
    UserIdentityKey,
)
from campfire_server.federation.crypto import mint_guest_passport
from campfire_server.federation.service import flush_federation_outbox
from campfire_server.federation.transport import (
    FederationHttpResponse,
    HttpFederationClient,
)
from campfire_server.main import create_app, reap_expired_guest_grants
from campfire_server.pqc import (
    CEK_ENVELOPE_SIG_DOMAIN,
    ROOM_PACK_SIG_DOMAIN,
    CryptoOverloadedError,
    build_cek_envelope_aad,
    build_room_pack_sig_payload,
    derive_password_keys,
    derive_recovery_keys,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
)
from campfire_server.routers.ws import _authenticate_token
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    create_access_token,
    generate_bot_token,
    hash_invite_code,
    invite_code_prefix,
    verify_access_token,
)
from campfire_server.ws_hub import AppWsHub
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _AsyncSessionAdapter,
    _FakeLiveKitService,
)
from tests.test_phase9_discovery import _SqliteTestDb

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


class _TestSessionAdapter(_AsyncSessionAdapter):
    @asynccontextmanager
    async def begin_nested(self):
        nested = self._s.begin_nested()
        try:
            yield nested
            nested.commit()
        except Exception:
            nested.rollback()
            raise


def _make_app(tmp_path: Path, domain: str = "alpha.test", *, secret_hex: str | None = None):
    db = _SqliteTestDb(tmp_path / f"{domain}_{uuid4().hex[:6]}.db")
    uploads_dir = tmp_path / f"uploads_{uuid4().hex[:6]}"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    lk = _FakeLiveKitService()

    @asynccontextmanager
    async def _sf():
        raw = SyncSession(bind=db.engine, expire_on_commit=False)
        try:
            yield _TestSessionAdapter(raw)
        finally:
            raw.close()

    cfg = Settings(
        community_name=f"Camp {domain}",
        home_domain=domain,
        public_base_url=f"http://{domain}",
        federation_allowlist="alpha.test,beta.test",
        secret_key=secret_hex or secrets.token_hex(32),
        dev_mode=False,
        livekit_api_key=TEST_LK_KEY,
        livekit_api_secret=TEST_LK_SECRET,
        livekit_public_url=f"wss://{domain}/livekit",
        uploads_dir=uploads_dir,
        require_invite=True,
    )
    app = create_app(cfg, session_factory=_sf, livekit_service=lk)
    return app, db, cfg, lk


def _seed_invite(db: _SqliteTestDb, *, role: str = "member") -> str:
    code = f"inv-{secrets.token_urlsafe(12)}"
    with db.sync_session() as s:
        s.add(
            Invite(
                id=uuid4(),
                code_hash=hash_invite_code(code),
                code_prefix=invite_code_prefix(code),
                grants_role=role,
                max_uses=10,
                use_count=0,
            )
        )
        s.commit()
    return code


def _register_user(
    client: TestClient,
    db: _SqliteTestDb,
    username: str,
    *,
    role: str = "member",
) -> dict[str, Any]:
    invite = _seed_invite(db, role=role)
    salt = secrets.token_bytes(16)
    rec_salt = secrets.token_bytes(16)
    pw_keys = derive_password_keys(f"Pw!{username}-123".encode(), salt)
    rec_keys = derive_recovery_keys(f"Rec!{username}-123".encode(), rec_salt)
    ik = sig_keygen()
    dk = kem_keygen()
    dev_id = uuid4()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(dev_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "invite_code": invite,
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(salt),
            "auth_secret_b64": _b64(pw_keys.auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
            "device_id": str(dev_id),
            "device_label_ciphertext": _b64(b"desktop-enc"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(b"p" * 48),
                "recovery_wrapped_vault": _b64(b"r" * 48),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    return {
        "user_id": UUID(data["user"]["id"]),
        "username": username,
        "device_id": dev_id,
        "ik": ik,
        "dk": dk,
        "token": data["access_token"],
        "headers": {"Authorization": f"Bearer {data['access_token']}"},
    }


def _seed_shadow_user(
    db: _SqliteTestDb,
    *,
    remote_username: str = "visitor",
    remote_domain: str = "beta.test",
) -> tuple[User, UUID]:
    ik = sig_keygen()
    dk = kem_keygen()
    dev_id = uuid4()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(dev_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    uid = uuid4()
    shadow_hash = hashlib.sha256(f"{remote_username}@{remote_domain}".encode()).hexdigest()[:24]
    shadow_uname = f"__fed_{shadow_hash}"
    with db.sync_session() as s:
        u = User(
            id=uid,
            username=shadow_uname,
            remote_username=remote_username,
            home_domain=remote_domain,
            auth_salt=b"\x00" * 16,
            display_name=f"{remote_username.title()} Remote",
            role="guest",
            status="active",
            is_bot=False,
            is_remote=True,
            is_banned=False,
        )
        s.add(u)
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
                fingerprint_sha384=sig_fingerprint_sha384(ik.public_key).hex(),
            )
        )
        s.commit()
        s.refresh(u)
    return u, dev_id


def _seed_bot(db: _SqliteTestDb, channel_id: UUID | None = None) -> tuple[UUID, UUID, str]:
    bot_id = uuid4()
    dev_id = uuid4()
    token, prefix, tok_hash = generate_bot_token()
    ik = sig_keygen()
    dk = kem_keygen()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(dev_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    with db.sync_session() as s:
        s.add(
            User(
                id=bot_id,
                username=f"bot_{uuid4().hex[:8]}",
                home_domain="alpha.test",
                auth_salt=b"\x00" * 16,
                display_name="Helper Bot",
                role="member",
                status="active",
                is_bot=True,
                is_remote=False,
                is_banned=False,
            )
        )
        s.flush()
        s.add(
            UserIdentityKey(
                id=uuid4(),
                user_id=bot_id,
                device_id=dev_id,
                device_label_ciphertext=b"bot",
                ik_sig_pub=ik.public_key,
                dk_kem_pub=dk.public_key,
                device_self_sig=self_sig,
                fingerprint_sha384=sig_fingerprint_sha384(ik.public_key).hex(),
            )
        )
        s.add(
            BotToken(
                id=uuid4(),
                bot_user_id=bot_id,
                device_id=dev_id,
                token_prefix=prefix,
                token_hash=tok_hash,
                label="test-bot",
            )
        )
        if channel_id is not None:
            s.add(BotChannelGrant(bot_user_id=bot_id, channel_id=channel_id))
        s.commit()
    return bot_id, dev_id, token


def test_caddy_csp_allows_https_connect_src() -> None:
    for fname in ("Caddyfile", "Caddyfile.dev"):
        text_content = (_SERVER_ROOT / fname).read_text(encoding="utf-8")
        assert "connect-src 'self' https: wss:;" in text_content, fname


def test_item1_shadow_user_isolation_and_pagination(tmp_path: Path) -> None:
    app, db, _cfg, _lk = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "alice", role="owner")
            bob = _register_user(client, db, "bob", role="member")
            shadow, _shadow_dev = _seed_shadow_user(
                db, remote_username="ghost", remote_domain="beta.test"
            )

            # Create public channel; shadow in member_ids must be rejected.
            bad_ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "nope", "type": "text", "member_ids": [str(shadow.id)]},
            )
            assert bad_ch.status_code == 400

            pub_ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "general", "type": "text"},
            )
            assert pub_ch.status_code == 201
            pub_ch_id = UUID(pub_ch.json()["id"])

            priv_ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "secret", "type": "text", "is_private": True},
            )
            assert priv_ch.status_code == 201
            priv_ch_id = UUID(priv_ch.json()["id"])

            # Adding shadow user to private channel is rejected with 400.
            r_add = client.post(
                f"/api/v1/channels/{priv_ch_id}/members",
                headers=owner["headers"],
                json={"user_id": str(shadow.id)},
            )
            assert r_add.status_code == 400

            # Bot cannot list /api/v1/users.
            _bot_id, _bot_dev, bot_token = _seed_bot(db, pub_ch_id)
            assert (
                client.get(
                    "/api/v1/users",
                    headers={"Authorization": f"Bearer {bot_token}"},
                ).status_code
                == 403
            )

            # GET /api/v1/users default list excludes shadow users; paginated works.
            r_users = client.get("/api/v1/users", headers=owner["headers"])
            assert r_users.status_code == 200
            body_users = r_users.json()
            assert isinstance(body_users, list)
            assert all(u["id"] != str(shadow.id) for u in body_users)

            r_page1 = client.get(
                "/api/v1/users?paginated=true&limit=1", headers=owner["headers"]
            )
            assert r_page1.status_code == 200
            p1 = r_page1.json()
            assert len(p1["items"]) == 1
            assert p1["has_more"] is True
            assert p1["next_cursor"] is not None
            r_page2 = client.get(
                f"/api/v1/users?paginated=true&limit=1&after_id={p1['next_cursor']}",
                headers=owner["headers"],
            )
            assert r_page2.status_code == 200
            p2 = r_page2.json()
            assert len(p2["items"]) == 1
            assert p2["items"][0]["id"] != p1["items"][0]["id"]

            # GET /channels/{id}/members excludes shadow user & supports pagination.
            r_mem = client.get(
                f"/api/v1/channels/{pub_ch_id}/members", headers=owner["headers"]
            )
            assert r_mem.status_code == 200
            assert isinstance(r_mem.json(), list)
            assert all(m["user_id"] != str(shadow.id) for m in r_mem.json())

            r_mem_p = client.get(
                f"/api/v1/channels/{pub_ch_id}/members?paginated=true&limit=1",
                headers=owner["headers"],
            )
            assert r_mem_p.status_code == 200
            assert r_mem_p.json()["has_more"] is True
            assert len(r_mem_p.json()["items"]) == 1

            # Friend local lookup ignores shadow user username.
            r_fr = client.post(
                "/api/v1/friends/request",
                headers=owner["headers"],
                json={"handle": shadow.username},
            )
            assert r_fr.status_code in (404, 422)

            # Admin users uses format_user_handle; admin health excludes remote users.
            r_admin_users = client.get("/api/v1/admin/users", headers=owner["headers"])
            assert r_admin_users.status_code == 200
            shadow_rows = [u for u in r_admin_users.json()["users"] if u["id"] == str(shadow.id)]
            assert shadow_rows[0]["handle"] == "ghost@beta.test"

            r_health = client.get("/api/v1/admin/health", headers=owner["headers"])
            assert r_health.status_code == 200
            # alice + bob + bot = 3 local active users (shadow excluded)
            assert r_health.json()["counts"]["users_active"] == 3

            # _increment_unread_counts is O(1) and never creates rows for shadow or passive users.
            from campfire_server.routers.messages import _increment_unread_counts

            async def _check_unread() -> None:
                async with db.session_factory() as sess:
                    ch_obj = await sess.get(Channel, pub_ch_id)
                    assert ch_obj is not None
                    await _increment_unread_counts(
                        sess,
                        ch_obj,
                        owner["user_id"],
                        excluded_user_ids=set(),
                        now=datetime.now(UTC),
                    )
                    await sess.commit()
                    await sess.refresh(ch_obj)
                    assert ch_obj.last_message_seq == 1
                    rows = (
                        await sess.execute(
                            select(ChannelReadState.user_id).where(
                                ChannelReadState.channel_id == pub_ch_id
                            )
                        )
                    ).scalars().all()
                    assert owner["user_id"] in rows
                    assert bob["user_id"] not in rows
                    assert shadow.id not in rows

            asyncio.run(_check_unread())
    finally:
        db.dispose()


def test_item2_guest_jwt_scope_ws_epoch_presence_and_reaper(tmp_path: Path) -> None:
    secret_hex = secrets.token_hex(32)
    app, db, cfg, lk = _make_app(tmp_path, secret_hex=secret_hex)
    peer_identity = sig_keygen()
    peer_fp = sig_fingerprint_sha384(peer_identity.public_key).hex()
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "alice", role="owner")
            ch1_r = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "open1",
                    "type": "campfire",
                    "federation_access": "federated_public",
                    "creator_device_id": str(owner["device_id"]),
                },
            )
            ch2_r = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "open2",
                    "type": "campfire",
                    "federation_access": "federated_public",
                    "creator_device_id": str(owner["device_id"]),
                },
            )
            assert ch1_r.status_code == 201 and ch2_r.status_code == 201
            ch1_id = UUID(ch1_r.json()["id"])
            ch2_id = UUID(ch2_r.json()["id"])

            with db.sync_session() as s:
                s.add(
                    FederatedPeer(
                        domain="beta.test",
                        base_url="http://beta.test",
                        community_name="Beta",
                        server_sig_public_key=peer_identity.public_key,
                        fingerprint_sha384=peer_fp,
                        status="peered",
                        allow_campfires=True,
                        allow_text_channels=True,
                        allow_stream_broadcast=False,
                        max_concurrent_guests=5,
                    )
                )
                s.commit()

            # Mint guest passport scoped strictly to ch1.
            g_uid = uuid4()
            g_dev = uuid4()
            g_ik = sig_keygen()
            g_dk = kem_keygen()
            g_self_sig = sig_sign(
                g_ik.private_key,
                build_device_self_sig_message(g_dev, g_ik.public_key, g_dk.public_key),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            passport, _iat, _exp, _jti = asyncio.run(
                mint_guest_passport(
                    server_sig_priv=peer_identity.private_key,
                    server_sig_fp_hex=peer_fp,
                    iss="beta.test",
                    aud="alpha.test",
                    sub=g_uid,
                    username="vis",
                    display_name="Visitor",
                    device_id=g_dev,
                    ik_sig_pub=g_ik.public_key,
                    dk_kem_pub=g_dk.public_key,
                    device_self_sig=g_self_sig,
                    fingerprint_sha384=sig_fingerprint_sha384(g_ik.public_key).hex(),
                    channel_id=ch1_id,
                    ttl_seconds=300,
                )
            )
            ex = client.post("/api/v1/federation/guest/exchange", json={"passport": passport})
            assert ex.status_code == 200, ex.text
            g_token = ex.json()["access_token"]
            g_headers = {"Authorization": f"Bearer {g_token}"}

            # Verify gch claim is embedded in JWT.
            claims = verify_access_token(
                secret_key_bytes=cfg.secret_key_bytes, token=g_token
            )
            assert claims["gch"] == str(ch1_id)

            # Simulate restart by wiping in-memory scopes dict.
            app.state.guest_channel_scopes = {}

            # Guest can only see ch1 in GET /channels and cannot access ch2 or /keys without grant.
            chs = client.get("/api/v1/channels", headers=g_headers)
            assert chs.status_code == 200
            assert [c["id"] for c in chs.json()] == [str(ch1_id)]
            assert client.get(f"/api/v1/channels/{ch2_id}", headers=g_headers).status_code == 403
            assert (
                client.get(f"/api/v1/channels/{ch1_id}/keys", headers=g_headers).status_code == 403
            )
            assert (
                client.get(f"/api/v1/channels/{ch2_id}/keys", headers=g_headers).status_code == 403
            )

            # Create active grant for ch1 with min_epoch > current_key_epoch -> WS must defer it.
            with db.sync_session() as s:
                s.add(
                    FederatedGuestGrant(
                        user_id=g_uid,
                        channel_id=ch1_id,
                        peer_domain="beta.test",
                        min_epoch=2,
                        expires_at=datetime.now(UTC) + timedelta(minutes=10),
                    )
                )
                s.commit()

            auth_res = asyncio.run(_authenticate_token(app, g_token))
            assert auth_res is not None
            assert ch1_id not in auth_res[7]  # deferred because current_key_epoch(1) < min_epoch(2)

            # Now guest has active grant -> /keys on ch1 allowed; ch2 still 403 (scoped).
            assert (
                client.get(f"/api/v1/channels/{ch1_id}/keys", headers=g_headers).status_code == 200
            )
            assert (
                client.get(f"/api/v1/channels/{ch2_id}/keys", headers=g_headers).status_code == 403
            )

            # Guest WS presence frame is ignored and _guest_users cleaned up on final unregister.
            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": g_token})
                auth_ok = ws.receive_json()
                assert auth_ok["type"] == "auth_ok"
                assert str(g_uid).lower() in app.state.ws_hub._guest_users
                ws.send_json({"type": "presence", "status": "dnd"})
                ws.send_json({"type": "ping"})
                pong = ws.receive_json()
                assert pong["type"] == "pong"
                assert app.state.ws_hub.get_presence(g_uid) == "online"
            assert str(g_uid).lower() not in app.state.ws_hub._guest_users

            # Seed an expired grant + envelope and run the 60s reaper.
            with db.sync_session() as s:
                s.execute(
                    text("DELETE FROM federated_guest_grants WHERE user_id = :u"),
                    {"u": g_uid.hex},
                )
                s.add(
                    FederatedGuestGrant(
                        user_id=g_uid,
                        channel_id=ch1_id,
                        peer_domain="beta.test",
                        min_epoch=1,
                        expires_at=datetime.now(UTC) - timedelta(seconds=5),
                    )
                )
                env_aad = build_cek_envelope_aad(
                    str(ch1_id), 1, str(owner["device_id"]), str(g_dev)
                )
                kem_ct = secrets.token_bytes(1120)
                wrapped = secrets.token_bytes(48)
                env_sig = sig_sign(
                    owner["ik"].private_key,
                    env_aad + b"|" + kem_ct + wrapped,
                    domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
                )
                s.add(
                    ChannelKeyEnvelope(
                        channel_id=ch1_id,
                        epoch=1,
                        recipient_device_id=g_dev,
                        sender_device_id=owner["device_id"],
                        kem_ciphertext=kem_ct,
                        wrapped_cek=wrapped,
                        sender_sig=env_sig,
                    )
                )
                s.commit()

            app.state.ws_hub.set_guest_channels(g_uid, "beta.test", {ch1_id})
            summary = asyncio.run(reap_expired_guest_grants(app.state, db.session_factory))
            assert summary["grants_expired"] == 1
            assert summary["channels_affected"] == 1
            assert str(g_uid).lower() not in app.state.ws_hub._guest_users
            assert any(uid == str(g_uid).lower() for _room, uid in lk.removed_calls)

            with db.sync_session() as s:
                assert s.get(FederatedGuestGrant, (g_uid, ch1_id)) is None
                assert s.get(Channel, ch1_id).cek_rotation_pending is True
                envs = s.query(ChannelKeyEnvelope).filter_by(recipient_device_id=g_dev).all()
                assert envs == []
    finally:
        db.dispose()


def test_item3_executor_isolation_saturation_503_and_alembic_0018(tmp_path: Path) -> None:
    assert pqc._ARGON2_EXECUTOR is not pqc._PQC_SIG_EXECUTOR
    assert pqc._ARGON2_EXECUTOR._max_workers == 2

    # Verify bounded Argon2id queue raises CryptoOverloadedError immediately when saturated.
    async def _check_saturation() -> None:
        _, counter = pqc._get_argon2_gate()
        saved = counter[0]
        counter[0] = pqc._ARGON2_MAX_INFLIGHT
        try:
            with pytest.raises(CryptoOverloadedError):
                await pqc.hash_auth_secret_async(b"\x11" * 32)
        finally:
            counter[0] = saved

    asyncio.run(_check_saturation())

    # Verify HTTP 503 + Retry-After: 2 propagates from CryptoOverloadedError.
    app, db, _cfg, _lk = _make_app(tmp_path)
    try:
        with (
            TestClient(app) as client,
            patch(
                "campfire_server.routers.auth.hash_auth_secret_async",
                new=AsyncMock(side_effect=CryptoOverloadedError("busy")),
            ),
        ):
            invite = _seed_invite(db, role="owner")
            salt = secrets.token_bytes(16)
            ik = sig_keygen()
            dk = kem_keygen()
            dev_id = uuid4()
            r = client.post(
                "/api/v1/auth/register",
                json={
                    "invite_code": invite,
                    "username": "overloaded",
                    "display_name": "Overloaded",
                    "auth_salt": _b64(salt),
                    "auth_secret_b64": _b64(b"\x22" * 32),
                    "recovery_salt": _b64(salt),
                    "recovery_auth_secret_b64": _b64(b"\x33" * 32),
                    "device_id": str(dev_id),
                    "device_label_ciphertext": _b64(b"lbl"),
                    "ik_sig_pub": _b64(ik.public_key),
                    "dk_kem_pub": _b64(dk.public_key),
                    "device_self_sig": _b64(
                        sig_sign(
                            ik.private_key,
                            build_device_self_sig_message(dev_id, ik.public_key, dk.public_key),
                            domain_prefix=DEVICE_SELF_SIG_DOMAIN,
                        )
                    ),
                    "key_backup": {
                        "kdf_params_json": DEFAULT_KDF_PARAMS,
                        "password_wrapped_vault": _b64(b"p" * 48),
                        "recovery_wrapped_vault": _b64(b"r" * 48),
                    },
                },
            )
            assert r.status_code == 503
            assert r.headers.get("retry-after") == "2"
    finally:
        db.dispose()

    # Verify Alembic single head 0018, upgrade/downgrade roundtrip, and PG DDL.
    db_file = tmp_path / "alembic_0018.db"
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    script = ScriptDirectory.from_config(alembic_cfg)
    assert script.get_heads() == ["0032_phase22_privacy_and_constellation"]

    command.upgrade(alembic_cfg, "0017_phase9_discovery")
    command.upgrade(alembic_cfg, "head")

    eng = create_engine(f"sqlite:///{db_file}")
    try:
        insp = inspect(eng)
        expected = {
            "users": {
                "ix_users_email_lookup_hmac",
                "ix_users_active_status",
                "ix_users_remote_home_domain",
            },
            "moderation_logs": {"ix_moderation_logs_created_at_desc"},
            "attachments": {"ix_attachments_channel_id"},
            "polls": {"ix_polls_channel_id"},
            "channel_read_states": {"ix_channel_read_states_channel_id"},
            "poll_votes": {"ix_poll_votes_user_id"},
            "message_reactions": {"ix_message_reactions_user_id"},
            "recovery_reset_challenges": {"ix_recovery_reset_challenges_expires_at"},
            "password_reset_tokens": {"ix_password_reset_tokens_expires_at"},
            "account_claim_tokens": {"ix_account_claim_tokens_expires_at"},
            "federation_dm_outbox": {"ix_federation_dm_outbox_status_next_attempt"},
            "federated_guest_grants": {"ix_federated_guest_grants_peer_domain_expires_at"},
        }
        for table, idx_names in expected.items():
            actual = {i["name"] for i in insp.get_indexes(table)}
            assert idx_names.issubset(actual), (table, idx_names - actual)
    finally:
        eng.dispose()

    command.downgrade(alembic_cfg, "0017_phase9_discovery")
    pg_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option("sqlalchemy.url", "postgresql+asyncpg://u:p@localhost/db")
    buf = io.StringIO()
    with redirect_stdout(buf):
        command.upgrade(
            pg_cfg,
            "0017_phase9_discovery:0018_phase91_scalability_indexes",
            sql=True,
        )
    sql = buf.getvalue()
    assert "IF NOT EXISTS" in sql
    assert "WHERE status = 'pending'" in sql
    assert "WHERE is_remote IS TRUE" in sql


def test_item4_outbox_concurrency_db_release_and_ssl_pool(tmp_path: Path) -> None:
    app, db, _cfg, _lk = _make_app(tmp_path)
    open_sessions = 0
    saw_concurrent = False
    active_calls = 0

    @asynccontextmanager
    async def _tracking_sf():
        nonlocal open_sessions
        open_sessions += 1
        raw = SyncSession(bind=db.engine, expire_on_commit=False)
        try:
            yield _AsyncSessionAdapter(raw)
        finally:
            raw.close()
            open_sessions -= 1

    class _ConcurrentFakeClient:
        async def request(self, method: str, url: str, **_kwargs: Any) -> FederationHttpResponse:
            nonlocal active_calls, saw_concurrent
            assert open_sessions == 0, "DB session must be closed before outbound S2S I/O"
            active_calls += 1
            if active_calls >= 2:
                saw_concurrent = True
            await asyncio.sleep(0.05)
            active_calls -= 1
            if url.endswith("/fail"):
                return FederationHttpResponse(status_code=503, headers={}, content=b"down")
            return FederationHttpResponse(status_code=200, headers={}, content=b"{}")

    try:
        with TestClient(app):
            app.state.federation_client = _ConcurrentFakeClient()
            with db.sync_session() as s:
                now = datetime.now(UTC)
                for idx in range(3):
                    s.add(
                        FederationDmOutbox(
                            id=uuid4(),
                            target_domain="beta.test",
                            endpoint_path="/fail" if idx == 2 else "/ok",
                            payload_json={"idx": idx},
                            status="pending",
                            attempts=0,
                            max_attempts=5,
                            next_attempt_at=now - timedelta(seconds=1),
                        )
                    )
                s.commit()

            res = asyncio.run(flush_federation_outbox(app.state, _tracking_sf))
            assert res == {"delivered": 2, "retried": 1, "failed": 0}
            assert saw_concurrent is True

        # Shared SSLContext & bounded pool cache check on HttpFederationClient.
        async def _check_pool() -> None:
            client = HttpFederationClient(max_origins=2)
            t1 = await client._get_transport("a.test", 443, ("93.184.216.34",))
            t2 = await client._get_transport("a.test", 443, ("93.184.216.34",))
            assert t1 is t2
            assert client._ssl_context is not None
            await client._get_transport("b.test", 443, ("93.184.216.34",))
            await client._get_transport("c.test", 443, ("93.184.216.34",))
            assert len(client._transports) == 2
            await client.aclose()
            assert len(client._transports) == 0

        asyncio.run(_check_pool())
    finally:
        db.dispose()


def test_item5_keys_pagination_etag_envelopes_limit_ws_and_guards(tmp_path: Path) -> None:
    app, db, _cfg, _lk = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "alice", role="owner")
            bob = _register_user(client, db, "bob", role="member")
            ch_r = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "keys-ch",
                    "type": "campfire",
                    "federation_access": "federated_public",
                    "creator_device_id": str(owner["device_id"]),
                },
            )
            assert ch_r.status_code == 201
            ch_id = UUID(ch_r.json()["id"])

            # /keys default list + ETag 304 + paginated=true.
            k_list = client.get(f"/api/v1/channels/{ch_id}/keys", headers=owner["headers"])
            assert k_list.status_code == 200
            assert isinstance(k_list.json(), list)
            assert len(k_list.json()) == 2
            etag = k_list.headers.get("etag")
            assert etag

            k_304 = client.get(
                f"/api/v1/channels/{ch_id}/keys",
                headers={**owner["headers"], "If-None-Match": etag},
            )
            assert k_304.status_code == 304

            k_p1 = client.get(
                f"/api/v1/channels/{ch_id}/keys?paginated=true&limit=1",
                headers=owner["headers"],
            )
            assert k_p1.status_code == 200
            p1 = k_p1.json()
            assert p1["has_more"] is True
            assert len(p1["items"]) == 1
            k_p2 = client.get(
                f"/api/v1/channels/{ch_id}/keys?paginated=true&limit=1&after_device_id={p1['next_cursor']}",
                headers=owner["headers"],
            )
            assert k_p2.status_code == 200
            assert len(k_p2.json()["items"]) == 1
            assert k_p2.json()["items"][0]["device_id"] != p1["items"][0]["device_id"]

            # /envelopes/me accepts limit query parameter.
            r_env = client.get(
                f"/api/v1/channels/{ch_id}/envelopes/me?limit=1",
                headers=owner["headers"],
            )
            assert r_env.status_code == 200
            assert r_env.json() == []

            # Custom room rejects mismatching manifest.scene_id BEFORE PQ signature verification.
            with patch(
                "campfire_server.routers.custom_rooms.sig_verify_async",
                new=AsyncMock(side_effect=AssertionError("must not call sig_verify_async")),
            ):
                bad_room = client.post(
                    "/api/v1/admin/custom-rooms",
                    headers=owner["headers"],
                    json={
                        "scene_id": "expected_scene_1",
                        "source": "server_e2ee",
                        "renderer": "2d",
                        "display_name": "Bad",
                        "theme_tag": "forest",
                        "max_occupants": 8,
                        "manifest": {"scene_id": "wrong_scene_2"},
                        "scene_sha384": "a" * 96,
                        "wrapped_fek_b64": _b64(b"\x01" * 48),
                        "nonce_b64": _b64(b"\x02" * 12),
                        "sender_device_id": str(owner["device_id"]),
                        "sender_sig_b64": _b64(
                            sig_sign(
                                owner["ik"].private_key,
                                build_room_pack_sig_payload(
                                    "expected_scene_1",
                                    "server_e2ee",
                                    "2d",
                                    "a" * 96,
                                    None,
                                    manifest={"scene_id": "wrong_scene_2"},
                                    wrapped_fek=b"\x01" * 48,
                                    nonce=b"\x02" * 12,
                                ),
                                domain_prefix=ROOM_PACK_SIG_DOMAIN,
                            )
                        ),
                    },
                )
                assert bad_room.status_code == 422

            # Bot rejected from GET /api/v1/federation/directory.
            _bot_id, _bot_dev, bot_token = _seed_bot(db, ch_id)
            assert (
                client.get(
                    "/api/v1/federation/directory",
                    headers={"Authorization": f"Bearer {bot_token}"},
                ).status_code
                == 403
            )

            # Global jukebox track (channel_id IS NULL) hidden from guest even with ?channel_id=...
            global_track_id = uuid4()
            with db.sync_session() as s:
                s.add(
                    CustomJukeboxTrack(
                        id=global_track_id,
                        channel_id=None,
                        title_ciphertext=b"enc-title",
                        title_nonce=b"\x01" * 12,
                        duration_ms=10000,
                        epoch=1,
                        wrapped_fek=b"\x02" * 48,
                        nonce=b"\x03" * 12,
                        blob_sha384="b" * 96,
                        sender_device_id=owner["device_id"],
                        sender_sig=b"\x04" * 3373,
                        created_by=owner["user_id"],
                    )
                )
                s.add(
                    FederatedPeer(
                        domain="beta.test",
                        base_url="http://beta.test",
                        community_name="Beta",
                        server_sig_public_key=sig_keygen().public_key,
                        fingerprint_sha384="c" * 96,
                        status="peered",
                        allow_campfires=True,
                        allow_text_channels=True,
                        allow_stream_broadcast=False,
                        max_concurrent_guests=5,
                    )
                )
                s.commit()

            guest_user, guest_dev = _seed_shadow_user(
                db, remote_username="jbguest", remote_domain="beta.test"
            )
            with db.sync_session() as s:
                from campfire_server.db.models import Session as DbSession

                sess_id = uuid4()
                s.add(
                    DbSession(
                        id=sess_id,
                        user_id=guest_user.id,
                        device_id=guest_dev,
                        refresh_token_hash=secrets.token_hex(48),
                        token_family_id=uuid4(),
                        expires_at=datetime.now(UTC) + timedelta(minutes=30),
                        last_seen_at=datetime.now(UTC),
                    )
                )
                s.commit()
            g_jwt, _ = create_access_token(
                secret_key_bytes=app.state.settings.secret_key_bytes,
                user_id=guest_user.id,
                device_id=guest_dev,
                session_id=sess_id,
                role="guest",
                ttl_seconds=300,
            )
            r_jb = client.get(
                f"/api/v1/jukebox/tracks?channel_id={ch_id}",
                headers={"Authorization": f"Bearer {g_jwt}"},
            )
            assert r_jb.status_code == 200
            assert r_jb.json() == []

            # Local user still sees global track.
            r_jb_local = client.get(
                f"/api/v1/jukebox/tracks?channel_id={ch_id}",
                headers=bob["headers"],
            )
            assert r_jb_local.status_code == 200
            assert len(r_jb_local.json()) == 1

            # ws_hub.send_to_users pre-serializes once; presence coalescing suppresses bursts.
            hub = AppWsHub()

            class _DummyWs:
                async def send_text(self, _text: str) -> None:
                    pass

                async def close(self, **_kwargs: Any) -> None:
                    pass

            async def _check_ws_hub() -> None:
                c1, _ = hub.register(_DummyWs(), owner["user_id"], owner["device_id"], "j1")  # type: ignore[arg-type]
                c2, _ = hub.register(_DummyWs(), bob["user_id"], bob["device_id"], "j2")  # type: ignore[arg-type]
                with patch("campfire_server.ws_hub.json.dumps", wraps=json.dumps) as dumps_spy:
                    sent = await hub.send_to_users(
                        [owner["user_id"], bob["user_id"]],
                        "cek_envelope_available",
                        {"channel_id": str(ch_id), "epoch": 2},
                    )
                    assert sent == 2
                    assert dumps_spy.call_count == 1
                assert hub.should_broadcast_presence(owner["user_id"], "online") is True
                assert hub.should_broadcast_presence(owner["user_id"], "online") is False
                assert hub.should_broadcast_presence(owner["user_id"], "dnd") is True
                hub.unregister(c1)
                hub.unregister(c2)

            asyncio.run(_check_ws_hub())
    finally:
        db.dispose()


def test_wave3_guest_gch_scope_enforced_across_sub_endpoints(tmp_path: Path) -> None:
    """Guest JWT with gch claim is rejected (403) on other granted channels' sub-endpoints."""
    from campfire_server.db.models import Session as DbSession

    app, db, _cfg, _lk = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "alice", role="owner")
            ch1_resp = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "room-one", "type": "campfire", "is_private": False},
            )
            ch2_resp = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "room-two", "type": "campfire", "is_private": False},
            )
            assert ch1_resp.status_code == 201 and ch2_resp.status_code == 201
            ch1_id = UUID(ch1_resp.json()["id"])
            ch2_id = UUID(ch2_resp.json()["id"])

            guest_user, guest_dev = _seed_shadow_user(
                db, remote_username="scopedguest", remote_domain="beta.test"
            )
            now = datetime.now(UTC)
            sess_id = uuid4()
            with db.sync_session() as s:
                from campfire_server.db.models import ServerSettings

                cfg_row = s.get(ServerSettings, 1)
                if cfg_row is not None:
                    cfg_row.federation_enabled = True
                for cid in (ch1_id, ch2_id):
                    ch_row = s.get(Channel, cid)
                    assert ch_row is not None
                    ch_row.federation_access = "federated_public"
                s.add(
                    FederatedPeer(
                        domain="beta.test",
                        base_url="http://beta.test",
                        community_name="Beta",
                        server_sig_public_key=sig_keygen().public_key,
                        fingerprint_sha384="d" * 96,
                        status="peered",
                        allow_campfires=True,
                        allow_text_channels=True,
                        allow_stream_broadcast=False,
                        max_concurrent_guests=5,
                    )
                )
                s.add(
                    DbSession(
                        id=sess_id,
                        user_id=guest_user.id,
                        device_id=guest_dev,
                        refresh_token_hash=secrets.token_hex(48),
                        token_family_id=uuid4(),
                        expires_at=now + timedelta(minutes=30),
                        last_seen_at=now,
                    )
                )
                for cid in (ch1_id, ch2_id):
                    s.add(
                        FederatedGuestGrant(
                            user_id=guest_user.id,
                            channel_id=cid,
                            peer_domain="beta.test",
                            min_epoch=1,
                            expires_at=now + timedelta(minutes=30),
                        )
                    )
                # Channel-scoped jukebox tracks in both granted channels.
                for cid in (ch1_id, ch2_id):
                    s.add(
                        CustomJukeboxTrack(
                            id=uuid4(),
                            channel_id=cid,
                            title_ciphertext=b"enc-title",
                            title_nonce=b"\x01" * 12,
                            duration_ms=5000,
                            epoch=1,
                            wrapped_fek=b"\x02" * 48,
                            nonce=b"\x03" * 12,
                            blob_sha384="e" * 96,
                            sender_device_id=owner["device_id"],
                            sender_sig=b"\x04" * 3373,
                            created_by=owner["user_id"],
                        )
                    )
                s.commit()

            g_jwt, _ = create_access_token(
                secret_key_bytes=app.state.settings.secret_key_bytes,
                user_id=guest_user.id,
                device_id=guest_dev,
                session_id=sess_id,
                role="guest",
                ttl_seconds=300,
                scoped_channel_id=ch1_id,
            )
            gh = {"Authorization": f"Bearer {g_jwt}"}

            # Scoped channel succeeds on sub-endpoints.
            assert client.get(f"/api/v1/channels/{ch1_id}/messages", headers=gh).status_code == 200
            assert (
                client.get(f"/api/v1/channels/{ch1_id}/envelopes/me", headers=gh).status_code == 200
            )
            assert client.get(f"/api/v1/channels/{ch1_id}/epochs", headers=gh).status_code == 200
            r_jb_ok = client.get(f"/api/v1/jukebox/tracks?channel_id={ch1_id}", headers=gh)
            assert r_jb_ok.status_code == 200
            assert len(r_jb_ok.json()) == 1

            # Other granted channel is rejected with 403 passport_channel_scope_mismatch.
            for method, path, kwargs in (
                ("GET", f"/api/v1/channels/{ch2_id}/messages", {}),
                ("GET", f"/api/v1/channels/{ch2_id}/envelopes/me", {}),
                ("GET", f"/api/v1/channels/{ch2_id}/epochs", {}),
                ("GET", f"/api/v1/jukebox/tracks?channel_id={ch2_id}", {}),
                ("POST", f"/api/v1/channels/{ch2_id}/read", {"json": {}}),
                ("PATCH", f"/api/v1/channels/{ch2_id}/mute", {"json": {"muted": True}}),
            ):
                resp = client.request(method, path, headers=gh, **kwargs)
                assert resp.status_code == 403, (method, path, resp.status_code, resp.text)
                assert resp.json()["detail"] == "passport_channel_scope_mismatch"

            # Unfiltered list endpoints filter strictly to scoped_channel_id.
            r_jb_all = client.get("/api/v1/jukebox/tracks", headers=gh)
            assert r_jb_all.status_code == 200
            assert [t["channel_id"] for t in r_jb_all.json()] == [str(ch1_id)]

            r_rs_all = client.get("/api/v1/read-states", headers=gh)
            assert r_rs_all.status_code == 200
            assert [rs["channel_id"] for rs in r_rs_all.json()] == [str(ch1_id)]
    finally:
        db.dispose()


def test_wave3_paginated_keys_etag_has_more_and_rfc9110_if_none_match(tmp_path: Path) -> None:
    """ETag changes when has_more flips false->true and supports comma-separated If-None-Match."""
    app, db, _cfg, _lk = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "alice", role="owner")
            bob = _register_user(client, db, "bob", role="member")
            ch_id = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "etag-room", "type": "campfire", "is_private": False},
            ).json()["id"]

            # Use a device_id that sorts strictly after both owner and bob's devices.
            max_existing = max(owner["device_id"], bob["device_id"])
            third_dev_id = UUID(int=max_existing.int + 1)

            r1 = client.get(
                f"/api/v1/channels/{ch_id}/keys?paginated=true&limit=2",
                headers=owner["headers"],
            )
            assert r1.status_code == 200
            assert r1.json()["has_more"] is False
            assert r1.json()["next_cursor"] is None
            etag_before = r1.headers["etag"]

            # Comma-separated If-None-Match list and wildcard "*" return 304.
            r_list = client.get(
                f"/api/v1/channels/{ch_id}/keys?paginated=true&limit=2",
                headers={
                    **owner["headers"],
                    "If-None-Match": f'"00000000000000000000000000000000", W/{etag_before}',
                },
            )
            assert r_list.status_code == 304
            r_star = client.get(
                f"/api/v1/channels/{ch_id}/keys?paginated=true&limit=2",
                headers={**owner["headers"], "If-None-Match": "*"},
            )
            assert r_star.status_code == 304

            # Add a 3rd device sorting after page 1's 2 devices: page 1 items stay identical,
            # while has_more flips False -> True and next_cursor becomes non-None.
            ik3 = sig_keygen()
            dk3 = kem_keygen()
            self_sig3 = sig_sign(
                ik3.private_key,
                build_device_self_sig_message(third_dev_id, ik3.public_key, dk3.public_key),
                domain_prefix=DEVICE_SELF_SIG_DOMAIN,
            )
            with db.sync_session() as s:
                s.add(
                    UserIdentityKey(
                        id=uuid4(),
                        user_id=bob["user_id"],
                        device_id=third_dev_id,
                        device_label_ciphertext=b"third",
                        ik_sig_pub=ik3.public_key,
                        dk_kem_pub=dk3.public_key,
                        device_self_sig=self_sig3,
                        fingerprint_sha384=sig_fingerprint_sha384(ik3.public_key).hex(),
                    )
                )
                s.commit()

            r2 = client.get(
                f"/api/v1/channels/{ch_id}/keys?paginated=true&limit=2",
                headers={**owner["headers"], "If-None-Match": etag_before},
            )
            assert r2.status_code == 200
            body2 = r2.json()
            assert body2["has_more"] is True
            assert body2["next_cursor"] is not None
            assert [it["device_id"] for it in body2["items"]] == [
                it["device_id"] for it in r1.json()["items"]
            ]
            assert r2.headers["etag"] != etag_before
    finally:
        db.dispose()


def test_wave3_transport_pool_refcount_defers_evicted_aclose() -> None:
    """Evicted transport stays open until its active in-flight refcount drops to 0."""

    async def _run() -> None:
        pool = HttpFederationClient(max_origins=2)
        closed_events: list[str] = []

        entry_a = await pool._acquire_transport("a.test", 443, ("93.184.216.34",))
        orig_close_a = entry_a.transport.aclose

        async def _tracked_close_a() -> None:
            closed_events.append("a")
            await orig_close_a()

        entry_a.transport.aclose = _tracked_close_a  # type: ignore[method-assign]

        # Acquire B and C so A is evicted while in_flight == 1.
        entry_b = await pool._acquire_transport("b.test", 443, ("93.184.216.35",))
        await pool._release_transport(entry_b)
        entry_c = await pool._acquire_transport("c.test", 443, ("93.184.216.36",))
        await pool._release_transport(entry_c)

        assert entry_a.evicted is True
        assert entry_a.in_flight == 1
        assert closed_events == []
        assert len(pool._transports) == 2

        # Once A finishes, aclose() runs exactly once.
        await pool._release_transport(entry_a)
        assert entry_a.in_flight == 0
        assert closed_events == ["a"]

        await pool.aclose()
        assert closed_events == ["a"]
        assert len(pool._transports) == 0

    asyncio.run(_run())


def test_wave3_attachment_preview_recomputes_existing_bytes_after_lock(tmp_path: Path) -> None:
    """Preview upload recomputes existing_preview_bytes after reacquiring User FOR UPDATE lock."""
    from campfire_server.db.models import Attachment
    from campfire_server.routers import attachments as att_mod

    app, db, cfg, _lk = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "alice", role="owner")
            ch_id = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "att-room", "type": "campfire", "is_private": False},
            ).json()["id"]

            upload_resp = client.post(
                f"/api/v1/channels/{ch_id}/attachments",
                headers={**owner["headers"], "Content-Type": "application/octet-stream"},
                content=b"X" * 100,
            )
            assert upload_resp.status_code == 201, upload_resp.text
            att_id = UUID(upload_resp.json()["attachment_id"])

            orig_stream = att_mod._stream_request_to_temp_file

            async def _stream_with_concurrent_preview(*args: Any, **kwargs: Any):
                # Simulate another request completing a 40-byte preview while we stream.
                preview_path = cfg.uploads_dir / f"{att_id}.preview.enc"
                preview_path.write_bytes(b"P" * 40)
                with db.sync_session() as s:
                    row = s.get(Attachment, att_id)
                    assert row is not None
                    row.preview_uuid_path = f"{att_id}.preview.enc"
                    row.ciphertext_byte_size = 140
                    s.commit()
                return await orig_stream(*args, **kwargs)

            with patch.object(
                att_mod, "_stream_request_to_temp_file", side_effect=_stream_with_concurrent_preview
            ):
                p_resp = client.post(
                    f"/api/v1/attachments/{att_id}/preview",
                    headers={**owner["headers"], "Content-Type": "application/octet-stream"},
                    content=b"Q" * 50,
                )
            assert p_resp.status_code == 201, p_resp.text
            # Must be 140 - 40 + 50 = 150 (NOT stale 140 - 0 + 50 = 190).
            assert p_resp.json()["ciphertext_byte_size"] == 150
    finally:
        db.dispose()


def test_wave3_bots_do_not_accumulate_unread_rows(tmp_path: Path) -> None:
    """_increment_unread_counts excludes bots in both public and private channels."""
    app, db, _cfg, _lk = _make_app(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "alice", role="owner")
            bob = _register_user(client, db, "bob", role="member")
            ch_id = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "bot-unread", "type": "campfire", "is_private": False},
            ).json()["id"]
            bot_id, _bot_dev, _bot_tok = _seed_bot(db, UUID(ch_id))
            with db.sync_session() as s:
                from campfire_server.db.models import ChannelKeyEpoch

                s.add(
                    ChannelKeyEpoch(
                        channel_id=UUID(ch_id),
                        epoch=1,
                        created_by_device_id=owner["device_id"],
                        rotation_reason="bootstrap",
                    )
                )
                s.commit()

            msg_id = uuid4()
            nonce = b"\x01" * 12
            ciphertext = b"opaque-ciphertext"
            aad = pqc.build_message_aad(
                ch_id,
                str(msg_id),
                str(owner["user_id"]),
                1,
                None,
            )
            sender_sig = sig_sign(
                owner["ik"].private_key,
                aad + b"|" + nonce + ciphertext,
                domain_prefix=pqc.MSG_SIG_DOMAIN,
            )
            send_resp = client.post(
                f"/api/v1/channels/{ch_id}/messages",
                headers=owner["headers"],
                json={
                    "id": str(msg_id),
                    "epoch": 1,
                    "nonce": _b64(nonce),
                    "ciphertext": _b64(ciphertext),
                    "sender_device_id": str(owner["device_id"]),
                    "sender_sig": _b64(sender_sig),
                },
            )
            assert send_resp.status_code == 201, send_resp.text

            with db.sync_session() as s:
                ch_row = s.get(Channel, UUID(ch_id))
                assert ch_row is not None and ch_row.last_message_seq == 1
                bot_rs = s.get(ChannelReadState, (bot_id, UUID(ch_id)))
                bob_rs = s.get(ChannelReadState, (bob["user_id"], UUID(ch_id)))
                assert bot_rs is None
                assert bob_rs is None
            bob_rs_list = {
                x["channel_id"]: x
                for x in client.get("/api/v1/read-states", headers=bob["headers"]).json()
            }
            assert bob_rs_list[ch_id]["unread_count"] == 1
    finally:
        db.dispose()

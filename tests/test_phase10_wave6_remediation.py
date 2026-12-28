"""Phase 10 Wave 6 remediation regression tests covering the Three-Pillar Audit findings."""

from __future__ import annotations

import asyncio
import base64
import secrets
import shutil
import subprocess
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    BotChannelGrant,
    BotCommand,
    BridgeBotConfig,
    Channel,
    ChannelKeyEpoch,
    HearthSpark,
    HearthTrace,
    PushSubscription,
    ServerSettings,
    User,
    UserIdentityKey,
    UserNotificationPreferences,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    TRACE_SIG_DOMAIN,
    aead_encrypt,
    build_trace_meta_aad,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomStateManager
from campfire_server.routers.attachments import get_user_used_bytes
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.security.webpush import dispatch_push_wakeups, schedule_push_wakeups
from campfire_server.ws_hub import AppWsHub

_SERVER_ROOT = Path(__file__).resolve().parent.parent
_BASH = shutil.which("bash") or "/bin/bash"
_BOOTSTRAP_SCRIPT = _SERVER_ROOT / "scripts" / "bootstrap_campfire.sh"


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64url(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


class _AsyncSessionAdapter:
    def __init__(self, sync_session: SyncSession) -> None:
        self._s = sync_session

    def get_bind(self) -> Any:
        return self._s.get_bind()

    def add(self, instance: object) -> None:
        self._s.add(instance)

    def add_all(self, instances: Any) -> None:
        self._s.add_all(instances)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.execute(statement, *args, **kwargs)

    async def get(self, entity: Any, ident: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.get(entity, ident, *args, **kwargs)

    async def flush(self) -> None:
        self._s.flush()

    async def commit(self) -> None:
        self._s.commit()

    async def rollback(self) -> None:
        self._s.rollback()

    async def refresh(self, instance: object) -> None:
        self._s.refresh(instance)

    async def delete(self, instance: object) -> None:
        self._s.delete(instance)

    async def close(self) -> None:
        self._s.close()

    @asynccontextmanager
    async def begin_nested(self):
        nested = self._s.begin_nested()
        try:
            yield nested
            self._s.flush()
        except Exception:
            nested.rollback()
            raise


class _SessionContext:
    def __init__(self, engine: Engine) -> None:
        self._engine = engine
        self._session: SyncSession | None = None

    async def __aenter__(self) -> _AsyncSessionAdapter:
        self._session = SyncSession(bind=self._engine, expire_on_commit=False, future=True)
        return _AsyncSessionAdapter(self._session)

    async def __aexit__(self, exc_type: Any, exc: Any, tb: Any) -> None:
        if self._session is None:
            return
        try:
            if exc_type is not None:
                self._session.rollback()
        finally:
            self._session.close()
            self._session = None


def _make_session_factory(engine: Engine):
    def _factory() -> _SessionContext:
        return _SessionContext(engine)

    return _factory


class _FakeWsHub:
    def __init__(self) -> None:
        self.events: list[tuple[str, str, dict[str, Any]]] = []
        self.disconnected: list[tuple[str, int, str]] = []
        self.revoked_bots: list[tuple[str, str]] = []
        self.cleared_subs: list[tuple[str, str]] = []

    def get_presence(self, user_id: Any) -> str:
        return "offline"

    def grant_bot_channel(self, bot_user_id: Any, channel_id: Any) -> None:
        return None

    def revoke_bot_channel(self, bot_user_id: Any, channel_id: Any) -> None:
        self.revoked_bots.append((str(bot_user_id).lower(), str(channel_id).lower()))

    def revoke_guest_channel(self, guest_user_id: Any, channel_id: Any) -> None:
        self.cleared_subs.append((str(guest_user_id).lower(), str(channel_id).lower()))

    def clear_guest_channels(self, guest_user_id: Any) -> None:
        return None

    def clear_channel_subscription(self, user_id: Any, channel_id: Any) -> None:
        self.cleared_subs.append((str(user_id).lower(), str(channel_id).lower()))

    async def disconnect_user(self, user_id: Any, *, code: int = 4403, reason: str = "") -> int:
        self.disconnected.append((str(user_id).lower(), code, reason))
        return 1

    async def broadcast_channel(
        self,
        channel_id: Any,
        member_ids: Any,
        event_type: str,
        payload: dict[str, Any],
        **_kwargs: Any,
    ) -> int:
        self.events.append((f"channel:{channel_id}", event_type, payload))
        return 1

    async def send_to_users(
        self,
        user_ids: Any,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        for uid in user_ids:
            self.events.append((f"user:{uid}", event_type, payload))
        return 1


class _FakeLiveKit:
    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    def mint_join_token(self, **kwargs: Any) -> str:
        return f"lk-token-{kwargs['user_id']}"

    async def remove_participant(self, room_name: str, identity: str) -> None:
        return None

    async def mute_published_track(
        self, room_name: str, identity: str, track_sid: str, muted: bool
    ) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        return None

    def verify_webhook(self, body: str, auth_header: str) -> Any:
        return None

    async def aclose(self) -> None:
        return None


def _build_env(tmp_path: Path, *, user_quota_bytes: int | None = None):
    engine = create_engine(
        "sqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _enable_fk(dbapi_conn: Any, _rec: Any) -> None:
        cur = dbapi_conn.cursor()
        cur.execute("PRAGMA foreign_keys=ON")
        cur.close()

    Base.metadata.create_all(engine)
    sf = _make_session_factory(engine)
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        dev_mode=False,
        require_invite=False,
        secret_key=secrets.token_hex(32),
        livekit_api_key="prod-key",
        livekit_api_secret=secrets.token_hex(24),
        uploads_dir=uploads_dir,
    )
    ws_hub = _FakeWsHub()
    lk = _FakeLiveKit()
    room_state = RoomStateManager()
    app = create_app(
        cfg,
        session_factory=sf,
        livekit_service=lk,
        ws_hub=ws_hub,
        room_state=room_state,
    )
    with SyncSession(engine) as db:
        srv = ServerSettings(
            id=1,
            community_name="Audit Test Hearth",
            require_invite=False,
            server_sig_public_key=app.state.server_identity.public_key,
            user_quota_bytes=user_quota_bytes if user_quota_bytes is not None else 2 * 1024**3,
        )
        db.add(srv)
        db.commit()
    return app, engine, sf, ws_hub, uploads_dir


def _register_user(
    client: TestClient,
    engine: Engine,
    username: str,
    *,
    role: str | None = None,
) -> dict[str, Any]:
    ik = sig_keygen()
    dk = kem_keygen()
    device_id = uuid4()
    self_sig = sig_sign(
        ik.private_key,
        build_device_self_sig_message(device_id, ik.public_key, dk.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    payload = {
        "username": username,
        "display_name": username.title(),
        "auth_salt": _b64(secrets.token_bytes(ARGON2_SALT_LEN)),
        "auth_secret_b64": _b64(secrets.token_bytes(ARGON2_HASH_LEN)),
        "recovery_salt": _b64(secrets.token_bytes(ARGON2_SALT_LEN)),
        "recovery_auth_secret_b64": _b64(secrets.token_bytes(ARGON2_HASH_LEN)),
        "device_id": str(device_id),
        "device_label_ciphertext": _b64(b"device-label-ct-0001"),
        "ik_sig_pub": _b64(ik.public_key),
        "dk_kem_pub": _b64(dk.public_key),
        "device_self_sig": _b64(self_sig),
        "key_backup": {
            "kdf_params_json": DEFAULT_KDF_PARAMS,
            "password_wrapped_vault": _b64(secrets.token_bytes(48)),
            "recovery_wrapped_vault": _b64(secrets.token_bytes(48)),
        },
    }
    resp = client.post("/api/v1/auth/register", json=payload)
    assert resp.status_code == 201, resp.text
    data = resp.json()
    uid = UUID(data["user"]["id"])
    if role is not None:
        with SyncSession(engine) as db:
            u = db.get(User, uid)
            assert u is not None
            u.role = role
            db.commit()
    return {
        "user_id": uid,
        "device_id": device_id,
        "ik": ik,
        "dk": dk,
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
    }


def _create_channel(
    engine: Engine,
    *,
    name: str,
    ch_type: str = "campfire",
    scene_id: str = "retro_forest_camp_2d_v1",
    is_archived: bool = False,
) -> UUID:
    ch_id = uuid4()
    with SyncSession(engine) as db:
        db.add(
            Channel(
                id=ch_id,
                name=name,
                type=ch_type,
                scene_id=scene_id,
                is_private=False,
                is_archived=is_archived,
                current_key_epoch=1,
                max_occupants=8,
            )
        )
        db.add(
            ChannelKeyEpoch(
                channel_id=ch_id,
                epoch=1,
                created_by_device_id=uuid4(),
                rotation_reason="initial",
            )
        )
        db.commit()
    return ch_id


def _sign_trace_payload(
    *,
    channel_id: UUID,
    user: dict[str, Any],
    surface_id: str,
    trace_kind: str,
    expected_blob_bytes: int,
    epoch: int = 1,
) -> dict[str, Any]:
    trace_id = uuid4()
    nonce = secrets.token_bytes(AES256GCM_NONCE_LEN)
    cek = secrets.token_bytes(32)
    aad = build_trace_meta_aad(
        str(channel_id).lower(),
        str(trace_id).lower(),
        surface_id,
        str(user["user_id"]).lower(),
        epoch,
    )
    ct = aead_encrypt(cek, nonce, b'{"kind":"note"}', aad=aad)
    sig_input = aad + b"|" + nonce + ct + b"|" + str(expected_blob_bytes).encode("ascii")
    sig = sig_sign(user["ik"].private_key, sig_input, domain_prefix=TRACE_SIG_DOMAIN)
    return {
        "id": str(trace_id),
        "surface_id": surface_id,
        "trace_kind": trace_kind,
        "epoch": epoch,
        "sender_device_id": str(user["device_id"]),
        "ttl_hours": 48,
        "meta_nonce": _b64(nonce),
        "meta_ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
        "expected_blob_bytes": expected_blob_bytes,
    }


def _valid_surface_id(app: Any, scene_id: str = "retro_forest_camp_2d_v1") -> str:
    ids = sorted(app.state.room_manifests.valid_trace_ids(scene_id))
    assert ids
    return ids[0]


# ---------------------------------------------------------------------------
# H3: bootstrap_campfire.sh input validation & option-injection guard
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "bad_args",
    [
        ["--domain", "evil.com foo.com"],
        ["--domain", "evil.com\nCAMPFIRE_REQUIRE_INVITE=false"],
        ["--domain", "evil.com\rfoo"],
        ["--domain", "-oProxyCommand=id"],
        ["--domain", "a..b.example.com"],
        ["--domain", "bad_host.example.com"],
        ["--community-name", "Bad\nINJECT=1", "--domain", "ok.example.com"],
        ["--community-name", "Bad\rName", "--domain", "ok.example.com"],
        ["--bind-addr", "not-an-ip", "--domain", "ok.example.com"],
        ["--bind-addr", "127.0.0.1\nBAD=1", "--domain", "ok.example.com"],
    ],
)
def test_h3_bootstrap_rejects_injection_inputs(tmp_path: Path, bad_args: list[str]) -> None:
    out_dir = tmp_path / "out"
    res = subprocess.run(  # noqa: S603
        [
            _BASH,
            str(_BOOTSTRAP_SCRIPT),
            "--mode",
            "acme",
            "--non-interactive",
            "--dry-run",
            "--output-dir",
            str(out_dir),
            *bad_args,
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode != 0, f"expected rejection for {bad_args}, got stdout={res.stdout}"
    assert not (out_dir / ".env").exists()


@pytest.mark.parametrize("good_domain", ["chat.example.com", "192.168.1.10", "[::1]"])
def test_h3_bootstrap_accepts_valid_domains_and_uses_end_of_options(
    tmp_path: Path, good_domain: str
) -> None:
    out_dir = tmp_path / f"out-{secrets.token_hex(4)}"
    res = subprocess.run(  # noqa: S603
        [
            _BASH,
            str(_BOOTSTRAP_SCRIPT),
            "--mode",
            "lan",
            "--domain",
            good_domain,
            "--bind-addr",
            "127.0.0.1",
            "--non-interactive",
            "--dry-run",
            "--output-dir",
            str(out_dir),
        ],
        capture_output=True,
        text=True,
        check=False,
    )
    assert res.returncode == 0, res.stderr
    assert (out_dir / ".env").exists()
    script_text = _BOOTSTRAP_SCRIPT.read_text(encoding="utf-8")
    assert '-- "${DOMAIN}"' in script_text


# ---------------------------------------------------------------------------
# H4 / QA #4: auth cache invalidation on rooms kick/ban & refresh replay
# ---------------------------------------------------------------------------


def test_h4_rooms_ban_invalidates_auth_cache_and_cleans_spark_and_push(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, engine, _sf, _ws, _uploads = _build_env(tmp_path)
    invalidated: list[str] = []
    from campfire_server.routers import rooms as rooms_mod

    orig_invalidate = rooms_mod.invalidate_auth_cache

    def _spy(target: Any, *, user_id: Any = None, device_id: Any = None) -> None:
        invalidated.append(str(user_id))
        orig_invalidate(target, user_id=user_id, device_id=device_id)

    monkeypatch.setattr(rooms_mod, "invalidate_auth_cache", _spy)

    with TestClient(app) as client:
        owner = _register_user(client, engine, "owner_h4", role="owner")
        target = _register_user(client, engine, "target_h4")
        ch_id = _create_channel(engine, name="hearth-h4")

        with SyncSession(engine) as db:
            db.add(
                HearthSpark(
                    id=uuid4(),
                    user_id=target["user_id"],
                    channel_id=ch_id,
                    eta_minutes=15,
                    created_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(minutes=30),
                )
            )
            db.add(
                PushSubscription(
                    id=uuid4(),
                    user_id=target["user_id"],
                    device_id=target["device_id"],
                    kind="unifiedpush",
                    endpoint_url="https://push.example.com/u/h4",
                    created_at=datetime.now(UTC),
                )
            )
            db.commit()

        # Populate auth cache for target.
        me_resp = client.get("/api/v1/auth/me", headers=_bearer(target["access_token"]))
        assert me_resp.status_code == 200

        ban_resp = client.post(
            f"/api/v1/channels/{ch_id}/moderation/kick",
            json={"target_user_id": str(target["user_id"]), "ban": True},
            headers=_bearer(owner["access_token"]),
        )
        assert ban_resp.status_code == 200, ban_resp.text
        assert str(target["user_id"]) in invalidated

        # Target's cached bearer token must immediately be rejected post-ban.
        after_resp = client.get("/api/v1/auth/me", headers=_bearer(target["access_token"]))
        assert after_resp.status_code == 401

        with SyncSession(engine) as db:
            assert (
                db.execute(
                    select(HearthSpark).where(HearthSpark.user_id == target["user_id"])
                ).scalar_one_or_none()
                is None
            )
            assert (
                db.execute(
                    select(PushSubscription).where(PushSubscription.user_id == target["user_id"])
                ).scalar_one_or_none()
                is None
            )


def test_h4_refresh_replay_invalidates_auth_cache(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, engine, _sf, _ws, _uploads = _build_env(tmp_path)
    invalidated: list[str] = []
    from campfire_server.routers import auth as auth_mod

    orig_invalidate = auth_mod.invalidate_auth_cache

    def _spy(target: Any, *, user_id: Any = None, device_id: Any = None) -> None:
        invalidated.append(str(user_id))
        orig_invalidate(target, user_id=user_id, device_id=device_id)

    monkeypatch.setattr(auth_mod, "invalidate_auth_cache", _spy)

    with TestClient(app) as client:
        user = _register_user(client, engine, "replay_h4")
        old_refresh = user["refresh_token"]

        r1 = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
        assert r1.status_code == 200, r1.text
        new_access = r1.json()["access_token"]

        # Prime auth cache with rotated access token.
        assert client.get("/api/v1/auth/me", headers=_bearer(new_access)).status_code == 200
        invalidated.clear()

        # Replaying old refresh token must revoke family AND invalidate auth cache.
        r2 = client.post("/api/v1/auth/refresh", json={"refresh_token": old_refresh})
        assert r2.status_code == 401
        assert str(user["user_id"]) in invalidated
        assert client.get("/api/v1/auth/me", headers=_bearer(new_access)).status_code == 401


# ---------------------------------------------------------------------------
# QA #3: DELETE /api/v1/admin/bots/{bot_id}/bridge revokes grants & rotates CEK
# ---------------------------------------------------------------------------


def test_qa3_delete_bot_bridge_revokes_grants_and_emits_cek_rotation(tmp_path: Path) -> None:
    app, engine, _sf, ws_hub, _uploads = _build_env(tmp_path)
    with TestClient(app) as client:
        owner = _register_user(client, engine, "owner_qa3", role="owner")
        ch_id = _create_channel(engine, name="bridge-room", ch_type="text")

        create_bot = client.post(
            "/api/v1/admin/bots",
            json={"username": "irc_bridge", "display_name": "IRC Bridge"},
            headers=_bearer(owner["access_token"]),
        )
        assert create_bot.status_code == 201, create_bot.text
        bot_id = UUID(create_bot.json()["bot"]["id"])

        put_bridge = client.put(
            f"/api/v1/admin/bots/{bot_id}/bridge",
            json={"network": "irc", "network_label": "Libera"},
            headers=_bearer(owner["access_token"]),
        )
        assert put_bridge.status_code == 200, put_bridge.text

        grant = client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{ch_id}",
            headers=_bearer(owner["access_token"]),
        )
        assert grant.status_code in (200, 201), grant.text

        with SyncSession(engine) as db:
            db.add(
                BotCommand(
                    id=uuid4(),
                    bot_user_id=bot_id,
                    channel_id=ch_id,
                    name="sync",
                    description="Sync bridge",
                )
            )
            db.commit()

        ws_hub.events.clear()
        del_resp = client.delete(
            f"/api/v1/admin/bots/{bot_id}/bridge",
            headers=_bearer(owner["access_token"]),
        )
        assert del_resp.status_code == 204, del_resp.text

        with SyncSession(engine) as db:
            assert db.get(BridgeBotConfig, bot_id) is None
            assert db.get(BotChannelGrant, (bot_id, ch_id)) is None
            assert (
                db.execute(
                    select(BotCommand).where(
                        BotCommand.bot_user_id == bot_id, BotCommand.channel_id == ch_id
                    )
                ).scalar_one_or_none()
                is None
            )
            ch = db.get(Channel, ch_id)
            assert ch is not None and ch.cek_rotation_pending is True

        assert (str(bot_id).lower(), str(ch_id).lower()) in ws_hub.revoked_bots
        rot_events = [e for e in ws_hub.events if e[1] == "cek_rotation_required"]
        assert len(rot_events) == 1
        assert rot_events[0][2]["reason"] == "bot_removed"
        assert rot_events[0][2]["excluded_user_id"] == str(bot_id)
        upd_events = [e for e in ws_hub.events if e[1] == "channel_updated"]
        assert len(upd_events) == 1
        assert upd_events[0][2]["channel"]["active_bridges"] == []


# ---------------------------------------------------------------------------
# M4 / M5 / QA #7 / L4: Traces headers, archive guard, quota reservation, race
# ---------------------------------------------------------------------------


def test_m4_m5_qa7_l4_traces_and_sparks_remediation(tmp_path: Path) -> None:
    app, engine, sf, ws_hub, uploads_dir = _build_env(tmp_path, user_quota_bytes=2048)
    with TestClient(app) as client:
        user = _register_user(client, engine, "trace_user")
        ch_id = _create_channel(engine, name="trace-camp")
        arch_id = _create_channel(engine, name="old-camp", is_archived=True)
        surf = _valid_surface_id(app)

        # L4: Sparks rejected on archived channel.
        spark_resp = client.post(
            "/api/v1/sparks",
            json={"channel_id": str(arch_id), "eta_minutes": 10},
            headers=_bearer(user["access_token"]),
        )
        assert spark_resp.status_code == 403
        assert spark_resp.json()["detail"] == "channel_archived"

        # M5: Pending trace expected_blob_bytes counts toward quota (2048 cap).
        t1_payload = _sign_trace_payload(
            channel_id=ch_id,
            user=user,
            surface_id=surf,
            trace_kind="pin_image",
            expected_blob_bytes=1200,
        )
        r1 = client.post(
            f"/api/v1/channels/{ch_id}/traces",
            json=t1_payload,
            headers=_bearer(user["access_token"]),
        )
        assert r1.status_code == 201, r1.text
        trace_id = UUID(r1.json()["id"])

        async def _check_quota() -> tuple[int, int]:
            async with sf() as db:
                incl = await get_user_used_bytes(db, user["user_id"])
                excl = await get_user_used_bytes(db, user["user_id"], exclude_trace_id=trace_id)
                return incl, excl

        incl, excl = asyncio.run(_check_quota())
        assert incl == 1200
        assert excl == 0

        # Second pending trace of 1000 B exceeds 2048 B quota.
        t2_payload = _sign_trace_payload(
            channel_id=ch_id,
            user=user,
            surface_id=surf,
            trace_kind="pin_image",
            expected_blob_bytes=1000,
        )
        r2 = client.post(
            f"/api/v1/channels/{ch_id}/traces",
            json=t2_payload,
            headers=_bearer(user["access_token"]),
        )
        assert r2.status_code == 507

        # Upload blob for t1 succeeds (does NOT double-count itself) and emits trace_updated.
        blob_bytes = secrets.token_bytes(1200)
        ws_hub.events.clear()
        up1 = client.put(
            f"/api/v1/channels/{ch_id}/traces/{trace_id}/blob",
            content=blob_bytes,
            headers={**_bearer(user["access_token"]), "Content-Type": "application/octet-stream"},
        )
        assert up1.status_code == 200, up1.text
        assert up1.json()["blob_uploaded"] is True
        assert any(ev[1] == "trace_updated" for ev in ws_hub.events)

        # Duplicate upload returns 409 and does NOT unlink winner's blob file.
        up2 = client.put(
            f"/api/v1/channels/{ch_id}/traces/{trace_id}/blob",
            content=blob_bytes,
            headers={**_bearer(user["access_token"]), "Content-Type": "application/octet-stream"},
        )
        assert up2.status_code == 409
        final_blob_path = uploads_dir / "traces" / f"{trace_id}.enc"
        assert final_blob_path.is_file()
        assert final_blob_path.read_bytes() == blob_bytes

        # M4: Download includes Content-Disposition: attachment; filename="blob.enc".
        dl = client.get(
            f"/api/v1/channels/{ch_id}/traces/{trace_id}/blob",
            headers=_bearer(user["access_token"]),
        )
        assert dl.status_code == 200
        assert dl.headers["content-disposition"] == 'attachment; filename="blob.enc"'
        assert dl.content == blob_bytes

        # M4: Direct blob upload to an archived channel is rejected with 403 channel_archived.
        arch_trace_id = uuid4()
        with SyncSession(engine) as db:
            db.add(
                HearthTrace(
                    id=arch_trace_id,
                    channel_id=arch_id,
                    author_id=user["user_id"],
                    sender_device_id=user["device_id"],
                    surface_id=surf,
                    trace_kind="pin_image",
                    epoch=1,
                    meta_nonce=secrets.token_bytes(12),
                    meta_ciphertext=secrets.token_bytes(32),
                    sender_sig=secrets.token_bytes(3373),
                    expected_blob_bytes=64,
                    ciphertext_byte_size=0,
                    blob_uploaded=False,
                    created_at=datetime.now(UTC),
                    expires_at=datetime.now(UTC) + timedelta(hours=24),
                )
            )
            db.commit()
        up_arch = client.put(
            f"/api/v1/channels/{arch_id}/traces/{arch_trace_id}/blob",
            content=secrets.token_bytes(64),
            headers=_bearer(user["access_token"]),
        )
        assert up_arch.status_code == 403
        assert up_arch.json()["detail"] == "channel_archived"


# ---------------------------------------------------------------------------
# M8: Push subscription rejects unowned or revoked device_id
# ---------------------------------------------------------------------------


def test_m8_push_subscription_validates_device_ownership(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    app, engine, _sf, _ws, _uploads = _build_env(tmp_path)
    from campfire_server.routers import hearth as hearth_mod

    monkeypatch.setattr(
        hearth_mod,
        "validate_push_endpoint",
        lambda url, **_kw: (url, ("93.184.216.34",)),
    )

    with TestClient(app) as client:
        alice = _register_user(client, engine, "alice_m8")
        bob = _register_user(client, engine, "bob_m8")

        # Unowned device_id (Bob's) -> 400.
        r_bob = client.post(
            "/api/v1/push/subscriptions",
            json={
                "kind": "unifiedpush",
                "endpoint_url": "https://push.example.com/alice/1",
                "device_id": str(bob["device_id"]),
            },
            headers=_bearer(alice["access_token"]),
        )
        assert r_bob.status_code == 400

        # Unknown device_id -> 400.
        r_rand = client.post(
            "/api/v1/push/subscriptions",
            json={
                "kind": "unifiedpush",
                "endpoint_url": "https://push.example.com/alice/2",
                "device_id": str(uuid4()),
            },
            headers=_bearer(alice["access_token"]),
        )
        assert r_rand.status_code == 400

        # Revoked own device_id -> 400.
        revoked_dev = uuid4()
        with SyncSession(engine) as db:
            db.add(
                UserIdentityKey(
                    id=uuid4(),
                    user_id=alice["user_id"],
                    device_id=revoked_dev,
                    device_label_ciphertext=b"revoked-dev-ct",
                    ik_sig_pub=alice["ik"].public_key,
                    dk_kem_pub=alice["dk"].public_key,
                    device_self_sig=secrets.token_bytes(3373),
                    fingerprint_sha384="0" * 96,
                    revoked_at=datetime.now(UTC),
                )
            )
            db.commit()
        r_rev = client.post(
            "/api/v1/push/subscriptions",
            json={
                "kind": "unifiedpush",
                "endpoint_url": "https://push.example.com/alice/3",
                "device_id": str(revoked_dev),
            },
            headers=_bearer(alice["access_token"]),
        )
        assert r_rev.status_code == 400

        # Omitted device_id binds to auth.device_id.
        r_ok = client.post(
            "/api/v1/push/subscriptions",
            json={
                "kind": "unifiedpush",
                "endpoint_url": "https://push.example.com/alice/4",
            },
            headers=_bearer(alice["access_token"]),
        )
        assert r_ok.status_code == 201, r_ok.text
        assert r_ok.json()["device_id"] == str(alice["device_id"])


# ---------------------------------------------------------------------------
# M1: Bounded concurrency & tracked background scheduling in webpush.py
# ---------------------------------------------------------------------------


def test_m1_webpush_concurrency_bound_and_background_scheduling(tmp_path: Path) -> None:
    app, engine, sf, _ws, _uploads = _build_env(tmp_path)
    target_ids: list[UUID] = []
    with SyncSession(engine) as db:
        for i in range(20):
            uid = uuid4()
            target_ids.append(uid)
            db.add(
                User(
                    id=uid,
                    username=f"push_u_{i}",
                    home_domain="campfire.local",
                    display_name=f"Push {i}",
                    role="member",
                    status="active",
                    auth_salt=secrets.token_bytes(ARGON2_SALT_LEN),
                    password_hash=secrets.token_bytes(ARGON2_HASH_LEN),
                    recovery_salt=secrets.token_bytes(ARGON2_SALT_LEN),
                    recovery_auth_hash=secrets.token_bytes(ARGON2_HASH_LEN),
                )
            )
            db.flush()
            db.add(
                UserNotificationPreferences(
                    user_id=uid,
                    push_enabled=True,
                    notify_sparks=True,
                )
            )
            ua_priv = ec.generate_private_key(ec.SECP256R1())
            ua_pub = ua_priv.public_key().public_bytes(
                encoding=serialization.Encoding.X962,
                format=serialization.PublicFormat.UncompressedPoint,
            )
            db.add(
                PushSubscription(
                    id=uuid4(),
                    user_id=uid,
                    device_id=None,
                    kind="webpush",
                    endpoint_url=f"https://push.example.com/sub/{i}",
                    p256dh_b64=_b64url(ua_pub),
                    auth_b64=_b64url(secrets.token_bytes(16)),
                    created_at=datetime.now(UTC),
                )
            )
        db.commit()

    active = 0
    max_active = 0

    class _CountingTransport(httpx.AsyncBaseTransport):
        async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
            nonlocal active, max_active
            active += 1
            if active > max_active:
                max_active = active
            try:
                await asyncio.sleep(0.02)
                return httpx.Response(201)
            finally:
                active -= 1

    app.state.push_http_transport = _CountingTransport()

    async def _run() -> int:
        sent = await dispatch_push_wakeups(
            app.state,
            sf,
            target_user_ids=target_ids,
            trigger_kind="spark",
        )
        task = schedule_push_wakeups(
            app.state,
            sf,
            target_user_ids=target_ids[:2],
            trigger_kind="spark",
        )
        assert task is not None
        assert task in app.state._push_tasks
        bg_sent = await task
        await asyncio.sleep(0)
        assert task not in app.state._push_tasks
        assert bg_sent == 2
        return sent

    assert asyncio.run(_run()) == 20
    assert max_active <= 8


# ---------------------------------------------------------------------------
# L2 / L3 / M7: WS subscription clearing, Caddyfile 6MB cap, cloud-init umask
# ---------------------------------------------------------------------------


def test_l2_l3_m7_hygiene_invariants() -> None:
    hub = AppWsHub()
    uid, ch_id = uuid4(), uuid4()

    class _DummyWs:
        pass

    conn, _ = hub.register(_DummyWs(), uid, uuid4(), "jti-1")  # type: ignore[arg-type]
    hub.subscribe_channel(conn, ch_id)
    assert str(ch_id).lower() in hub._channel_subscribers
    hub.clear_channel_subscription(uid, ch_id)
    assert str(ch_id).lower() not in hub._channel_subscribers
    assert conn not in hub._conn_channel

    for name in ("Caddyfile", "Caddyfile.dev", "Caddyfile.lan", "Caddyfile.tailscale"):
        text = (_SERVER_ROOT / name).read_text(encoding="utf-8")
        assert "max_size 6MB" in text, f"{name} missing 6MB cap for trace blob uploads"

    for name in (
        "ubuntu-debian.yaml",
        "hetzner.yaml",
        "digitalocean.yaml",
        "tailscale-node.yaml",
    ):
        text = (_SERVER_ROOT / "deploy" / "cloud-init" / name).read_text(encoding="utf-8")
        assert "umask 077 && install -m 600 /dev/null /root/campfire-bootstrap.log" in text, name

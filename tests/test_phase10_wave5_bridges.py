"""Phase 10 Wave 5 tests: Sidecar bridge bot metadata, RBAC, active_bridges badges,
channel grant/revoke CEK rotation, and Docker Compose --profile bridge configuration.
"""

from __future__ import annotations

import base64
import json
import os
import secrets
import shutil
import subprocess
from contextlib import asynccontextmanager
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import yaml
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, inspect
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Base,
    BridgeBotConfig,
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    DmParticipant,
    DmThread,
    User,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    MSG_SIG_DOMAIN,
    aead_encrypt,
    build_message_aad,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomStateManager
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _b64(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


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
        self._session = SyncSession(self._engine, expire_on_commit=False)
        return _AsyncSessionAdapter(self._session)

    async def __aexit__(self, _exc_type: Any, _exc: Any, _tb: Any) -> None:
        if self._session is not None:
            self._session.close()


class _FakeWsHub:
    def __init__(self) -> None:
        self.events: list[tuple[str, dict[str, Any]]] = []
        self.granted: set[tuple[UUID, UUID]] = set()
        self.disconnected: list[tuple[UUID, int, str]] = []

    def grant_bot_channel(self, bot_id: UUID, channel_id: UUID) -> None:
        self.granted.add((bot_id, channel_id))

    def revoke_bot_channel(self, bot_id: UUID, channel_id: UUID) -> None:
        self.granted.discard((bot_id, channel_id))

    def clear_bot_channels(self, bot_id: UUID) -> None:
        self.granted = {pair for pair in self.granted if pair[0] != bot_id}

    async def broadcast_channel(
        self,
        channel_id: UUID,
        member_ids: set[str] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | None = None,
    ) -> None:
        self.events.append((event_type, payload))

    async def broadcast_users(
        self,
        user_ids: set[str],
        event_type: str,
        payload: dict[str, Any],
    ) -> None:
        self.events.append((event_type, payload))

    async def disconnect_user(
        self, user_id: UUID, code: int = 4401, reason: str = ""
    ) -> None:
        self.disconnected.append((user_id, code, reason))


def _build_env(tmp_path: Path):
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

    def _sf() -> _SessionContext:
        return _SessionContext(engine)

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
    app = create_app(
        cfg,
        session_factory=_sf,
        room_state=RoomStateManager(),
        ws_hub=ws_hub,
    )
    return app, engine, ws_hub


def _register_user(
    client: TestClient,
    username: str,
    *,
    role_override: tuple[Engine, str] | None = None,
) -> dict[str, Any]:
    ik_kp = sig_keygen()
    dk_kp = kem_keygen()
    device_id = str(uuid4())
    self_sig = sig_sign(
        ik_kp.private_key,
        build_device_self_sig_message(device_id, ik_kp.public_key, dk_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "auth_secret_b64": _b64(os.urandom(ARGON2_HASH_LEN)),
            "recovery_salt": _b64(os.urandom(ARGON2_SALT_LEN)),
            "recovery_auth_secret_b64": _b64(os.urandom(ARGON2_HASH_LEN)),
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"device-label-ct-0001"),
            "ik_sig_pub": _b64(ik_kp.public_key),
            "dk_kem_pub": _b64(dk_kp.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(os.urandom(48)),
                "recovery_wrapped_vault": _b64(os.urandom(48)),
            },
        },
    )
    assert resp.status_code == 201, resp.text
    data = resp.json()
    if role_override is not None:
        engine, new_role = role_override
        with SyncSession(engine) as s:
            u = s.get(User, UUID(data["user"]["id"]))
            assert u is not None
            u.role = new_role
            s.commit()
    return {
        "user_id": data["user"]["id"],
        "username": username,
        "access_token": data["access_token"],
        "device_id": device_id,
        "ik_kp": ik_kp,
        "dk_kp": dk_kp,
    }


def _register_bot_device(client: TestClient, bot_token: str, device_id: str) -> dict[str, Any]:
    ik_kp = sig_keygen()
    dk_kp = kem_keygen()
    self_sig = sig_sign(
        ik_kp.private_key,
        build_device_self_sig_message(device_id, ik_kp.public_key, dk_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    resp = client.post(
        "/api/v1/keys/devices",
        headers=_bearer(bot_token),
        json={
            "device_id": device_id,
            "device_label_ciphertext": _b64(b"bridge-sidecar-ct"),
            "ik_sig_pub": _b64(ik_kp.public_key),
            "dk_kem_pub": _b64(dk_kp.public_key),
            "device_self_sig": _b64(self_sig),
        },
    )
    assert resp.status_code == 201, resp.text
    return {"device_id": device_id, "ik_kp": ik_kp, "dk_kp": dk_kp}


def _sign_msg(
    sender_user_id: str,
    sender_device_id: str,
    ik_priv: bytes,
    channel_id: str,
    *,
    plaintext: bytes = b"bridged payload",
) -> dict[str, Any]:
    mid = str(uuid4())
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    aad = build_message_aad(channel_id, mid, sender_user_id, 1, None)
    ct = aead_encrypt(os.urandom(32), nonce, plaintext, aad)
    sig = sig_sign(ik_priv, aad + b"|" + nonce + ct, domain_prefix=MSG_SIG_DOMAIN)
    return {
        "id": mid,
        "sender_device_id": sender_device_id,
        "epoch": 1,
        "reply_to_id": None,
        "message_type": "default",
        "nonce": _b64(nonce),
        "ciphertext": _b64(ct),
        "sender_sig": _b64(sig),
    }


def _seed_dm_channel(engine: Engine, user_ids: list[str]) -> str:
    cid = uuid4()
    with SyncSession(engine) as s:
        s.add(
            Channel(
                id=cid,
                name="dm",
                type="dm",
                is_private=True,
                current_key_epoch=1,
            )
        )
        s.flush()
        s.add(
            ChannelKeyEpoch(
                channel_id=cid,
                epoch=1,
                created_by_device_id=uuid4(),
                rotation_reason="initial",
            )
        )
        s.add(DmThread(id=cid, is_group=False, pair_key=f"{cid}:dm"))
        s.flush()
        for uid in user_ids:
            s.add(
                DmParticipant(
                    dm_thread_id=cid,
                    user_id=UUID(uid),
                    peer_handle="peer@campfire.local",
                )
            )
            s.add(ChannelMember(channel_id=cid, user_id=UUID(uid)))
        s.commit()
    return str(cid)


# ---------------------------------------------------------------------------
# 1. Alembic migration & server capability
# ---------------------------------------------------------------------------


def test_alembic_0024_single_head_and_roundtrip(tmp_path: Path) -> None:
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(alembic_cfg)
    assert script.get_heads() == ["0032_phase22_privacy_and_constellation"]

    db_path = tmp_path / "mig_0024.db"
    db_url = f"sqlite:///{db_path}"
    alembic_cfg.set_main_option("sqlalchemy.url", db_url)
    command.upgrade(alembic_cfg, "head")

    eng = create_engine(db_url)
    insp = inspect(eng)
    assert "bridge_bot_configs" in insp.get_table_names()
    cols = {c["name"] for c in insp.get_columns("bridge_bot_configs")}
    assert cols == {"bot_user_id", "network", "network_label", "created_at", "updated_at"}
    eng.dispose()

    command.downgrade(alembic_cfg, "0023_phase10_wave4_archived_channels")
    eng2 = create_engine(db_url)
    assert "bridge_bot_configs" not in inspect(eng2).get_table_names()
    eng2.dispose()


def test_server_info_advertises_sidecar_bridges(tmp_path: Path) -> None:
    app, _eng, _hub = _build_env(tmp_path)
    with TestClient(app) as client:
        resp = client.get("/api/v1/info")
        assert resp.status_code == 200
        assert "sidecar_bridges" in resp.json()["capabilities"]


# ---------------------------------------------------------------------------
# 2. Bridge bot CRUD, validation & BotListItem.bridge
# ---------------------------------------------------------------------------


def test_bridge_bot_creation_validation_and_crud(tmp_path: Path) -> None:
    app, engine, _ws_hub = _build_env(tmp_path)
    with TestClient(app) as client:
        owner = _register_user(client, "owner", role_override=(engine, "owner"))
        member = _register_user(client, "member")

        # Reject invalid bridge_network (422)
        r_bad_net = client.post(
            "/api/v1/admin/bots",
            headers=_bearer(owner["access_token"]),
            json={
                "username": "bad-bridge",
                "display_name": "Bad Bridge",
                "bridge_network": "slack",
            },
        )
        assert r_bad_net.status_code == 422

        # Reject bridge_label without bridge_network (422)
        r_orphan_label = client.post(
            "/api/v1/admin/bots",
            headers=_bearer(owner["access_token"]),
            json={
                "username": "orphan-label",
                "display_name": "Orphan Label",
                "bridge_label": "Custom",
            },
        )
        assert r_orphan_label.status_code == 422

        # Reject whitespace-only bridge_label (422)
        r_blank_label = client.post(
            "/api/v1/admin/bots",
            headers=_bearer(owner["access_token"]),
            json={
                "username": "blank-label",
                "display_name": "Blank Label",
                "bridge_network": "matrix",
                "bridge_label": "   ",
            },
        )
        assert r_blank_label.status_code == 422

        # Create all 4 supported bridge networks with default labels
        expected_labels = {
            "matrix": "Matrix",
            "xmpp": "XMPP",
            "discord": "Discord",
            "irc": "IRC",
        }
        created_ids: dict[str, str] = {}
        for net, default_label in expected_labels.items():
            r_create = client.post(
                "/api/v1/admin/bots",
                headers=_bearer(owner["access_token"]),
                json={
                    "username": f"bridge-{net}",
                    "display_name": f"{default_label} Relay",
                    "bridge_network": net,
                },
            )
            assert r_create.status_code == 201, r_create.text
            body = r_create.json()
            created_ids[net] = body["bot"]["id"]
            assert body["bridge"] == {
                "bot_user_id": body["bot"]["id"],
                "username": f"bridge-{net}",
                "display_name": f"{default_label} Relay",
                "network": net,
                "network_label": default_label,
            }

        # Create plain bot, then attach bridge via PUT and remove via DELETE
        r_plain = client.post(
            "/api/v1/admin/bots",
            headers=_bearer(owner["access_token"]),
            json={"username": "plain-bot", "display_name": "Plain Bot"},
        )
        assert r_plain.status_code == 201
        assert r_plain.json()["bridge"] is None
        plain_id = r_plain.json()["bot"]["id"]

        # Member forbidden on PUT/DELETE bridge
        r_forbid_put = client.put(
            f"/api/v1/admin/bots/{plain_id}/bridge",
            headers=_bearer(member["access_token"]),
            json={"network": "matrix"},
        )
        assert r_forbid_put.status_code == 403
        r_forbid_del = client.delete(
            f"/api/v1/admin/bots/{plain_id}/bridge",
            headers=_bearer(member["access_token"]),
        )
        assert r_forbid_del.status_code == 403

        # DELETE before configured -> 404
        r_del_missing = client.delete(
            f"/api/v1/admin/bots/{plain_id}/bridge",
            headers=_bearer(owner["access_token"]),
        )
        assert r_del_missing.status_code == 404

        # PUT rejects extra fields (422)
        r_extra = client.put(
            f"/api/v1/admin/bots/{plain_id}/bridge",
            headers=_bearer(owner["access_token"]),
            json={"network": "irc", "secret": "nope"},
        )
        assert r_extra.status_code == 422

        # PUT creates bridge config with custom label
        r_put = client.put(
            f"/api/v1/admin/bots/{plain_id}/bridge",
            headers=_bearer(owner["access_token"]),
            json={"network": "matrix", "network_label": "Libera Matrix"},
        )
        assert r_put.status_code == 200, r_put.text
        assert r_put.json() == {
            "bot_user_id": plain_id,
            "username": "plain-bot",
            "display_name": "Plain Bot",
            "network": "matrix",
            "network_label": "Libera Matrix",
        }

        # PUT updates existing config using default label when network_label omitted
        r_put2 = client.put(
            f"/api/v1/admin/bots/{plain_id}/bridge",
            headers=_bearer(owner["access_token"]),
            json={"network": "irc"},
        )
        assert r_put2.status_code == 200
        assert r_put2.json()["network"] == "irc"
        assert r_put2.json()["network_label"] == "IRC"

        # GET /admin/bots returns bridge badge on BotListItem
        r_list = client.get("/api/v1/admin/bots", headers=_bearer(owner["access_token"]))
        assert r_list.status_code == 200
        by_id = {item["bot"]["id"]: item for item in r_list.json()}
        for net, default_label in expected_labels.items():
            assert by_id[created_ids[net]]["bridge"]["network"] == net
            assert by_id[created_ids[net]]["bridge"]["network_label"] == default_label
        assert by_id[plain_id]["bridge"]["network"] == "irc"

        # DELETE removes config and list reflects bridge=None
        r_del = client.delete(
            f"/api/v1/admin/bots/{plain_id}/bridge",
            headers=_bearer(owner["access_token"]),
        )
        assert r_del.status_code == 204
        r_list2 = client.get("/api/v1/admin/bots", headers=_bearer(owner["access_token"]))
        by_id2 = {item["bot"]["id"]: item for item in r_list2.json()}
        assert by_id2[plain_id]["bridge"] is None


# ---------------------------------------------------------------------------
# 3. Default-deny, active_bridges hydration, WS broadcasts & CEK rotation
# ---------------------------------------------------------------------------


def test_bridge_default_deny_grant_update_revoke_and_delete(tmp_path: Path) -> None:
    app, engine, ws_hub = _build_env(tmp_path)
    with TestClient(app) as client:
        owner = _register_user(client, "owner", role_override=(engine, "owner"))
        member = _register_user(client, "member")

        r_ch = client.post(
            "/api/v1/channels",
            headers=_bearer(owner["access_token"]),
            json={
                "name": "bridged-lounge",
                "type": "text",
                "creator_device_id": owner["device_id"],
            },
        )
        assert r_ch.status_code == 201, r_ch.text
        ch_id = r_ch.json()["id"]
        assert r_ch.json()["active_bridges"] == []

        dm_id = _seed_dm_channel(engine, [owner["user_id"], member["user_id"]])

        r_bot = client.post(
            "/api/v1/admin/bots",
            headers=_bearer(owner["access_token"]),
            json={
                "username": "matrix-bridge",
                "display_name": "Matrix Bridge",
                "bridge_network": "matrix",
                "bridge_label": "Matrix Org",
            },
        )
        assert r_bot.status_code == 201, r_bot.text
        bot_id = r_bot.json()["bot"]["id"]
        bot_token = r_bot.json()["token"]
        bot_device_id = r_bot.json()["device_id"]
        bot_keys = _register_bot_device(client, bot_token, bot_device_id)

        # Default-deny: ungranted public channel and DM are forbidden
        assert client.get(
            f"/api/v1/channels/{ch_id}/messages", headers=_bearer(bot_token)
        ).status_code == 403
        assert client.post(
            f"/api/v1/channels/{ch_id}/messages",
            headers=_bearer(bot_token),
            json=_sign_msg(bot_id, bot_device_id, bot_keys["ik_kp"].private_key, ch_id),
        ).status_code == 403
        assert client.get(
            f"/api/v1/channels/{dm_id}/messages", headers=_bearer(bot_token)
        ).status_code == 403
        assert client.post(
            f"/api/v1/channels/{dm_id}/messages",
            headers=_bearer(bot_token),
            json=_sign_msg(bot_id, bot_device_id, bot_keys["ik_kp"].private_key, dm_id),
        ).status_code == 403

        # Grant channel -> active_bridges populates and WS broadcasts channel_updated
        ws_hub.events.clear()
        r_grant = client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{ch_id}",
            headers=_bearer(owner["access_token"]),
        )
        assert r_grant.status_code == 201, r_grant.text
        ch_updated = [p for et, p in ws_hub.events if et == "channel_updated"]
        assert len(ch_updated) == 1
        expected_badge = {
            "bot_user_id": bot_id,
            "username": "matrix-bridge",
            "display_name": "Matrix Bridge",
            "network": "matrix",
            "network_label": "Matrix Org",
        }
        assert ch_updated[0]["channel"]["active_bridges"] == [expected_badge]

        # GET /channels & GET /channels/{id} include active_bridges
        r_get_ch = client.get(
            f"/api/v1/channels/{ch_id}", headers=_bearer(member["access_token"])
        )
        assert r_get_ch.status_code == 200
        assert r_get_ch.json()["active_bridges"] == [expected_badge]
        r_list_ch = client.get("/api/v1/channels", headers=_bearer(member["access_token"]))
        assert r_list_ch.status_code == 200
        ch_entry = next(c for c in r_list_ch.json() if c["id"] == ch_id)
        assert ch_entry["active_bridges"] == [expected_badge]

        # Bridge bot can now post & read in granted channel (still blocked on DM)
        assert client.post(
            f"/api/v1/channels/{ch_id}/messages",
            headers=_bearer(bot_token),
            json=_sign_msg(bot_id, bot_device_id, bot_keys["ik_kp"].private_key, ch_id),
        ).status_code == 201
        assert client.get(
            f"/api/v1/channels/{ch_id}/messages", headers=_bearer(bot_token)
        ).status_code == 200
        assert client.get(
            f"/api/v1/channels/{dm_id}/messages", headers=_bearer(bot_token)
        ).status_code == 403

        # PATCH channel preserves active_bridges in response and channel_updated
        ws_hub.events.clear()
        r_patch = client.patch(
            f"/api/v1/channels/{ch_id}",
            headers=_bearer(owner["access_token"]),
            json={"name": "bridged-lounge-2"},
        )
        assert r_patch.status_code == 200
        assert r_patch.json()["active_bridges"] == [expected_badge]
        assert any(
            et == "channel_updated"
            and p["channel"]["active_bridges"] == [expected_badge]
            for et, p in ws_hub.events
        )

        # Updating bridge metadata broadcasts channel_updated on granted channels
        ws_hub.events.clear()
        r_upd_bridge = client.put(
            f"/api/v1/admin/bots/{bot_id}/bridge",
            headers=_bearer(owner["access_token"]),
            json={"network": "xmpp", "network_label": "XMPP Room"},
        )
        assert r_upd_bridge.status_code == 200
        updated_badge = {
            "bot_user_id": bot_id,
            "username": "matrix-bridge",
            "display_name": "Matrix Bridge",
            "network": "xmpp",
            "network_label": "XMPP Room",
        }
        ch_updated2 = [p for et, p in ws_hub.events if et == "channel_updated"]
        assert len(ch_updated2) == 1
        assert ch_updated2[0]["channel"]["active_bridges"] == [updated_badge]

        # Revoke channel grant -> cek_rotation_required(bot_removed) + active_bridges emptied
        ws_hub.events.clear()
        r_revoke = client.delete(
            f"/api/v1/admin/bots/{bot_id}/channels/{ch_id}",
            headers=_bearer(owner["access_token"]),
        )
        assert r_revoke.status_code == 204
        rot_events = [p for et, p in ws_hub.events if et == "cek_rotation_required"]
        assert len(rot_events) == 1
        assert rot_events[0]["reason"] == "bot_removed"
        assert rot_events[0]["excluded_user_id"] == bot_id
        assert rot_events[0]["excluded_device_id"] == bot_device_id
        assert rot_events[0]["next_epoch"] == rot_events[0]["current_epoch"] + 1
        ch_updated3 = [p for et, p in ws_hub.events if et == "channel_updated"]
        assert len(ch_updated3) == 1
        assert ch_updated3[0]["channel"]["active_bridges"] == []
        assert ch_updated3[0]["channel"]["cek_rotation_pending"] is True

        with SyncSession(engine) as s:
            ch_row = s.get(Channel, UUID(ch_id))
            assert ch_row is not None
            assert ch_row.cek_rotation_pending is True

        # Bot access revoked immediately
        assert client.get(
            f"/api/v1/channels/{ch_id}/messages", headers=_bearer(bot_token)
        ).status_code == 403

        # Re-grant, then delete bridge badge -> revokes grant, emits cek_rotation_required
        # and broadcasts active_bridges=[] (QA #3 remediation)
        assert client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{ch_id}",
            headers=_bearer(owner["access_token"]),
        ).status_code == 201
        ws_hub.events.clear()
        assert client.delete(
            f"/api/v1/admin/bots/{bot_id}/bridge",
            headers=_bearer(owner["access_token"]),
        ).status_code == 204
        assert any(
            et == "cek_rotation_required" and p["reason"] == "bot_removed"
            for et, p in ws_hub.events
        )
        ch_updated4 = [p for et, p in ws_hub.events if et == "channel_updated"]
        assert len(ch_updated4) == 1
        assert ch_updated4[0]["channel"]["active_bridges"] == []

        # Re-attach bridge config and re-grant, then delete bot -> BridgeBotConfig cleaned up
        assert client.put(
            f"/api/v1/admin/bots/{bot_id}/bridge",
            headers=_bearer(owner["access_token"]),
            json={"network": "discord"},
        ).status_code == 200
        assert client.post(
            f"/api/v1/admin/bots/{bot_id}/channels/{ch_id}",
            headers=_bearer(owner["access_token"]),
        ).status_code == 201
        ws_hub.events.clear()
        assert client.delete(
            f"/api/v1/admin/bots/{bot_id}",
            headers=_bearer(owner["access_token"]),
        ).status_code == 204
        with SyncSession(engine) as s:
            assert s.get(BridgeBotConfig, UUID(bot_id)) is None
        assert any(
            et == "cek_rotation_required" and p["reason"] == "bot_removed"
            for et, p in ws_hub.events
        )
        assert any(
            et == "channel_updated" and p["channel"]["active_bridges"] == []
            for et, p in ws_hub.events
        )


# ---------------------------------------------------------------------------
# 4. Docker Compose --profile bridge & example config validation
# ---------------------------------------------------------------------------


def test_bridge_compose_profile_and_example_config_valid() -> None:
    cfg_path = _SERVER_ROOT / "bridge.config.example.json"
    assert cfg_path.is_file()
    cfg_data = json.loads(cfg_path.read_text(encoding="utf-8"))
    networks = {entry["network"] for entry in cfg_data["bridges"]}
    assert networks == {"matrix", "xmpp", "discord", "irc"}
    assert all(entry["enabled"] is False for entry in cfg_data["bridges"])

    compose = yaml.safe_load((_SERVER_ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
    bridge_svc = compose["services"]["bridge"]
    assert bridge_svc["profiles"] == ["bridge"]
    assert bridge_svc["read_only"] is True
    assert "no-new-privileges:true" in bridge_svc["security_opt"]
    assert "campfire_bridge_data" in compose["volumes"]

    docker_bin = shutil.which("docker")
    if docker_bin is not None:
        env = {
            **os.environ,
            "CAMPFIRE_DOMAIN": "camp.example.com",
            "CAMPFIRE_SECRET_KEY": "a" * 64,
            "POSTGRES_PASSWORD": "b" * 48,
            "CAMPFIRE_LIVEKIT_API_KEY": "cf" + "c" * 24,
            "CAMPFIRE_LIVEKIT_API_SECRET": "d" * 48,
        }
        res = subprocess.run(  # noqa: S603
            [docker_bin, "compose", "--profile", "bridge", "config", "-q"],
            cwd=_SERVER_ROOT,
            env=env,
            capture_output=True,
            text=True,
        )
        assert res.returncode == 0, res.stderr

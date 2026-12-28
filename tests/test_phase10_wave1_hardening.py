"""Phase 10 Wave 1 hardening tests: O(1) seq unreads, batched DM summaries,
scoped WS presence, SQL /admin/health storage stats, and 5s auth session cache.
"""

from __future__ import annotations

import asyncio
import base64
import json
import os
import secrets
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, select, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import (
    Attachment,
    Base,
    Channel,
    ChannelKeyEpoch,
    ChannelMember,
    ChannelReadState,
    CustomAvatarAsset,
    CustomJukeboxTrack,
    CustomRoom,
    DmParticipant,
    DmThread,
    Friendship,
    ServerSettings,
    User,
)
from campfire_server.main import create_app
from campfire_server.pqc import (
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    MSG_SIG_DOMAIN,
    build_message_aad,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomStateManager
from campfire_server.routers.dms import _load_dm_summaries_for_users
from campfire_server.routers.messages import _increment_unread_counts
from campfire_server.routers.read_states import compute_unread_count
from campfire_server.security.deps import AuthSessionCache
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.security.totp import compute_totp
from campfire_server.ws_hub import AppWsHub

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
            nested.commit()
        except Exception:
            nested.rollback()
            raise


class _SqliteTestDb:
    def __init__(self) -> None:
        self.engine: Engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        @event.listens_for(self.engine, "connect")
        def _set_fk(dbapi_conn: Any, _record: Any) -> None:
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.close()

        Base.metadata.create_all(self.engine)
        self._sync_factory = SyncSession
        self.query_count = 0

        @event.listens_for(self.engine, "before_cursor_execute")
        def _count_sql(
            _conn: Any,
            _cursor: Any,
            _stmt: str,
            _params: Any,
            _context: Any,
            _many: bool,
        ) -> None:
            self.query_count += 1

    def sync_session(self) -> SyncSession:
        return self._sync_factory(self.engine)

    @asynccontextmanager
    async def session_factory(self):
        s = self._sync_factory(self.engine)
        try:
            yield _AsyncSessionAdapter(s)
        finally:
            s.close()

    def reset_query_count(self) -> None:
        self.query_count = 0

    def dispose(self) -> None:
        self.engine.dispose()


def _make_env(tmp_path: Path):
    db = _SqliteTestDb()
    ws_hub = AppWsHub()
    room_state = RoomStateManager()
    uploads_dir = tmp_path / "uploads"
    uploads_dir.mkdir(parents=True, exist_ok=True)
    cfg = Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        home_domain="camp.test",
        uploads_dir=uploads_dir,
        livekit_api_key="lk-test-key",
        livekit_api_secret="lk-test-secret-must-be-at-least-32-chars",
        livekit_internal_url="",
        livekit_public_url="wss://lk.camp.test",
        rate_limit_enabled=False,
    )
    app = create_app(
        cfg,
        session_factory=db.session_factory,
        ws_hub=ws_hub,
        room_state=room_state,
    )
    with db.sync_session() as s:
        s.add(
            ServerSettings(
                id=1,
                community_name="Campfire Test",
                server_sig_public_key=app.state.server_identity.public_key,
                require_invite=False,
                federation_enabled=True,
                dm_federation_policy="open",
            )
        )
        s.commit()
    return db, app, ws_hub, room_state, cfg


def _register_user(
    client: TestClient,
    db: _SqliteTestDb,
    username: str,
    *,
    role: str = "member",
) -> dict[str, Any]:
    device_id = uuid4()
    ik = sig_keygen()
    dk = kem_keygen()
    auth_salt = os.urandom(ARGON2_SALT_LEN)
    auth_secret = os.urandom(ARGON2_HASH_LEN)
    rec_salt = os.urandom(ARGON2_SALT_LEN)
    rec_secret = os.urandom(ARGON2_HASH_LEN)
    self_payload = build_device_self_sig_message(
        device_id,
        ik.public_key,
        dk.public_key,
    )
    self_sig = sig_sign(ik.private_key, self_payload, domain_prefix=DEVICE_SELF_SIG_DOMAIN)
    r = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": username.capitalize(),
            "auth_salt": _b64(auth_salt),
            "auth_secret_b64": _b64(auth_secret),
            "recovery_salt": _b64(rec_salt),
            "recovery_auth_secret_b64": _b64(rec_secret),
            "device_id": str(device_id),
            "device_label_ciphertext": _b64(b"ct-device"),
            "ik_sig_pub": _b64(ik.public_key),
            "dk_kem_pub": _b64(dk.public_key),
            "device_self_sig": _b64(self_sig),
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(b"pw-vault-" + os.urandom(32)),
                "recovery_wrapped_vault": _b64(b"rec-vault-" + os.urandom(32)),
            },
        },
    )
    assert r.status_code == 201, r.text
    data = r.json()
    uid = UUID(data["user"]["id"])
    if role != "member":
        with db.sync_session() as s:
            u = s.get(User, uid)
            assert u is not None
            u.role = role
            s.commit()
    return {
        "user_id": uid,
        "user_id_str": str(uid),
        "username": username,
        "device_id": device_id,
        "ik": ik,
        "dk": dk,
        "auth_secret": auth_secret,
        "access_token": data["access_token"],
        "refresh_token": data["refresh_token"],
        "headers": _bearer(data["access_token"]),
    }


def _sign_msg(
    user: dict[str, Any],
    ch_id: UUID,
    msg_id: UUID,
    epoch: int = 1,
) -> tuple[str, str, str]:
    nonce = os.urandom(12)
    ciphertext = b"opaque-e2ee-payload-" + os.urandom(12)
    aad = build_message_aad(str(ch_id), str(msg_id), str(user["user_id"]), epoch, None)
    sig = sig_sign(
        user["ik"].private_key,
        aad + b"|" + nonce + ciphertext,
        domain_prefix=MSG_SIG_DOMAIN,
    )
    return _b64(nonce), _b64(ciphertext), _b64(sig)


# ---------------------------------------------------------------------------
# 1. Alembic 0020 upgrade, backfill, and downgrade
# ---------------------------------------------------------------------------


def test_alembic_0020_upgrade_backfill_and_downgrade(tmp_path: Path) -> None:
    db_file = tmp_path / "mig0020.sqlite"
    alembic_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    alembic_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    alembic_cfg.set_main_option("sqlalchemy.url", f"sqlite:///{db_file}")

    command.upgrade(alembic_cfg, "0019_phase98_dm_attachments")

    engine = create_engine(f"sqlite:///{db_file}")
    ch_msg_heavy = uuid4().hex
    ch_rs_heavy = uuid4().hex
    u_alice = uuid4().hex
    u_bob = uuid4().hex
    u_carol = uuid4().hex
    now_iso = datetime.now(UTC).isoformat()

    with engine.begin() as conn:
        for uid, uname in ((u_alice, "alice"), (u_bob, "bob"), (u_carol, "carol")):
            conn.execute(
                text(
                    "INSERT INTO users (id, username, home_domain, auth_salt, password_hash, "
                    "recovery_salt, recovery_auth_hash, display_name, role, status, is_bot, "
                    "is_remote, is_banned, mfa_enabled, created_at) "
                    "VALUES (:id, :u, 'camp.test', X'01', 'h', X'02', 'rh', :u, 'member', "
                    "'active', 0, 0, 0, 0, :ts)"
                ),
                {"id": uid, "u": uname, "ts": now_iso},
            )
        for cid, name in ((ch_msg_heavy, "general"), (ch_rs_heavy, "legacy")):
            conn.execute(
                text(
                    "INSERT INTO channels (id, name, type, position, is_private, is_listed, "
                    "federation_access, current_key_epoch, cek_rotation_pending, scene_source, "
                    "max_occupants, created_at) "
                    "VALUES (:id, :name, 'text', 0, 0, 0, 'local_only', 1, 0, 'builtin', 16, :ts)"
                ),
                {"id": cid, "name": name, "ts": now_iso},
            )
        # 5 messages in general
        for _i in range(5):
            conn.execute(
                text(
                    "INSERT INTO messages (id, channel_id, author_id, sender_device_id, epoch, "
                    "message_type, nonce, ciphertext, sender_sig, created_at) "
                    "VALUES (:id, :cid, :aid, :did, 1, 'default', X'01', X'02', X'03', :ts)"
                ),
                {
                    "id": uuid4().hex,
                    "cid": ch_msg_heavy,
                    "aid": u_alice,
                    "did": uuid4().hex,
                    "ts": now_iso,
                },
            )
        # alice has unread=0 (last_read_seq should be 5), bob has unread=2 (last_read_seq=3),
        # carol has unread=9 (exceeds 5 msgs -> last_read_seq clamped to 0).
        ins_rs = text(
            "INSERT INTO channel_read_states (user_id, channel_id, unread_count, muted, updated_at)"
            " VALUES (:uid, :cid, :unread, 0, :ts)"
        )
        conn.execute(ins_rs, {"uid": u_alice, "cid": ch_msg_heavy, "unread": 0, "ts": now_iso})
        conn.execute(ins_rs, {"uid": u_bob, "cid": ch_msg_heavy, "unread": 2, "ts": now_iso})
        conn.execute(ins_rs, {"uid": u_carol, "cid": ch_msg_heavy, "unread": 9, "ts": now_iso})
        # legacy channel: 0 msgs, bob has unread=4 -> last_message_seq=4, last_read_seq=0
        conn.execute(ins_rs, {"uid": u_bob, "cid": ch_rs_heavy, "unread": 4, "ts": now_iso})

    command.upgrade(alembic_cfg, "0020_phase10_wave1_seq_unread")

    with engine.connect() as conn:
        gen_seq = conn.execute(
            text("SELECT last_message_seq FROM channels WHERE id = :id"),
            {"id": ch_msg_heavy},
        ).scalar_one()
        # max(5 messages, max unread 9) == 9
        assert gen_seq == 9
        leg_seq = conn.execute(
            text("SELECT last_message_seq FROM channels WHERE id = :id"),
            {"id": ch_rs_heavy},
        ).scalar_one()
        assert leg_seq == 4

        sel_rs = text(
            "SELECT last_read_seq FROM channel_read_states WHERE user_id = :u AND channel_id = :c"
        )
        a_rs = conn.execute(sel_rs, {"u": u_alice, "c": ch_msg_heavy}).scalar_one()
        b_rs = conn.execute(sel_rs, {"u": u_bob, "c": ch_msg_heavy}).scalar_one()
        c_rs = conn.execute(sel_rs, {"u": u_carol, "c": ch_msg_heavy}).scalar_one()
        assert a_rs == 9
        assert b_rs == 7
        assert c_rs == 0
        assert gen_seq - a_rs == 0
        assert gen_seq - b_rs == 2
        assert gen_seq - c_rs == 9

    command.downgrade(alembic_cfg, "0019_phase98_dm_attachments")
    with engine.connect() as conn:
        ch_cols = {row[1] for row in conn.execute(text("PRAGMA table_info(channels)")).all()}
        rs_cols = {
            row[1] for row in conn.execute(text("PRAGMA table_info(channel_read_states)")).all()
        }
        assert "last_message_seq" not in ch_cols
        assert "last_read_seq" not in rs_cols
    engine.dispose()


# ---------------------------------------------------------------------------
# 2. O(1) sequence-based unread counters
# ---------------------------------------------------------------------------


def test_o1_unread_counters_100_users_baselines_mute_and_mark_read(tmp_path: Path) -> None:
    db, app, _ws_hub, _room_state, _cfg = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "owner", role="owner")
            alice = _register_user(client, db, "alice")
            bob = _register_user(client, db, "bob")

            # Seed 100 extra passive local active users directly in DB.
            with db.sync_session() as s:
                for i in range(100):
                    s.add(
                        User(
                            id=uuid4(),
                            username=f"passive_{i}",
                            home_domain="camp.test",
                            auth_salt=b"\x01" * 16,
                            password_hash="h",
                            recovery_salt=b"\x02" * 16,
                            recovery_auth_hash="rh",
                            display_name=f"Passive {i}",
                            role="member",
                            status="active",
                            is_bot=False,
                            is_remote=False,
                            is_banned=False,
                        )
                    )
                pub_ch_id = uuid4()
                priv_ch_id = uuid4()
                s.add(
                    Channel(
                        id=pub_ch_id,
                        name="general",
                        type="text",
                        is_private=False,
                        current_key_epoch=1,
                    )
                )
                s.add(
                    Channel(
                        id=priv_ch_id,
                        name="secret",
                        type="text",
                        is_private=True,
                        current_key_epoch=1,
                    )
                )
                s.flush()
                s.add(
                    ChannelKeyEpoch(
                        channel_id=pub_ch_id,
                        epoch=1,
                        created_by_device_id=owner["device_id"],
                        rotation_reason="init",
                    )
                )
                s.add(
                    ChannelKeyEpoch(
                        channel_id=priv_ch_id,
                        epoch=1,
                        created_by_device_id=owner["device_id"],
                        rotation_reason="init",
                    )
                )
                s.add(ChannelMember(channel_id=priv_ch_id, user_id=owner["user_id"]))
                s.add(ChannelMember(channel_id=priv_ch_id, user_id=alice["user_id"]))
                s.commit()

            # Post 2 messages in public channel (second excludes bob).
            m1_id = uuid4()
            n1, c1, s1 = _sign_msg(owner, pub_ch_id, m1_id)
            assert (
                client.post(
                    f"/api/v1/channels/{pub_ch_id}/messages",
                    headers=owner["headers"],
                    json={
                        "id": str(m1_id),
                        "epoch": 1,
                        "nonce": n1,
                        "ciphertext": c1,
                        "sender_device_id": str(owner["device_id"]),
                        "sender_sig": s1,
                    },
                ).status_code
                == 201
            )

            async def _bump_with_excluded():
                async with db.session_factory() as sess:
                    ch = await sess.get(Channel, pub_ch_id)
                    assert ch is not None
                    await _increment_unread_counts(
                        sess,
                        ch,
                        owner["user_id"],
                        excluded_user_ids={bob["user_id_str"]},
                        now=datetime.now(UTC),
                    )
                    await sess.commit()

            asyncio.run(_bump_with_excluded())

            # Strictly O(1): only owner and bob have rows (NOT 100 passive users!).
            with db.sync_session() as s:
                pub_row = s.get(Channel, pub_ch_id)
                assert pub_row is not None and pub_row.last_message_seq == 2
                rs_rows = (
                    s.execute(
                        select(ChannelReadState).where(ChannelReadState.channel_id == pub_ch_id)
                    )
                    .scalars()
                    .all()
                )
                assert {r.user_id for r in rs_rows} == {owner["user_id"], bob["user_id"]}

            # Alice (passive) sees 2 unread; owner sees 0; bob sees 1 (excluded on 2nd).
            def _unread(u: dict[str, Any], cid: UUID) -> int:
                items = {
                    x["channel_id"]: x
                    for x in client.get("/api/v1/read-states", headers=u["headers"]).json()
                }
                return items[str(cid)]["unread_count"]

            assert _unread(owner, pub_ch_id) == 0
            assert _unread(alice, pub_ch_id) == 2
            assert _unread(bob, pub_ch_id) == 1

            # Muting with NO existing row preserves unread_count == 2!
            r_mute = client.patch(
                f"/api/v1/channels/{pub_ch_id}/mute",
                headers=alice["headers"],
                json={"muted": True},
            )
            assert r_mute.status_code == 200
            assert r_mute.json()["muted"] is True
            assert r_mute.json()["unread_count"] == 2

            # Mark read resets unread_count to 0 and sets last_read_seq == last_message_seq.
            r_read = client.post(
                f"/api/v1/channels/{pub_ch_id}/read",
                headers=alice["headers"],
                json={"last_read_message_id": str(m1_id)},
            )
            assert r_read.status_code == 200
            assert r_read.json()["unread_count"] == 0
            with db.sync_session() as s:
                a_rs = s.get(ChannelReadState, (alice["user_id"], pub_ch_id))
                assert a_rs is not None and a_rs.last_read_seq == 2

            # Newly registered user inherits baseline last_read_seq == 2 -> 0 historical unreads.
            newcomer = _register_user(client, db, "newcomer")
            assert _unread(newcomer, pub_ch_id) == 0

            # Private channel gets 1 message, then Bob is added -> baseline seeded -> 0 unreads.
            pm_id = uuid4()
            pn, pc, ps = _sign_msg(owner, priv_ch_id, pm_id)
            assert (
                client.post(
                    f"/api/v1/channels/{priv_ch_id}/messages",
                    headers=owner["headers"],
                    json={
                        "id": str(pm_id),
                        "epoch": 1,
                        "nonce": pn,
                        "ciphertext": pc,
                        "sender_device_id": str(owner["device_id"]),
                        "sender_sig": ps,
                    },
                ).status_code
                == 201
            )
            r_add = client.post(
                f"/api/v1/channels/{priv_ch_id}/members",
                headers=owner["headers"],
                json={"user_id": bob["user_id_str"]},
            )
            assert r_add.status_code == 201, r_add.text
            assert _unread(bob, priv_ch_id) == 0

            # compute_unread_count helper returns 0 for bots/guests without a row.
            assert compute_unread_count(42, None, is_bot_or_guest=True) == 0
            assert compute_unread_count(42, None, is_bot_or_guest=False) == 42
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 3. Batched Group DM summary query count
# ---------------------------------------------------------------------------


def test_batched_group_dm_summary_constant_query_count(tmp_path: Path) -> None:
    db, _app, ws_hub, _room_state, _cfg = _make_env(tmp_path)
    try:
        user_ids: list[UUID] = []
        dm_id = uuid4()
        with db.sync_session() as s:
            for i in range(10):
                uid = uuid4()
                user_ids.append(uid)
                s.add(
                    User(
                        id=uid,
                        username=f"gmember_{i}",
                        home_domain="camp.test",
                        auth_salt=b"\x01" * 16,
                        password_hash="h",
                        recovery_salt=b"\x02" * 16,
                        recovery_auth_hash="rh",
                        display_name=f"Member {i}",
                        role="member",
                        status="active",
                    )
                )
            s.add(
                Channel(
                    id=dm_id,
                    name="dm-group-test",
                    type="dm",
                    is_private=True,
                    current_key_epoch=1,
                    last_message_seq=5,
                    max_occupants=16,
                )
            )
            s.flush()
            s.add(DmThread(id=dm_id, is_group=True, owner_id=user_ids[0]))
            s.flush()
            for uid in user_ids:
                s.add(ChannelMember(channel_id=dm_id, user_id=uid))
                s.add(DmParticipant(dm_thread_id=dm_id, user_id=uid))
            s.add(
                ChannelReadState(
                    user_id=user_ids[0],
                    channel_id=dm_id,
                    last_read_seq=3,
                    unread_count=0,
                    muted=True,
                )
            )
            # Symmetric block edge between member 1 and member 2
            s.add(
                Friendship(
                    id=uuid4(),
                    user_id=user_ids[1],
                    peer_user_id=user_ids[2],
                    peer_handle="gmember_2@camp.test",
                    peer_domain="camp.test",
                    status="blocked",
                )
            )
            s.commit()

        async def _run():
            async with db.session_factory() as sess:
                db.reset_query_count()
                summaries = await _load_dm_summaries_for_users(sess, dm_id, user_ids, ws_hub)
                return summaries, db.query_count

        summaries, qcount = asyncio.run(_run())
        assert len(summaries) == 10
        assert qcount <= 8, f"Expected <= 8 queries for 10-member Group DM, got {qcount}"
        assert summaries[user_ids[0]].unread_count == 2
        assert summaries[user_ids[0]].muted is True
        assert summaries[user_ids[3]].unread_count == 5
        # Blocked pair hides each other's presence; member 0 still sees both.
        m1_view = {p.id: p.presence for p in summaries[user_ids[1]].participants}
        m0_view = {p.id: p.presence for p in summaries[user_ids[0]].participants}
        assert m1_view[user_ids[2]] is None
        assert m0_view[user_ids[2]] == "offline"
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 4. Scoped WS presence_update & subscribe_channel
# ---------------------------------------------------------------------------


def test_scoped_ws_presence_and_subscribe_channel(tmp_path: Path) -> None:
    db, app, _ws_hub, room_state, _cfg = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            alice = _register_user(client, db, "alice")
            friend = _register_user(client, db, "friend")
            stranger = _register_user(client, db, "stranger")
            chan_peer = _register_user(client, db, "chanpeer")
            room_peer = _register_user(client, db, "roompeer")
            blocked_peer = _register_user(client, db, "blockedpeer")

            # Friend edge: alice <-> friend
            r_fr = client.post(
                "/api/v1/friends/request", headers=alice["headers"], json={"handle": "friend"}
            )
            assert r_fr.status_code == 201
            assert (
                client.post(
                    f"/api/v1/friends/{alice['user_id']}/accept", headers=friend["headers"]
                ).status_code
                == 200
            )

            # Shared public channel & private channel
            pub_ch = uuid4()
            priv_ch = uuid4()
            room_ch = uuid4()
            with db.sync_session() as s:
                s.add(
                    Channel(
                        id=pub_ch,
                        name="townsquare",
                        type="text",
                        is_private=False,
                        current_key_epoch=1,
                    )
                )
                s.add(
                    Channel(
                        id=priv_ch, name="vip", type="text", is_private=True, current_key_epoch=1
                    )
                )
                s.add(
                    Channel(
                        id=room_ch,
                        name="fire",
                        type="campfire",
                        is_private=False,
                        current_key_epoch=1,
                    )
                )
                s.flush()
                s.add(ChannelMember(channel_id=priv_ch, user_id=alice["user_id"]))
                s.add(ChannelMember(channel_id=priv_ch, user_id=blocked_peer["user_id"]))
                s.commit()

            # Block blocked_peer even though they share priv_ch
            assert (
                client.post(
                    f"/api/v1/friends/{blocked_peer['user_id']}/block", headers=alice["headers"]
                ).status_code
                == 200
            )

            # Put alice and room_peer in the same active room
            asyncio.run(room_state.mark_joined(room_ch, alice["user_id"], max_occupants=8))
            asyncio.run(room_state.mark_joined(room_ch, room_peer["user_id"], max_occupants=8))

            with (
                client.websocket_connect("/api/v1/ws") as ws_friend,
                client.websocket_connect("/api/v1/ws") as ws_stranger,
                client.websocket_connect("/api/v1/ws") as ws_chan,
                client.websocket_connect("/api/v1/ws") as ws_room,
                client.websocket_connect("/api/v1/ws") as ws_blocked,
            ):
                for sock, u in (
                    (ws_friend, friend),
                    (ws_stranger, stranger),
                    (ws_chan, chan_peer),
                    (ws_room, room_peer),
                    (ws_blocked, blocked_peer),
                ):
                    sock.send_text(json.dumps({"type": "auth", "token": u["access_token"]}))
                    assert json.loads(sock.receive_text())["type"] == "auth_ok"
                    # Drain self online update
                    self_evt = json.loads(sock.receive_text())
                    assert self_evt["type"] == "presence_update"

                # Stranger rejected when subscribing to private channel
                ws_stranger.send_text(
                    json.dumps({"type": "subscribe_channel", "channel_id": str(priv_ch)})
                )
                deny = json.loads(ws_stranger.receive_text())
                assert deny["type"] == "error" and deny["code"] == "forbidden"

                # chan_peer subscribes to pub_ch
                ws_chan.send_text(
                    json.dumps({"type": "subscribe_channel", "channel_id": str(pub_ch)})
                )
                sub_ok = json.loads(ws_chan.receive_text())
                assert sub_ok == {"type": "subscribed", "channel_id": str(pub_ch)}

                with client.websocket_connect("/api/v1/ws") as ws_alice:
                    ws_alice.send_text(json.dumps({"type": "auth", "token": alice["access_token"]}))
                    assert json.loads(ws_alice.receive_text())["type"] == "auth_ok"
                    assert json.loads(ws_alice.receive_text())["type"] == "presence_update"

                    # Alice subscribes to pub_ch and switches presence to idle
                    ws_alice.send_text(
                        json.dumps({"type": "subscribe_channel", "channel_id": str(pub_ch)})
                    )
                    assert json.loads(ws_alice.receive_text()) == {
                        "type": "subscribed",
                        "channel_id": str(pub_ch),
                    }

                    # Drain alice's initial online presence on friend & room_peer
                    assert (
                        json.loads(ws_friend.receive_text())["payload"]["user_id"]
                        == alice["user_id_str"]
                    )
                    assert (
                        json.loads(ws_room.receive_text())["payload"]["user_id"]
                        == alice["user_id_str"]
                    )

                    ws_alice.send_text(json.dumps({"type": "presence", "status": "idle"}))

                    # friend, chan_peer, and room_peer ALL receive Alice's idle update
                    for sock in (ws_friend, ws_chan, ws_room):
                        evt = json.loads(sock.receive_text())
                        assert evt["type"] == "presence_update"
                        assert evt["payload"]["user_id"] == alice["user_id_str"]
                        assert evt["payload"]["status"] == "idle"

                    # stranger and blocked_peer do NOT receive Alice's updates (ping barrier!)
                    for sock in (ws_stranger, ws_blocked):
                        sock.send_text(json.dumps({"type": "ping"}))
                        assert json.loads(sock.receive_text())["type"] == "pong"
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 5. SQL /admin/health storage stats across all 4 blob tables (no os.scandir)
# ---------------------------------------------------------------------------


def test_admin_health_sql_storage_stats_zero_scandir(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    db, app, _ws_hub, _room_state, _cfg = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "owner", role="owner")
            ch_id = uuid4()
            with db.sync_session() as s:
                s.add(
                    Channel(
                        id=ch_id,
                        name="blobs",
                        type="text",
                        is_private=False,
                        current_key_epoch=1,
                    )
                )
                s.flush()
                s.add(
                    Attachment(
                        id=uuid4(),
                        channel_id=ch_id,
                        uploader_id=owner["user_id"],
                        storage_uuid_path="a.enc",
                        ciphertext_byte_size=100,
                    )
                )
                s.add(
                    CustomRoom(
                        id=uuid4(),
                        scene_id="custom_1",
                        source="server_e2ee",
                        renderer="2d",
                        display_name="R1",
                        theme_tag="forest",
                        tile_size=16,
                        max_occupants=8,
                        manifest_json={},
                        scene_sha384="a" * 96,
                        ciphertext_byte_size=200,
                        sender_device_id=owner["device_id"],
                        sender_sig=b"\x01" * 16,
                    )
                )
                # 0-byte workshop room must NOT increment file count
                s.add(
                    CustomRoom(
                        id=uuid4(),
                        scene_id="workshop_1",
                        source="workshop",
                        renderer="3d",
                        display_name="W1",
                        theme_tag="space",
                        max_occupants=8,
                        manifest_json={},
                        scene_sha384="b" * 96,
                        ciphertext_byte_size=0,
                        sender_device_id=owner["device_id"],
                        sender_sig=b"\x01" * 16,
                    )
                )
                s.add(
                    CustomJukeboxTrack(
                        id=uuid4(),
                        channel_id=ch_id,
                        title_ciphertext=b"ct",
                        title_nonce=b"\x01" * 12,
                        duration_ms=5000,
                        ciphertext_byte_size=300,
                        epoch=1,
                        wrapped_fek=b"fek",
                        nonce=b"\x02" * 12,
                        blob_sha384="c" * 96,
                        sender_device_id=owner["device_id"],
                        sender_sig=b"\x01" * 16,
                    )
                )
                s.add(
                    CustomAvatarAsset(
                        id=uuid4(),
                        owner_id=owner["user_id"],
                        asset_kind="sheet_2d",
                        ciphertext_byte_size=400,
                        blob_sha384="d" * 96,
                        wrapped_key_meta_json={},
                        sender_device_id=owner["device_id"],
                        sender_sig=b"\x01" * 16,
                    )
                )
                s.commit()

            def _forbid_scandir(*_args: Any, **_kwargs: Any):
                raise AssertionError("os.scandir must NOT be called by /admin/health")

            monkeypatch.setattr(os, "scandir", _forbid_scandir)
            r = client.get("/api/v1/admin/health", headers=owner["headers"])
            assert r.status_code == 200, r.text
            storage = r.json()["storage"]
            assert storage["uploads_bytes"] == 100 + 200 + 300 + 400
            assert storage["uploads_file_count"] == 4
            assert storage["disk_total_bytes"] > 0
    finally:
        db.dispose()


# ---------------------------------------------------------------------------
# 6. 5-second invalidated auth session cache
# ---------------------------------------------------------------------------


def test_auth_session_cache_hit_no_secrets_invalidation_and_ttl(tmp_path: Path) -> None:
    db, app, _ws_hub, _room_state, _cfg = _make_env(tmp_path)
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, "owner", role="owner")
            alice = _register_user(client, db, "alice")

            # First call populates cache; second call hits cache with 0 DB queries!
            assert client.get("/api/v1/auth/me", headers=alice["headers"]).status_code == 200
            db.reset_query_count()
            assert client.get("/api/v1/auth/me", headers=alice["headers"]).status_code == 200
            assert db.query_count == 0

            # Verify cached snapshot carries zero secret fields on transient User.
            cache: AuthSessionCache = app.state.auth_cache
            assert len(cache._entries) >= 1
            snap = next(v for v in cache._entries.values() if v.user_id == alice["user_id"])
            transient = snap.to_transient_user()
            assert transient.password_hash is None
            assert transient.totp_secret_enc is None
            assert transient.recovery_auth_hash is None
            assert transient.email_ciphertext is None
            assert transient.email_lookup_hmac is None

            # Role change immediately invalidates cache -> /auth/me reflects new role immediately.
            r_role = client.patch(
                f"/api/v1/admin/users/{alice['user_id']}/role",
                headers=owner["headers"],
                json={"role": "moderator"},
            )
            assert r_role.status_code == 200, r_role.text
            me_after = client.get("/api/v1/auth/me", headers=alice["headers"]).json()
            assert me_after["user"]["role"] == "moderator"

            # Email update works cleanly even when /auth/me populated cache (fetches DB User row).
            r_email = client.put(
                "/api/v1/auth/email",
                headers=alice["headers"],
                json={"email": "alice@example.org", "auth_secret_b64": _b64(alice["auth_secret"])},
            )
            assert r_email.status_code == 200, r_email.text
            mfa_st = client.get("/api/v1/auth/mfa/status", headers=alice["headers"]).json()
            assert mfa_st["email_configured"] is True

            # MFA enroll + confirm + disable work cleanly with cached auth.
            r_enr = client.post("/api/v1/auth/mfa/enroll", headers=alice["headers"])
            assert r_enr.status_code == 200
            totp_code = compute_totp(r_enr.json()["secret_b32"], int(time.time()) // 30)
            r_conf = client.post(
                "/api/v1/auth/mfa/confirm",
                headers=alice["headers"],
                json={
                    "pending_enrollment_token": r_enr.json()["pending_enrollment_token"],
                    "totp_code": totp_code,
                },
            )
            assert r_conf.status_code == 200
            me_mfa = client.get("/api/v1/auth/me", headers=alice["headers"]).json()
            assert me_mfa["user"]["mfa_enabled"] is True

            # Ban immediately invalidates cache -> next request fails with 401.
            r_ban = client.post(
                f"/api/v1/admin/users/{alice['user_id']}/ban",
                headers=owner["headers"],
                json={"reason": "test"},
            )
            assert r_ban.status_code == 200, r_ban.text
            assert client.get("/api/v1/auth/me", headers=alice["headers"]).status_code == 401

            # Verify TTL expiry triggers a fresh DB query.
            short_cache = AuthSessionCache(ttl_seconds=0.05, max_entries=2)
            app.state.auth_cache = short_cache
            assert client.get("/api/v1/auth/me", headers=owner["headers"]).status_code == 200
            db.reset_query_count()
            assert client.get("/api/v1/auth/me", headers=owner["headers"]).status_code == 200
            assert db.query_count == 0
            time.sleep(0.07)
            db.reset_query_count()
            assert client.get("/api/v1/auth/me", headers=owner["headers"]).status_code == 200
            assert db.query_count >= 1
    finally:
        db.dispose()

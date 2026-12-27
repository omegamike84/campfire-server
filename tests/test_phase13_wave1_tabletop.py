"""Phase 13 Wave 1 tests: Tabletop WASM sessions, PQ envelopes, private slices & RNG."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
import os
import secrets
import struct
from contextlib import asynccontextmanager
from pathlib import Path
from types import SimpleNamespace
from typing import Any
from uuid import UUID, uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import Base, ServerSettings, User
from campfire_server.main import create_app
from campfire_server.pqc import (
    CARTRIDGE_PACK_SIG_DOMAIN,
    RNG_COMMIT_PREFIX,
    RNG_SEED_PREFIX,
    TABLE_SLICE_AAD_PREFIX,
    TABLE_SLICE_SIG_DOMAIN,
    TABLE_STATE_AAD_PREFIX,
    TABLE_STATE_SIG_DOMAIN,
    build_cartridge_pack_sig_payload,
    build_table_slice_aad,
    build_table_state_aad,
    compute_rng_commit,
    derive_rng_round_seed,
    kem_encapsulate,
    kem_keygen,
    sig_keygen,
    sig_sign,
)
from campfire_server.rooms import RoomManifestRegistry, RoomStateManager
from campfire_server.rooms.manifests import manifest_from_custom_room
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
)
from campfire_server.ws_hub import AppWsHub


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


def _make_session_factory(engine: Engine):
    @asynccontextmanager
    async def _factory():
        session = SyncSession(engine, expire_on_commit=False)
        adapter = _AsyncSessionAdapter(session)
        try:
            yield adapter
        finally:
            session.close()

    return _factory


class _RecordingWsHub(AppWsHub):
    def __init__(self) -> None:
        super().__init__()
        self.events: list[tuple[str, str, dict[str, Any]]] = []
        self.targeted_events: list[tuple[str, str | None, str, dict[str, Any]]] = []

    async def broadcast_channel(
        self,
        channel_id: UUID | str,
        member_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        **kwargs: Any,
    ) -> int:
        self.events.append((f"channel:{str(channel_id).lower()}", event_type, payload))
        return await super().broadcast_channel(
            channel_id, member_ids, event_type, payload, **kwargs
        )

    async def send_to_user(
        self,
        user_id: UUID | str,
        event_type: str,
        payload: dict[str, Any],
        *,
        device_id: str | UUID | None = None,
    ) -> int:
        norm_dev = str(device_id).lower() if device_id is not None else None
        self.targeted_events.append((str(user_id).lower(), norm_dev, event_type, payload))
        self.events.append((f"user:{str(user_id).lower()}", event_type, payload))
        return await super().send_to_user(
            user_id, event_type, payload, device_id=device_id
        )


class _FakeLiveKit:
    def __init__(self) -> None:
        self.attr_updates: list[tuple[str, str, dict[str, str]]] = []
        self.removed: list[tuple[str, str]] = []
        self.webhook_event: Any = None

    @property
    def is_rpc_configured(self) -> bool:
        return True

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        return None

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        self.attr_updates.append((room_name, identity, dict(attributes)))

    def mint_join_token(self, **kwargs: Any) -> str:
        return f"lk-token-{kwargs['user_id']}"

    async def remove_participant(self, room_name: str, identity: str) -> None:
        self.removed.append((room_name, identity))

    async def mute_published_track(
        self, room_name: str, identity: str, track_sid: str | None, muted: bool
    ) -> list[str]:
        return []

    def verify_webhook(self, body_bytes: bytes, auth_header: str) -> Any:
        return self.webhook_event


def _make_test_env(
    tmp_path: Path,
    *,
    manifests_dir: Path | None = None,
    clock: Any = None,
):
    engine = create_engine(
        "sqlite://",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
        future=True,
    )

    @event.listens_for(engine, "connect")
    def _set_fk(dbapi_conn: Any, _record: Any) -> None:
        cursor = dbapi_conn.cursor()
        cursor.execute("PRAGMA foreign_keys=ON")
        cursor.close()

    Base.metadata.create_all(engine)
    with SyncSession(engine) as s:
        s.add(
            ServerSettings(
                id=1,
                community_name="Tabletop Test Camp",
                require_invite=False,
                default_campfire_scene_id="retro_forest_camp_2d_v1",
                server_sig_public_key=b"\x01" * 1984,
                encrypted_server_secrets=b"\x00" * 32,
            )
        )
        s.commit()

    settings = Settings(
        secret_key=secrets.token_hex(32),
        dev_mode=False,
        uploads_dir=tmp_path / "uploads",
        livekit_public_url="wss://lk.example.test",
        livekit_api_key="test_key",
        livekit_api_secret=secrets.token_hex(16),
    )
    ws_hub = _RecordingWsHub()
    lk = _FakeLiveKit()
    room_state = RoomStateManager(clock=clock) if clock is not None else RoomStateManager()
    manifests = RoomManifestRegistry(manifests_dir) if manifests_dir else RoomManifestRegistry()
    app = create_app(
        settings=settings,
        session_factory=_make_session_factory(engine),
        livekit_service=lk,
        ws_hub=ws_hub,
        room_state=room_state,
        room_manifests=manifests,
    )
    return app, engine, ws_hub, lk, room_state, manifests


def _make_device_bundle(device_id: UUID | None = None) -> dict[str, Any]:
    did = device_id or uuid4()
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(did, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    return {
        "device_id": did,
        "sig_kp": sig_kp,
        "kem_kp": kem_kp,
        "payload": {
            "device_id": str(did),
            "device_label_ciphertext": _b64(b"device-label-ct-0001"),
            "ik_sig_pub": _b64(sig_kp.public_key),
            "dk_kem_pub": _b64(kem_kp.public_key),
            "device_self_sig": _b64(self_sig),
        },
    }


def _register_user(client: TestClient, username: str) -> dict[str, Any]:
    dev = _make_device_bundle()
    r = client.post(
        "/api/v1/auth/register",
        json={
            "username": username,
            "display_name": username.title(),
            "auth_salt": _b64(os.urandom(16)),
            "auth_secret_b64": _b64(os.urandom(32)),
            "recovery_salt": _b64(os.urandom(16)),
            "recovery_auth_secret_b64": _b64(os.urandom(32)),
            **dev["payload"],
            "key_backup": {
                "kdf_params_json": DEFAULT_KDF_PARAMS,
                "password_wrapped_vault": _b64(os.urandom(64)),
                "recovery_wrapped_vault": _b64(os.urandom(64)),
            },
        },
    )
    assert r.status_code == 201, r.text
    data = r.json()
    return {
        "user_id": data["user"]["id"],
        "token": data["access_token"],
        "device_id": dev["device_id"],
        "sig_kp": dev["sig_kp"],
        "kem_kp": dev["kem_kp"],
    }


def _register_extra_device(client: TestClient, user: dict[str, Any]) -> dict[str, Any]:
    dev = _make_device_bundle()
    r = client.post(
        "/api/v1/keys/devices",
        json=dev["payload"],
        headers=_bearer(user["token"]),
    )
    assert r.status_code == 201, r.text
    return {
        "device_id": dev["device_id"],
        "sig_kp": dev["sig_kp"],
        "kem_kp": dev["kem_kp"],
    }


def _promote_role(engine: Engine, user_id: str, role: str) -> None:
    with SyncSession(engine) as s:
        u = s.get(User, UUID(user_id))
        assert u is not None
        u.role = role
        s.commit()


def _create_campfire(
    client: TestClient,
    token: str,
    name: str = "game-hall",
    scene_id: str = "medieval_tavern_2d_v1",
) -> str:
    r = client.post(
        "/api/v1/channels",
        json={"name": name, "type": "campfire", "scene_id": scene_id},
        headers=_bearer(token),
    )
    assert r.status_code == 201, r.text
    return r.json()["id"]


def _sign_table_envelope(
    user: dict[str, Any],
    channel_id: str,
    table_id: str,
    cartridge_id: str,
    table_epoch: int,
    seq: int,
    nonce: bytes,
    ciphertext: bytes,
) -> bytes:
    aad = build_table_state_aad(
        channel_id,
        table_id,
        cartridge_id,
        table_epoch,
        seq,
        user["device_id"],
    )
    return sig_sign(
        user["sig_kp"].private_key,
        aad + b"|" + nonce + ciphertext,
        domain_prefix=TABLE_STATE_SIG_DOMAIN,
    )


def _sign_table_slice(
    sender: dict[str, Any],
    channel_id: str,
    table_id: str,
    table_epoch: int,
    seat_index: int,
    recipient_device_id: UUID,
    kem_ct: bytes,
    wrapped_slice: bytes,
) -> bytes:
    aad = build_table_slice_aad(
        channel_id,
        table_id,
        table_epoch,
        seat_index,
        sender["device_id"],
        recipient_device_id,
    )
    return sig_sign(
        sender["sig_kp"].private_key,
        aad + b"|" + kem_ct + wrapped_slice,
        domain_prefix=TABLE_SLICE_SIG_DOMAIN,
    )


# ---------------------------------------------------------------------------
# 1. Capability & Zero-DB-Persistence Checks
# ---------------------------------------------------------------------------


def test_tabletop_wasm_capability_and_zero_db_tables(tmp_path: Path) -> None:
    app, _engine, _ws, _lk, _rs, _reg = _make_test_env(tmp_path)
    with TestClient(app) as client:
        info = client.get("/api/v1/info")
        assert info.status_code == 200
        assert "tabletop_wasm" in info.json()["capabilities"]

    table_names = set(Base.metadata.tables.keys())
    forbidden = [t for t in table_names if "table" in t.lower() or "cartridge" in t.lower()]
    assert forbidden == [], f"Unexpected persisted tabletop DB tables: {forbidden}"


# ---------------------------------------------------------------------------
# 2. Manifest Parsing & Backwards Compatibility
# ---------------------------------------------------------------------------


def test_builtin_manifests_tables_and_backwards_compat(tmp_path: Path) -> None:
    registry = RoomManifestRegistry()

    forest = registry.get("forest_camp_v1")
    assert forest is not None
    assert "Table_hearth_01" in forest.table_ids
    assert any(t.id == "Table_hearth_01" for t in forest.tables)
    assert registry.valid_table_ids("forest_camp_v1") == frozenset({"Table_hearth_01"})

    retro = registry.get("retro_forest_camp_2d_v1")
    assert retro is not None
    assert "Table_hearth_01" in retro.table_ids
    assert registry.valid_table_ids("retro_forest_camp_2d_v1") == frozenset({"Table_hearth_01"})

    tavern = registry.get("medieval_tavern_2d_v1")
    assert tavern is not None
    assert tavern.table_ids == frozenset({"Table_hearth_01", "Table_bar_01"})
    assert len(tavern.tables) == 2

    # Custom manifest without `tables` stays 100% backwards-compatible.
    custom_dir = tmp_path / "manifests"
    custom_dir.mkdir()
    custom_manifest = {
        "schema_version": 1,
        "scene_id": "legacy_custom_camp",
        "display_name": "Legacy Camp",
        "renderer": "2d",
        "theme_tag": "cozy",
        "max_occupants": 8,
        "spawns": [{"id": "Spawn_01", "position": [0.0, 0.0, 0.0]}],
        "seats": [{"id": "Seat_01", "position": [1.0, 0.0, 0.0]}],
        "screens": [],
    }
    (custom_dir / "legacy_custom_camp.manifest.json").write_text(
        json.dumps(custom_manifest), encoding="utf-8"
    )
    custom_reg = RoomManifestRegistry(custom_dir)
    loaded_legacy = custom_reg.get("legacy_custom_camp")
    assert loaded_legacy is not None
    assert loaded_legacy.tables == ()
    assert loaded_legacy.table_ids == frozenset()

    # manifest_from_custom_room without tables key.
    row = SimpleNamespace(
        scene_id="custom_no_tables",
        manifest_json=custom_manifest,
        theme_tag="cozy",
        max_occupants=8,
        renderer="2d",
        display_name="No Tables",
        tile_size=16,
        mood_preset="cozy_dusk",
        source="server_e2ee",
        scene_sha384="a" * 96,
        workshop_id=None,
    )
    parsed = manifest_from_custom_room(row)
    assert parsed.tables == ()
    assert parsed.table_ids == frozenset()


def test_custom_scene_without_tables_allows_only_table_hearth_01(tmp_path: Path) -> None:
    custom_dir = tmp_path / "manifests"
    custom_dir.mkdir()
    legacy_manifest = {
        "schema_version": 1,
        "scene_id": "legacy_no_tables",
        "display_name": "Legacy No Tables",
        "renderer": "2d",
        "theme_tag": "cozy",
        "max_occupants": 8,
        "spawns": [{"id": "Spawn_01", "position": [0.0, 0.0, 0.0]}],
        "seats": [{"id": "Seat_01", "position": [1.0, 0.0, 0.0]}],
        "screens": [],
    }
    (custom_dir / "legacy_no_tables.manifest.json").write_text(
        json.dumps(legacy_manifest), encoding="utf-8"
    )
    app, engine, _ws, _lk, _rs, _reg = _make_test_env(tmp_path, manifests_dir=custom_dir)
    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        _promote_role(engine, alice["user_id"], "owner")
        ch_id = _create_campfire(client, alice["token"], scene_id="legacy_no_tables")
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(alice["token"])
        ).status_code == 200

        bad = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_bar_01/open",
            json={"cartridge_id": "chess_v1", "cartridge_sha384": "b" * 96, "max_seats": 2},
            headers=_bearer(alice["token"]),
        )
        assert bad.status_code == 422

        ok = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "chess_v1", "cartridge_sha384": "b" * 96, "max_seats": 2},
            headers=_bearer(alice["token"]),
        )
        assert ok.status_code == 200
        assert ok.json()["table"]["table_id"] == "Table_hearth_01"


# ---------------------------------------------------------------------------
# 3. PQ Domain Builders & Commit-Reveal RNG Vectors
# ---------------------------------------------------------------------------


def test_pqc_tabletop_domain_builders_and_rng_vectors() -> None:
    ch_id = UUID("11223344-5566-7788-99AA-BBCCDDEEFF00")
    s_dev = UUID("AABBCCDD-1122-3344-5566-778899001122")
    r_dev = UUID("99887766-5544-3322-1100-AABBCCDDEEFF")
    wasm_hex = "AB" * 48
    manifest_hex = "CD" * 48

    pack_payload = build_cartridge_pack_sig_payload("poker_v1", "1.0.0", wasm_hex, manifest_hex)
    assert pack_payload == (
        CARTRIDGE_PACK_SIG_DOMAIN
        + f"poker_v1|1.0.0|{wasm_hex.lower()}|{manifest_hex.lower()}".encode()
    )

    state_aad = build_table_state_aad(ch_id, "Table_Hearth_01", "poker_v1", 2, 0, s_dev)
    assert state_aad == (
        TABLE_STATE_AAD_PREFIX
        + f"{str(ch_id).lower()}|Table_Hearth_01|poker_v1|2|0|{str(s_dev).lower()}".encode()
    )

    slice_aad = build_table_slice_aad(ch_id, "Table_Hearth_01", 2, 3, s_dev, r_dev)
    expected_slice = (
        f"{str(ch_id).lower()}|Table_Hearth_01|2|3|{str(s_dev).lower()}|{str(r_dev).lower()}"
    ).encode()
    assert slice_aad == TABLE_SLICE_AAD_PREFIX + expected_slice

    # Reject bad inputs.
    with pytest.raises(ValueError):
        build_cartridge_pack_sig_payload("bad|id", "1.0", wasm_hex, manifest_hex)
    with pytest.raises(ValueError):
        build_cartridge_pack_sig_payload("", "1.0", wasm_hex, manifest_hex)
    with pytest.raises(ValueError):
        build_cartridge_pack_sig_payload("ok_id", "1\n0", wasm_hex, manifest_hex)
    with pytest.raises(ValueError):
        build_cartridge_pack_sig_payload("ok_id", "1.0", "zz" * 48, manifest_hex)
    with pytest.raises(ValueError):
        build_table_state_aad(ch_id, "Table|1", "poker_v1", 1, 0, s_dev)
    with pytest.raises(ValueError):
        build_table_state_aad(ch_id, "Table_1", "poker_v1", 0, 0, s_dev)
    with pytest.raises(ValueError):
        build_table_state_aad(ch_id, "Table_1", "poker_v1", 1, -1, s_dev)
    with pytest.raises(ValueError):
        build_table_slice_aad(ch_id, "Table_1", 1, 8, s_dev, r_dev)
    with pytest.raises(ValueError):
        build_table_slice_aad(ch_id, "Table_1", 1, -1, s_dev, r_dev)

    # Commit-reveal RNG canonical HMAC-SHA384 commitment & round seed.
    salt = b"\x11" * 32
    seed0 = b"\x22" * 32
    seed1 = b"\x33" * 32
    commit = compute_rng_commit(ch_id, "Table_Hearth_01", 7, 2, salt, seed0)
    expected_commit = hmac.new(
        salt,
        RNG_COMMIT_PREFIX
        + f"{str(ch_id).lower()}|Table_Hearth_01|7|2|".encode()
        + seed0,
        hashlib.sha384,
    ).digest()
    assert commit == expected_commit

    rs_dict = derive_rng_round_seed(ch_id, "Table_Hearth_01", 7, {2: seed1, 0: seed0})
    rs_list = derive_rng_round_seed(ch_id, "Table_Hearth_01", 7, [(0, seed0), (2, seed1)])
    expected_seed = hmac.new(
        RNG_SEED_PREFIX + f"{str(ch_id).lower()}|Table_Hearth_01|7".encode(),
        bytes([0]) + seed0 + bytes([2]) + seed1,
        hashlib.sha384,
    ).digest()
    assert rs_dict == expected_seed
    assert rs_list == expected_seed

    with pytest.raises(ValueError):
        compute_rng_commit(ch_id, "Table_Hearth_01", 0, 0, b"\x00" * 16, seed0)
    with pytest.raises(ValueError):
        derive_rng_round_seed(ch_id, "Table_Hearth_01", 0, {})
    with pytest.raises(ValueError):
        derive_rng_round_seed(ch_id, "Table_Hearth_01", 0, [(0, seed0), (0, seed1)])


def test_pqc_tabletop_v1_vectors_parity() -> None:
    vec_path = (
        Path(__file__).resolve().parents[2]
        / "campfire-sdk"
        / "vectors"
        / "pqc_tabletop_v1_vectors.json"
    )
    if not vec_path.is_file():
        pytest.skip(f"Shared SDK vector file not present: {vec_path}")

    vec = json.loads(vec_path.read_text(encoding="utf-8"))

    consts = vec["constants"]
    assert consts["cartridge_pack_sig_domain_utf8"].encode() == CARTRIDGE_PACK_SIG_DOMAIN
    assert consts["table_state_aad_prefix_utf8"].encode() == TABLE_STATE_AAD_PREFIX
    assert consts["table_state_sig_domain_utf8"].encode() == TABLE_STATE_SIG_DOMAIN
    assert consts["table_slice_aad_prefix_utf8"].encode() == TABLE_SLICE_AAD_PREFIX
    assert consts["table_slice_sig_domain_utf8"].encode() == TABLE_SLICE_SIG_DOMAIN
    assert consts["rng_commit_prefix_utf8"].encode() == RNG_COMMIT_PREFIX
    assert consts["rng_seed_prefix_utf8"].encode() == RNG_SEED_PREFIX

    pack = vec["cartridge_pack_sig_payload"]
    got_pack = build_cartridge_pack_sig_payload(
        pack["cartridge_id"],
        pack["version"],
        pack["wasm_sha384"],
        pack["manifest_sha384"],
    )
    assert got_pack.decode("utf-8") == pack["expected_utf8"]
    assert got_pack.hex() == pack["expected_hex"]

    state = vec["table_state_aad"]
    got_state = build_table_state_aad(
        state["channel_id"],
        state["table_id"],
        state["cartridge_id"],
        state["table_epoch"],
        state["seq"],
        state["sender_device_id"],
    )
    assert got_state.decode("utf-8") == state["expected_utf8"]
    assert got_state.hex() == state["expected_hex"]

    slc = vec["table_slice_aad"]
    got_slice = build_table_slice_aad(
        slc["channel_id"],
        slc["table_id"],
        slc["table_epoch"],
        slc["seat_index"],
        slc["sender_device_id"],
        slc["recipient_device_id"],
    )
    assert got_slice.decode("utf-8") == slc["expected_utf8"]
    assert got_slice.hex() == slc["expected_hex"]

    rc = vec["rng_commit"]
    got_commit = compute_rng_commit(
        rc["channel_id"],
        rc["table_id"],
        rc["round_id"],
        rc["seat_index"],
        bytes.fromhex(rc["salt_32b_hex"]),
        bytes.fromhex(rc["seed_32b_hex"]),
    )
    assert got_commit.hex() == rc["expected_hex"]

    rs = vec["rng_round_seed"]
    unordered = [
        (entry["seat_index"], bytes.fromhex(entry["seed_32b_hex"]))
        for entry in rs["seat_seeds_unordered"]
    ]
    got_seed = derive_rng_round_seed(
        rs["channel_id"],
        rs["table_id"],
        rs["round_id"],
        unordered,
    )
    assert got_seed.hex() == rs["expected_hex"]

    for idx_str, expected_u32 in rs["expected_u32"].items():
        idx = int(idx_str)
        got_u32 = struct.unpack(
            ">I", hashlib.sha384(got_seed + struct.pack(">I", idx)).digest()[:4]
        )[0]
        assert got_u32 == expected_u32


# ---------------------------------------------------------------------------
# 4. Table Lifecycle, Monotonic Epoch & Snapshot Hydration
# ---------------------------------------------------------------------------


def test_table_lifecycle_monotonic_epoch_and_snapshot(tmp_path: Path) -> None:
    app, engine, ws_hub, _lk, _rs, _reg = _make_test_env(tmp_path)
    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        bob = _register_user(client, "bob")
        carol = _register_user(client, "carol")
        _promote_role(engine, alice["user_id"], "owner")
        ch_id = _create_campfire(client, alice["token"])

        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(alice["token"])
        ).status_code == 200
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(bob["token"])
        ).status_code == 200
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(carol["token"])
        ).status_code == 200

        # Unknown table rejected.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_fake/open",
                json={"cartridge_id": "liars_dice", "cartridge_sha384": "a" * 96, "max_seats": 2},
                headers=_bearer(alice["token"]),
            ).status_code
            == 422
        )

        # Extra fields forbidden.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
                json={
                    "cartridge_id": "liars_dice",
                    "cartridge_sha384": "a" * 96,
                    "max_seats": 2,
                    "unexpected": True,
                },
                headers=_bearer(alice["token"]),
            ).status_code
            == 422
        )

        # Open table epoch 1 (alice auto-seated at 0).
        opened = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "liars_dice", "cartridge_sha384": "A" * 96, "max_seats": 2},
            headers=_bearer(alice["token"]),
        )
        assert opened.status_code == 200, opened.text
        t1 = opened.json()["table"]
        assert t1["table_epoch"] == 1
        assert t1["open"] is True
        assert t1["cartridge_sha384"] == "a" * 96
        assert t1["seats"] == {"0": alice["user_id"].lower()}

        # Re-opening while open returns 409.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
                json={"cartridge_id": "liars_dice", "cartridge_sha384": "a" * 96, "max_seats": 2},
                headers=_bearer(bob["token"]),
            ).status_code
            == 409
        )

        # Bob conflict on seat 0 -> 409.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
                json={"action": "join", "seat_index": 0},
                headers=_bearer(bob["token"]),
            ).status_code
            == 409
        )

        # Bob auto-assigns seat 1.
        bob_seat = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
            json={"action": "join"},
            headers=_bearer(bob["token"]),
        )
        assert bob_seat.status_code == 200
        assert bob_seat.json()["table"]["seats"]["1"] == bob["user_id"].lower()

        # Table full for Carol -> 409.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
                json={"action": "join"},
                headers=_bearer(carol["token"]),
            ).status_code
            == 409
        )

        # Snapshot hydrates open table.
        snap_resp = client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(carol["token"])
        )
        assert snap_resp.status_code == 200
        snap_tables = snap_resp.json()["room_snapshot"]["tables"]
        assert len(snap_tables) == 1
        assert snap_tables[0]["table_epoch"] == 1

        # GET /tables lists open table.
        listed = client.get(
            f"/api/v1/channels/{ch_id}/tables", headers=_bearer(carol["token"])
        )
        assert listed.status_code == 200
        assert len(listed.json()["tables"]) == 1

        # Close table & reopen -> epoch 2.
        closed = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/close",
            headers=_bearer(alice["token"]),
        )
        assert closed.status_code == 200
        assert closed.json()["table"]["open"] is False
        assert closed.json()["table"]["table_epoch"] == 1

        reopened = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "b" * 96, "max_seats": 4},
            headers=_bearer(bob["token"]),
        )
        assert reopened.status_code == 200
        assert reopened.json()["table"]["table_epoch"] == 2

        table_events = [e for e in ws_hub.events if e[1] == "table_session_updated"]
        assert len(table_events) >= 4


# ---------------------------------------------------------------------------
# 5. Signed Envelope Relay, Tamper Rejection & Monotonic Seq
# ---------------------------------------------------------------------------


def test_table_envelope_signature_tamper_and_monotonic_seq(tmp_path: Path) -> None:
    app, engine, ws_hub, _lk, _rs, _reg = _make_test_env(tmp_path)
    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        bob = _register_user(client, "bob")
        _promote_role(engine, alice["user_id"], "owner")
        ch_id = _create_campfire(client, alice["token"])

        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(alice["token"])
        ).status_code == 200
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(bob["token"])
        ).status_code == 200

        opened = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "chess_v1", "cartridge_sha384": "c" * 96, "max_seats": 2},
            headers=_bearer(alice["token"]),
        ).json()["table"]
        epoch = opened["table_epoch"]

        nonce = os.urandom(12)
        ct = b"opaque-state-ciphertext-v0"
        sig = _sign_table_envelope(
            alice, ch_id, "Table_hearth_01", "chess_v1", epoch, 0, nonce, ct
        )

        # Unseated bob rejected 403.
        bob_sig = _sign_table_envelope(
            bob, ch_id, "Table_hearth_01", "chess_v1", epoch, 0, nonce, ct
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/envelope",
                json={
                    "table_epoch": epoch,
                    "seq": 0,
                    "envelope_kind": "state",
                    "nonce_b64": _b64(nonce),
                    "ciphertext_b64": _b64(ct),
                    "sender_device_id": str(bob["device_id"]),
                    "sender_sig_b64": _b64(bob_sig),
                },
                headers=_bearer(bob["token"]),
            ).status_code
            == 403
        )

        # Tampered ciphertext rejected 400.
        tampered = b"tampered-state-ciphertext!"
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/envelope",
                json={
                    "table_epoch": epoch,
                    "seq": 0,
                    "envelope_kind": "state",
                    "nonce_b64": _b64(nonce),
                    "ciphertext_b64": _b64(tampered),
                    "sender_device_id": str(alice["device_id"]),
                    "sender_sig_b64": _b64(sig),
                },
                headers=_bearer(alice["token"]),
            ).status_code
            == 400
        )

        # Valid seq=0 accepted & broadcasts table_state_updated.
        ok0 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/envelope",
            json={
                "table_epoch": epoch,
                "seq": 0,
                "envelope_kind": "state",
                "nonce_b64": _b64(nonce),
                "ciphertext_b64": _b64(ct),
                "sender_device_id": str(alice["device_id"]),
                "sender_sig_b64": _b64(sig),
            },
            headers=_bearer(alice["token"]),
        )
        assert ok0.status_code == 200, ok0.text
        state_events = [e for e in ws_hub.events if e[1] == "table_state_updated"]
        assert len(state_events) == 1
        assert state_events[0][2]["seq"] == 0

        # Replayed seq=0 rejected 409.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/envelope",
                json={
                    "table_epoch": epoch,
                    "seq": 0,
                    "envelope_kind": "rng_commit",
                    "nonce_b64": _b64(nonce),
                    "ciphertext_b64": _b64(ct),
                    "sender_device_id": str(alice["device_id"]),
                    "sender_sig_b64": _b64(sig),
                },
                headers=_bearer(alice["token"]),
            ).status_code
            == 409
        )

        # Monotonic seq=1 rng_reveal accepted.
        ct1 = b"opaque-rng-reveal-v1"
        sig1 = _sign_table_envelope(
            alice, ch_id, "Table_hearth_01", "chess_v1", epoch, 1, nonce, ct1
        )
        ok1 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/envelope",
            json={
                "table_epoch": epoch,
                "seq": 1,
                "envelope_kind": "rng_reveal",
                "nonce_b64": _b64(nonce),
                "ciphertext_b64": _b64(ct1),
                "sender_device_id": str(alice["device_id"]),
                "sender_sig_b64": _b64(sig1),
            },
            headers=_bearer(alice["token"]),
        )
        assert ok1.status_code == 200
        assert ok1.json()["seq"] == 1


# ---------------------------------------------------------------------------
# 6. Private Seat Slices: Strict Seat + Device Isolation & Targeted WS
# ---------------------------------------------------------------------------


def test_table_private_slices_strict_seat_and_device_isolation(tmp_path: Path) -> None:
    app, engine, ws_hub, _lk, _rs, _reg = _make_test_env(tmp_path)
    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        bob = _register_user(client, "bob")
        bob_dev2 = _register_extra_device(client, bob)
        carol = _register_user(client, "carol")
        _promote_role(engine, alice["user_id"], "owner")
        ch_id = _create_campfire(client, alice["token"])

        for u in (alice, bob, carol):
            assert client.post(
                f"/api/v1/channels/{ch_id}/join", headers=_bearer(u["token"])
            ).status_code == 200

        opened = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "d" * 96, "max_seats": 4},
            headers=_bearer(alice["token"]),
        ).json()["table"]
        epoch = opened["table_epoch"]
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
                json={"action": "join", "seat_index": 1},
                headers=_bearer(bob["token"]),
            ).status_code
            == 200
        )

        kem_ct, _ss = kem_encapsulate(bob["kem_kp"].public_key)
        wrapped_slice = b"encrypted-hole-cards-for-bob-dev1"
        sig_ok = _sign_table_slice(
            alice, ch_id, "Table_hearth_01", epoch, 1, bob["device_id"], kem_ct, wrapped_slice
        )

        # Wrong recipient_user_id for seat 1 (carol doesn't hold seat 1) -> 403.
        bad_sig = _sign_table_slice(
            alice, ch_id, "Table_hearth_01", epoch, 1, carol["device_id"], kem_ct, wrapped_slice
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
                json={
                    "table_epoch": epoch,
                    "seat_index": 1,
                    "sender_device_id": str(alice["device_id"]),
                    "envelopes": [
                        {
                            "recipient_user_id": carol["user_id"],
                            "recipient_device_id": str(carol["device_id"]),
                            "kem_ciphertext_b64": _b64(kem_ct),
                            "wrapped_slice_b64": _b64(wrapped_slice),
                            "sender_sig_b64": _b64(bad_sig),
                        }
                    ],
                },
                headers=_bearer(alice["token"]),
            ).status_code
            == 403
        )

        # Device belonging to another user (carol's device claimed as bob's) -> 403.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
                json={
                    "table_epoch": epoch,
                    "seat_index": 1,
                    "sender_device_id": str(alice["device_id"]),
                    "envelopes": [
                        {
                            "recipient_user_id": bob["user_id"],
                            "recipient_device_id": str(carol["device_id"]),
                            "kem_ciphertext_b64": _b64(kem_ct),
                            "wrapped_slice_b64": _b64(wrapped_slice),
                            "sender_sig_b64": _b64(bad_sig),
                        }
                    ],
                },
                headers=_bearer(alice["token"]),
            ).status_code
            == 403
        )

        # Valid upload to bob's device 1 -> 201 and targeted WS delivery ONLY to device 1.
        ws_hub.events.clear()
        ws_hub.targeted_events.clear()
        up = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
            json={
                "table_epoch": epoch,
                "seat_index": 1,
                "sender_device_id": str(alice["device_id"]),
                "envelopes": [
                    {
                        "recipient_user_id": bob["user_id"],
                        "recipient_device_id": str(bob["device_id"]),
                        "kem_ciphertext_b64": _b64(kem_ct),
                        "wrapped_slice_b64": _b64(wrapped_slice),
                        "sender_sig_b64": _b64(sig_ok),
                    }
                ],
            },
            headers=_bearer(alice["token"]),
        )
        assert up.status_code == 201, up.text
        assert not any(
            e[1] == "table_private_slice" and e[0].startswith("channel:") for e in ws_hub.events
        )
        assert len(ws_hub.targeted_events) == 1
        t_uid, t_dev, t_type, _t_payload = ws_hub.targeted_events[0]
        assert t_uid == bob["user_id"].lower()
        assert t_dev == str(bob["device_id"]).lower()
        assert t_type == "table_private_slice"

        # Non-holder Carol rejected 403.
        assert (
            client.get(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
                params={"epoch": epoch, "device_id": str(bob["device_id"])},
                headers=_bearer(carol["token"]),
            ).status_code
            == 403
        )
        assert (
            client.get(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
                params={"epoch": epoch, "device_id": str(carol["device_id"])},
                headers=_bearer(carol["token"]),
            ).status_code
            == 403
        )

        # Wrong device owned by Bob (dev2) gets empty list.
        dev2_res = client.get(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
            params={"epoch": epoch, "device_id": str(bob_dev2["device_id"])},
            headers=_bearer(bob["token"]),
        )
        assert dev2_res.status_code == 200
        assert dev2_res.json() == []

        # Bob's seat-holding target device gets his slice.
        dev1_res = client.get(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
            params={"epoch": epoch, "device_id": str(bob["device_id"])},
            headers=_bearer(bob["token"]),
        )
        assert dev1_res.status_code == 200
        assert len(dev1_res.json()) == 1
        assert dev1_res.json()[0]["wrapped_slice_b64"] == _b64(wrapped_slice)

        # Alice (seated at seat 0, not seat 1) cannot read Bob's slice.
        alice_res = client.get(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
            params={"epoch": epoch, "device_id": str(alice["device_id"])},
            headers=_bearer(alice["token"]),
        )
        assert alice_res.status_code == 200
        assert alice_res.json() == []


# ---------------------------------------------------------------------------
# 7. Cleanup Paths: Leave, Kick, Flip-to-Private, Expired Reservation, Room Finished
# ---------------------------------------------------------------------------


def test_table_cleanup_on_leave_kick_flip_private_and_expiry(tmp_path: Path) -> None:
    now_holder = [100.0]

    def _clock() -> float:
        return now_holder[0]

    app, engine, ws_hub, _lk, room_state, _reg = _make_test_env(tmp_path, clock=_clock)
    with TestClient(app) as client:
        owner = _register_user(client, "owner")
        bob = _register_user(client, "bob")
        _promote_role(engine, owner["user_id"], "owner")
        ch_id = _create_campfire(client, owner["token"])

        # --- Leave closes empty table and purges slices ---
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(owner["token"])
        ).status_code == 200
        t1 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "1" * 96, "max_seats": 2},
            headers=_bearer(owner["token"]),
        ).json()["table"]
        ep1 = t1["table_epoch"]
        kem_ct, _ss = kem_encapsulate(owner["kem_kp"].public_key)
        slice_bytes = b"ephemeral-secret-slice"
        sig = _sign_table_slice(
            owner, ch_id, "Table_hearth_01", ep1, 0, owner["device_id"], kem_ct, slice_bytes
        )
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
                json={
                    "table_epoch": ep1,
                    "seat_index": 0,
                    "sender_device_id": str(owner["device_id"]),
                    "envelopes": [
                        {
                            "recipient_user_id": owner["user_id"],
                            "recipient_device_id": str(owner["device_id"]),
                            "kem_ciphertext_b64": _b64(kem_ct),
                            "wrapped_slice_b64": _b64(slice_bytes),
                            "sender_sig_b64": _b64(sig),
                        }
                    ],
                },
                headers=_bearer(owner["token"]),
            ).status_code
            == 201
        )

        ws_hub.events.clear()
        assert client.post(
            f"/api/v1/channels/{ch_id}/leave", headers=_bearer(owner["token"])
        ).status_code == 200
        assert any(
            e[1] == "table_session_updated" and e[2]["table"]["open"] is False
            for e in ws_hub.events
        )
        assert (
            client.get(
                f"/api/v1/channels/{ch_id}/tables", headers=_bearer(owner["token"])
            ).json()["tables"]
            == []
        )

        # --- Kick unseats Bob & closes table when empty ---
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(bob["token"])
        ).status_code == 200
        t2 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "1" * 96, "max_seats": 2},
            headers=_bearer(bob["token"]),
        ).json()["table"]
        assert t2["table_epoch"] > ep1

        ws_hub.events.clear()
        kick_res = client.post(
            f"/api/v1/channels/{ch_id}/moderation/kick",
            json={"target_user_id": bob["user_id"], "ban": False},
            headers=_bearer(owner["token"]),
        )
        assert kick_res.status_code == 200
        assert any(
            e[1] == "table_session_updated" and e[2]["table"]["open"] is False
            for e in ws_hub.events
        )

        # --- Flip-to-private evicts non-member and closes empty table ---
        carol = _register_user(client, "carol")
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(carol["token"])
        ).status_code == 200
        t3 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "1" * 96, "max_seats": 2},
            headers=_bearer(carol["token"]),
        ).json()["table"]
        assert t3["table_epoch"] > t2["table_epoch"]

        ws_hub.events.clear()
        flip = client.patch(
            f"/api/v1/channels/{ch_id}",
            json={"is_private": True},
            headers=_bearer(owner["token"]),
        )
        assert flip.status_code == 200
        assert any(
            e[1] == "table_session_updated" and e[2]["table"]["open"] is False
            for e in ws_hub.events
        )

        # --- Expired reservation closes table & monotonic epoch survives prune_idle_rooms ---
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(owner["token"])
        ).status_code == 200
        t4 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "1" * 96, "max_seats": 2},
            headers=_bearer(owner["token"]),
        ).json()["table"]
        assert t4["table_epoch"] > t3["table_epoch"]

        # Advance past 30s reservation TTL without joining LiveKit.
        now_holder[0] += 60.0
        ws_hub.events.clear()
        assert client.get(
            f"/api/v1/channels/{ch_id}/tables", headers=_bearer(owner["token"])
        ).json()["tables"] == []

        # Re-joining drains pending_table_updates and broadcasts table_session_updated.
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(owner["token"])
        ).status_code == 200
        assert any(
            e[1] == "table_session_updated" and e[2]["table"]["open"] is False
            for e in ws_hub.events
        )

        # Open again, advance past both reservation TTL and Bob's 900s kick exclusion, then prune.
        t5 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "1" * 96, "max_seats": 2},
            headers=_bearer(owner["token"]),
        ).json()["table"]
        assert t5["table_epoch"] > t4["table_epoch"]
        now_holder[0] += 1000.0

        import asyncio

        pruned = asyncio.run(room_state.prune_idle_rooms())
        assert pruned >= 1

        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(owner["token"])
        ).status_code == 200
        t6 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "1" * 96, "max_seats": 2},
            headers=_bearer(owner["token"]),
        ).json()["table"]
        assert t6["table_epoch"] > t5["table_epoch"]

        # --- room_finished clears table & preserves monotonic epoch ---
        finished = asyncio.run(room_state.mark_room_finished(ch_id))
        assert len(finished.tables_updated) == 1
        assert finished.tables_updated[0]["open"] is False
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(owner["token"])
        ).status_code == 200
        t7 = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "1" * 96, "max_seats": 2},
            headers=_bearer(owner["token"]),
        ).json()["table"]
        assert t7["table_epoch"] > t6["table_epoch"]


def test_table_epoch_bumped_and_slices_purged_on_partial_leave_and_kick(
    tmp_path: Path,
) -> None:
    app, engine, ws_hub, _lk, room_state, _reg = _make_test_env(tmp_path)

    def _upload_slice(
        client: TestClient,
        ch_id: str,
        sender: dict[str, Any],
        recipient: dict[str, Any],
        epoch: int,
        seat_index: int,
        payload: bytes,
    ) -> Any:
        kem_ct, _ss = kem_encapsulate(recipient["kem_kp"].public_key)
        sig = _sign_table_slice(
            sender,
            ch_id,
            "Table_hearth_01",
            epoch,
            seat_index,
            recipient["device_id"],
            kem_ct,
            payload,
        )
        return client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
            json={
                "table_epoch": epoch,
                "seat_index": seat_index,
                "sender_device_id": str(sender["device_id"]),
                "envelopes": [
                    {
                        "recipient_user_id": recipient["user_id"],
                        "recipient_device_id": str(recipient["device_id"]),
                        "kem_ciphertext_b64": _b64(kem_ct),
                        "wrapped_slice_b64": _b64(payload),
                        "sender_sig_b64": _b64(sig),
                    }
                ],
            },
            headers=_bearer(sender["token"]),
        )

    with TestClient(app) as client:
        alice = _register_user(client, "alice")
        bob = _register_user(client, "bob")
        _promote_role(engine, alice["user_id"], "owner")
        ch_id = _create_campfire(client, alice["token"])

        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(alice["token"])
        ).status_code == 200
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(bob["token"])
        ).status_code == 200

        opened = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/open",
            json={"cartridge_id": "poker_v1", "cartridge_sha384": "e" * 96, "max_seats": 4},
            headers=_bearer(alice["token"]),
        ).json()["table"]
        ep1 = opened["table_epoch"]
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
                json={"action": "join", "seat_index": 1},
                headers=_bearer(bob["token"]),
            ).status_code
            == 200
        )

        # Upload slices for both A (seat 0) and B (seat 1).
        assert _upload_slice(client, ch_id, alice, alice, ep1, 0, b"alice-ep1").status_code == 201
        assert _upload_slice(client, ch_id, alice, bob, ep1, 1, b"bob-ep1").status_code == 201
        table_obj = room_state._rooms[ch_id.lower()].tables["Table_hearth_01"]
        assert len(table_obj.slices) == 2

        # B leaves seat -> table stays open with A, epoch increments, slices purged.
        leave_res = client.post(
            f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
            json={"action": "leave", "seat_index": 1},
            headers=_bearer(bob["token"]),
        )
        assert leave_res.status_code == 200
        ep2 = leave_res.json()["table"]["table_epoch"]
        assert leave_res.json()["table"]["open"] is True
        assert ep2 > ep1
        assert table_obj.slices == {}
        assert room_state._table_epoch_floors[(ch_id.lower(), "Table_hearth_01")] == ep2

        # Stale epoch upload rejected 409 & stale slice read returns empty.
        assert _upload_slice(client, ch_id, alice, alice, ep1, 0, b"stale-ep1").status_code == 409
        assert (
            client.get(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/slices",
                params={"epoch": ep1, "device_id": str(alice["device_id"])},
                headers=_bearer(alice["token"]),
            ).json()
            == []
        )

        # Re-seat B, upload slices for both A and B at ep2.
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
                json={"action": "join", "seat_index": 1},
                headers=_bearer(bob["token"]),
            ).status_code
            == 200
        )
        assert _upload_slice(client, ch_id, alice, alice, ep2, 0, b"alice-ep2").status_code == 201
        assert _upload_slice(client, ch_id, alice, bob, ep2, 1, b"bob-ep2").status_code == 201
        assert len(table_obj.slices) == 2

        # Kick B from room -> table stays open with A, epoch increments again, slices purged.
        ws_hub.events.clear()
        kick_res = client.post(
            f"/api/v1/channels/{ch_id}/moderation/kick",
            json={"target_user_id": bob["user_id"], "ban": False},
            headers=_bearer(alice["token"]),
        )
        assert kick_res.status_code == 200
        ep3 = table_obj.table_epoch
        assert ep3 > ep2
        assert table_obj.open is True
        assert table_obj.seats == {0: alice["user_id"].lower()}
        assert table_obj.slices == {}
        assert room_state._table_epoch_floors[(ch_id.lower(), "Table_hearth_01")] == ep3
        assert any(
            e[1] == "table_session_updated"
            and e[2]["table"]["open"] is True
            and e[2]["table"]["table_epoch"] == ep3
            for e in ws_hub.events
        )

        # Stale ep2 upload rejected 409.
        assert _upload_slice(client, ch_id, alice, alice, ep2, 0, b"stale-ep2").status_code == 409

        # B banned from room while seated -> epoch increments again & slices purged.
        carol = _register_user(client, "carol")
        assert client.post(
            f"/api/v1/channels/{ch_id}/join", headers=_bearer(carol["token"])
        ).status_code == 200
        assert (
            client.post(
                f"/api/v1/channels/{ch_id}/tables/Table_hearth_01/seat",
                json={"action": "join", "seat_index": 1},
                headers=_bearer(carol["token"]),
            ).status_code
            == 200
        )
        assert _upload_slice(client, ch_id, alice, alice, ep3, 0, b"alice-ep3").status_code == 201
        assert _upload_slice(client, ch_id, alice, carol, ep3, 1, b"carol-ep3").status_code == 201
        assert len(table_obj.slices) == 2

        ban_res = client.post(
            f"/api/v1/channels/{ch_id}/moderation/kick",
            json={"target_user_id": carol["user_id"], "ban": True},
            headers=_bearer(alice["token"]),
        )
        assert ban_res.status_code == 200
        ep4 = table_obj.table_epoch
        assert ep4 > ep3
        assert table_obj.open is True
        assert table_obj.seats == {0: alice["user_id"].lower()}
        assert table_obj.slices == {}
        assert room_state._table_epoch_floors[(ch_id.lower(), "Table_hearth_01")] == ep4

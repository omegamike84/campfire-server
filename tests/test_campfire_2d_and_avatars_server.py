"""Wave 1 tests: multi-scene 2D/3D manifests, seed policy, and per-channel avatar overrides."""

from __future__ import annotations

import io
import json
import secrets
from contextlib import redirect_stdout
from pathlib import Path
from typing import Any
from uuid import uuid4

import pytest
from alembic import command
from alembic.config import Config as AlembicConfig
from alembic.script import ScriptDirectory
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect, select, text
from sqlalchemy.orm import Session as SyncSession

from campfire_server.config import Settings
from campfire_server.db.models import Channel, ServerSettings, User, UserCampfireAvatar
from campfire_server.main import create_app
from campfire_server.rooms.manifests import RoomManifestRegistry
from tests.test_phase2_rbac_admin import (
    TEST_LK_KEY,
    TEST_LK_SECRET,
    _collect_until_type,
    _FakeLiveKitService,
    _register_user,
    _SqliteTestDb,
)

_SERVER_ROOT = Path(__file__).resolve().parent.parent


def _make_settings(**overrides: Any) -> Settings:
    defaults: dict[str, Any] = {
        "dev_mode": False,
        "secret_key": secrets.token_hex(32),
        "community_name": "Multi-Scene Campfire",
        "home_domain": "scenes.example",
        "livekit_api_key": TEST_LK_KEY,
        "livekit_api_secret": TEST_LK_SECRET,
        "livekit_public_url": "wss://scenes.example/livekit",
    }
    defaults.update(overrides)
    return Settings(**defaults)


def _preset_payload(name: str = "Ranger", *, is_default: bool = False) -> dict[str, Any]:
    return {
        "name": name,
        "theme_tag": "fantasy",
        "recipe_json": {
            "schema_version": 1,
            "rig": "humanoid_v1",
            "archetype": "ranger",
            "slots": {"cloak": "cloak_green_01"},
            "tints": {"cloak": "#2E7D32"},
        },
        "is_default": is_default,
    }


def test_all_three_manifests_load_and_sort_stably() -> None:
    registry = RoomManifestRegistry()
    manifests = registry.list_manifests()
    assert [m.scene_id for m in manifests] == [
        "retro_forest_camp_2d_v1",
        "medieval_tavern_2d_v1",
        "forest_camp_v1",
    ]

    expected_meta = {
        "retro_forest_camp_2d_v1": ("2d", "Retro Woodland Camp", "fantasy", 16, "cozy_dusk", 12),
        "medieval_tavern_2d_v1": ("2d", "Medieval Tavern", "tavern", 16, "warm_tavern", 12),
        "forest_camp_v1": ("3d", "Forest Camp", "fantasy", None, None, 12),
    }

    for manifest in manifests:
        renderer, display_name, theme_tag, tile_size, mood_preset, seat_count = expected_meta[
            manifest.scene_id
        ]
        assert manifest.schema_version == 1
        assert manifest.renderer == renderer
        assert manifest.display_name == display_name
        assert manifest.theme_tag == theme_tag
        assert manifest.tile_size == tile_size
        assert manifest.mood_preset == mood_preset
        assert manifest.max_occupants == 16
        assert len(manifest.spawn_ids) == 16
        for idx in range(1, 17):
            assert f"Spawn_{idx:02d}" in manifest.spawn_ids
        assert len(manifest.seat_ids) == seat_count
        assert all(sid.startswith("Seat_") for sid in manifest.seat_ids)
        assert manifest.screen_ids == frozenset({"Screen_main"})
        assert "keepers" not in manifest.raw

        audio_zones = manifest.raw.get("audio_zones")
        expected_zone_count = 3 if manifest.scene_id == "medieval_tavern_2d_v1" else 2
        assert isinstance(audio_zones, list) and len(audio_zones) == expected_zone_count
        assert all(
            isinstance(z, dict) and str(z.get("id", "")).startswith("AudioZone_")
            for z in audio_zones
        )

        audio = manifest.raw.get("audio")
        assert isinstance(audio, dict)
        assert isinstance(audio.get("default_track_id"), str) and audio["default_track_id"]
        playlist = audio.get("playlist")
        assert isinstance(playlist, list) and len(playlist) >= 1
        playlist_ids = {entry["id"] for entry in playlist}
        assert audio["default_track_id"] in playlist_ids
        emitters = audio.get("ambient_emitters")
        assert isinstance(emitters, list) and len(emitters) >= 1
        assert emitters[0]["sfx_id"] == "campfire"

        if renderer == "2d":
            assert manifest.raw.get("pixels_per_meter") == 16

    for retired in (
        "scifi_outpost_v1",
        "wild_west_saloon_v1",
        "starship_bridge_2d_v1",
        "wild_west_saloon_2d_v1",
        "dark_hearth_2d_v1",
    ):
        assert registry.get(retired) is None


def test_manifest_registry_rejects_invalid_renderer_and_tile_size(tmp_path: Path) -> None:
    bad_renderer = tmp_path / "bad_renderer.manifest.json"
    bad_renderer.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scene_id": "bad_renderer",
                "renderer": "voxel",
                "max_occupants": 8,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="renderer"):
        RoomManifestRegistry(tmp_path)

    bad_renderer.unlink()
    bad_tile = tmp_path / "bad_tile.manifest.json"
    bad_tile.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scene_id": "bad_tile",
                "renderer": "2d",
                "tile_size": 0,
                "max_occupants": 8,
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="tile_size"):
        RoomManifestRegistry(tmp_path)

    bad_tile.unlink()
    humanized = tmp_path / "my_cozy_camp.manifest.json"
    humanized.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scene_id": "my_cozy_camp",
                "renderer": "2d",
                "tile_size": 16,
                "max_occupants": 8,
            }
        ),
        encoding="utf-8",
    )
    loaded = RoomManifestRegistry(tmp_path).get("my_cozy_camp")
    assert loaded is not None
    assert loaded.display_name == "My Cozy Camp"


def test_info_returns_scenes_and_2d_bootstrap_policy() -> None:
    db = _SqliteTestDb()
    cfg = _make_settings()
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=_FakeLiveKitService())
    try:
        with TestClient(app) as client:
            info = client.get("/api/v1/info")
            assert info.status_code == 200
            body = info.json()
            assert "campfire_2d" in body["capabilities"]
            assert body["default_campfire_scene_id"] == "retro_forest_camp_2d_v1"
            assert len(body["scenes"]) == 3
            assert body["scenes"][0]["scene_id"] == "retro_forest_camp_2d_v1"
            assert body["scenes"][0]["renderer"] == "2d"
            assert body["scene_ids"] == [
                "retro_forest_camp_2d_v1",
                "medieval_tavern_2d_v1",
                "forest_camp_v1",
            ]
            retro = body["scenes"][0]
            assert retro == {
                "scene_id": "retro_forest_camp_2d_v1",
                "display_name": "Retro Woodland Camp",
                "renderer": "2d",
                "theme_tag": "fantasy",
                "max_occupants": 16,
                "tile_size": 16,
                "mood_preset": "cozy_dusk",
                "scene_source": "builtin",
                "scene_sha384": None,
                "workshop_id": None,
            }
            tavern = body["scenes"][1]
            assert tavern == {
                "scene_id": "medieval_tavern_2d_v1",
                "display_name": "Medieval Tavern",
                "renderer": "2d",
                "theme_tag": "tavern",
                "max_occupants": 16,
                "tile_size": 16,
                "mood_preset": "warm_tavern",
                "scene_source": "builtin",
                "scene_sha384": None,
                "workshop_id": None,
            }

            with SyncSession(db.engine) as s:
                settings_row = s.get(ServerSettings, 1)
                assert settings_row is not None
                assert settings_row.default_campfire_scene_id == "retro_forest_camp_2d_v1"
                campfires = (
                    s.execute(select(Channel).where(Channel.type == "campfire")).scalars().all()
                )
                assert len(campfires) == 1
                assert campfires[0].scene_id == "retro_forest_camp_2d_v1"
                assert campfires[0].name == "Retro Woodland Camp"
                assert campfires[0].theme_tag == "fantasy"

            owner = _register_user(client, db, username="owner", role="owner")

            # Invalid and retired default scenes rejected with 422
            for bad_scene in ("moon_base_v99", "starship_bridge_2d_v1", "scifi_outpost_v1"):
                bad_patch = client.patch(
                    "/api/v1/admin/settings",
                    headers=owner["headers"],
                    json={"default_campfire_scene_id": bad_scene},
                )
                assert bad_patch.status_code == 422

            # Valid PATCH updates default scene and broadcasts over WS
            with client.websocket_connect("/api/v1/ws") as ws:
                ws.send_json({"type": "auth", "token": owner["access_token"]})
                assert ws.receive_json()["type"] == "auth_ok"

                ok_patch = client.patch(
                    "/api/v1/admin/settings",
                    headers=owner["headers"],
                    json={"default_campfire_scene_id": "medieval_tavern_2d_v1"},
                )
                assert ok_patch.status_code == 200
                assert ok_patch.json()["default_campfire_scene_id"] == "medieval_tavern_2d_v1"

                evt = _collect_until_type(ws, "server_settings_updated")
                assert evt["payload"]["default_campfire_scene_id"] == "medieval_tavern_2d_v1"

            assert client.get("/api/v1/info").json()["default_campfire_scene_id"] == (
                "medieval_tavern_2d_v1"
            )

            # Creating a campfire channel with omitted scene_id uses the updated server default
            created_default = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={"name": "The Prancing Stag", "type": "campfire"},
            )
            assert created_default.status_code == 201, created_default.text
            ch_default = created_default.json()
            assert ch_default["scene_id"] == "medieval_tavern_2d_v1"
            assert ch_default["theme_tag"] == "tavern"

            # Explicit scene_id auto-fills theme_tag when omitted
            created_3d = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "3D Clearing",
                    "type": "campfire",
                    "scene_id": "forest_camp_v1",
                },
            )
            assert created_3d.status_code == 201, created_3d.text
            ch_3d = created_3d.json()
            assert ch_3d["scene_id"] == "forest_camp_v1"
            assert ch_3d["theme_tag"] == "fantasy"

            # Switching scene_id without theme_tag syncs theme_tag to new manifest
            switched = client.patch(
                f"/api/v1/channels/{ch_3d['id']}",
                headers=owner["headers"],
                json={"scene_id": "medieval_tavern_2d_v1"},
            )
            assert switched.status_code == 200, switched.text
            assert switched.json()["scene_id"] == "medieval_tavern_2d_v1"
            assert switched.json()["theme_tag"] == "tavern"

            # Explicit theme_tag is preserved when switching scene_id
            switched_custom = client.patch(
                f"/api/v1/channels/{ch_3d['id']}",
                headers=owner["headers"],
                json={"scene_id": "forest_camp_v1", "theme_tag": "custom_autumn"},
            )
            assert switched_custom.status_code == 200, switched_custom.text
            assert switched_custom.json()["scene_id"] == "forest_camp_v1"
            assert switched_custom.json()["theme_tag"] == "custom_autumn"

            # Invalid & retired scene_id on create & patch returns 422
            for bad_scene in ("unknown_2d", "wild_west_saloon_v1", "dark_hearth_2d_v1"):
                assert (
                    client.post(
                        "/api/v1/channels",
                        headers=owner["headers"],
                        json={"name": "Nope", "type": "campfire", "scene_id": bad_scene},
                    ).status_code
                    == 422
                )
                assert (
                    client.patch(
                        f"/api/v1/channels/{ch_3d['id']}",
                        headers=owner["headers"],
                        json={"scene_id": bad_scene},
                    ).status_code
                    == 422
                )
    finally:
        db.dispose()


def test_per_channel_avatar_overrides_crud_and_idor_guards() -> None:
    db = _SqliteTestDb()
    cfg = _make_settings()
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=_FakeLiveKitService())
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="owner", role="owner")
            alice = _register_user(client, db, username="alice", role="member")
            bob = _register_user(client, db, username="bob", role="member")

            pub_ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "Saloon",
                    "type": "campfire",
                    "scene_id": "medieval_tavern_2d_v1",
                },
            ).json()
            priv_ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "Secret Glade",
                    "type": "campfire",
                    "scene_id": "forest_camp_v1",
                    "is_private": True,
                },
            ).json()

            alice_p1 = client.post(
                "/api/v1/avatars/presets",
                headers=alice["headers"],
                json=_preset_payload("Cowboy"),
            )
            assert alice_p1.status_code == 201, alice_p1.text
            alice_p2 = client.post(
                "/api/v1/avatars/presets",
                headers=alice["headers"],
                json=_preset_payload("Captain"),
            )
            assert alice_p2.status_code == 201, alice_p2.text
            bob_p1 = client.post(
                "/api/v1/avatars/presets",
                headers=bob["headers"],
                json=_preset_payload("BobLook"),
            )
            assert bob_p1.status_code == 201, bob_p1.text

            # Initially empty
            empty = client.get("/api/v1/avatars/channel-overrides", headers=alice["headers"])
            assert empty.status_code == 200
            assert empty.json() == []

            # Set override on public channel
            set_res = client.put(
                f"/api/v1/avatars/channel-overrides/{pub_ch['id']}",
                headers=alice["headers"],
                json={"preset_id": alice_p1.json()["id"]},
            )
            assert set_res.status_code == 200, set_res.text
            assert set_res.json()["channel_id"] == pub_ch["id"]
            assert set_res.json()["preset_id"] == alice_p1.json()["id"]

            # Upsert override to second preset
            upd_res = client.put(
                f"/api/v1/avatars/channel-overrides/{pub_ch['id']}",
                headers=alice["headers"],
                json={"preset_id": alice_p2.json()["id"]},
            )
            assert upd_res.status_code == 200
            assert upd_res.json()["preset_id"] == alice_p2.json()["id"]

            listed = client.get("/api/v1/avatars/channel-overrides", headers=alice["headers"])
            assert listed.status_code == 200
            assert len(listed.json()) == 1
            assert listed.json()[0]["preset_id"] == alice_p2.json()["id"]

            # Cross-user preset IDOR rejected with 403
            idor = client.put(
                f"/api/v1/avatars/channel-overrides/{pub_ch['id']}",
                headers=alice["headers"],
                json={"preset_id": bob_p1.json()["id"]},
            )
            assert idor.status_code == 403

            # Nonexistent preset rejected with 404
            missing_preset = client.put(
                f"/api/v1/avatars/channel-overrides/{pub_ch['id']}",
                headers=alice["headers"],
                json={"preset_id": str(uuid4())},
            )
            assert missing_preset.status_code == 404

            # Private channel non-member rejected with 403
            priv_denied = client.put(
                f"/api/v1/avatars/channel-overrides/{priv_ch['id']}",
                headers=alice["headers"],
                json={"preset_id": alice_p1.json()["id"]},
            )
            assert priv_denied.status_code == 403

            # Delete override succeeds, second delete returns 404
            del_res = client.delete(
                f"/api/v1/avatars/channel-overrides/{pub_ch['id']}",
                headers=alice["headers"],
            )
            assert del_res.status_code == 204
            del_again = client.delete(
                f"/api/v1/avatars/channel-overrides/{pub_ch['id']}",
                headers=alice["headers"],
            )
            assert del_again.status_code == 404

            # Confirm ORM table has no leftover row for alice
            with SyncSession(db.engine) as s:
                rows = s.execute(select(UserCampfireAvatar)).scalars().all()
                assert rows == []
    finally:
        db.dispose()


def test_delete_avatar_preset_crud_idor_and_default_clear() -> None:
    db = _SqliteTestDb()
    cfg = _make_settings()
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=_FakeLiveKitService())
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="owner", role="owner")
            alice = _register_user(client, db, username="alice", role="member")
            bob = _register_user(client, db, username="bob", role="member")

            pub_ch = client.post(
                "/api/v1/channels",
                headers=owner["headers"],
                json={
                    "name": "Tavern",
                    "type": "campfire",
                    "scene_id": "medieval_tavern_2d_v1",
                },
            ).json()

            alice_p1 = client.post(
                "/api/v1/avatars/presets",
                headers=alice["headers"],
                json=_preset_payload("DefaultRanger", is_default=True),
            )
            assert alice_p1.status_code == 201, alice_p1.text
            preset_id = alice_p1.json()["id"]

            # Assign override referencing this preset
            ov = client.put(
                f"/api/v1/avatars/channel-overrides/{pub_ch['id']}",
                headers=alice["headers"],
                json={"preset_id": preset_id},
            )
            assert ov.status_code == 200

            # Bob cannot delete Alice's preset -> 403
            denied = client.delete(
                f"/api/v1/avatars/presets/{preset_id}",
                headers=bob["headers"],
            )
            assert denied.status_code == 403

            # Missing preset -> 404
            missing = client.delete(
                f"/api/v1/avatars/presets/{uuid4()}",
                headers=alice["headers"],
            )
            assert missing.status_code == 404

            # Alice deletes her own default preset -> 204
            deleted = client.delete(
                f"/api/v1/avatars/presets/{preset_id}",
                headers=alice["headers"],
            )
            assert deleted.status_code == 204

            # Second delete returns 404
            deleted_again = client.delete(
                f"/api/v1/avatars/presets/{preset_id}",
                headers=alice["headers"],
            )
            assert deleted_again.status_code == 404

            # Confirm preset, override, and default_avatar_preset_id are all cleared
            assert client.get("/api/v1/avatars/presets", headers=alice["headers"]).json() == []
            assert (
                client.get("/api/v1/avatars/channel-overrides", headers=alice["headers"]).json()
                == []
            )
            with SyncSession(db.engine) as s:
                user_row = s.execute(select(User).where(User.username == "alice")).scalar_one()
                assert user_row.default_avatar_preset_id is None
                assert s.execute(select(UserCampfireAvatar)).scalars().all() == []
    finally:
        db.dispose()


def test_alembic_0009_single_head_and_roundtrip(tmp_path: Path) -> None:
    cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    script = ScriptDirectory.from_config(cfg)
    assert len(script.get_heads()) == 1
    assert script.get_revision("0009_avatar_integrity_indexes") is not None

    # Check PostgreSQL offline SQL
    pg_buf = io.StringIO()
    pg_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    pg_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    pg_cfg.set_main_option(
        "sqlalchemy.url",
        "postgresql+psycopg://campfire:campfire@localhost:5432/campfire",
    )
    with redirect_stdout(pg_buf):
        command.upgrade(
            pg_cfg,
            "0007_scalability_indexes:0009_avatar_integrity_indexes",
            sql=True,
        )
    pg_sql = pg_buf.getvalue()
    assert "default_campfire_scene_id" in pg_sql
    assert "user_campfire_avatars" in pg_sql
    assert "ix_user_campfire_avatars_channel_id" in pg_sql
    assert "ix_user_campfire_avatars_preset_id" in pg_sql
    assert "uq_avatar_presets_user_default" in pg_sql

    # Full SQLite roundtrip: 0001 -> 0009 -> 0007 -> 0009
    sqlite_path = tmp_path / "wave6_0009.db"
    sqlite_url = f"sqlite:///{sqlite_path}"
    sq_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    sq_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    sq_cfg.set_main_option("sqlalchemy.url", sqlite_url)
    command.upgrade(sq_cfg, "head")

    def _inspect_state() -> tuple[set[str], set[str], set[str], set[str]]:
        eng = create_engine(sqlite_url)
        try:
            insp = inspect(eng)
            tables = set(insp.get_table_names())
            ss_cols = {c["name"] for c in insp.get_columns("server_settings")}
            avatar_idx = (
                {idx["name"] for idx in insp.get_indexes("user_campfire_avatars") if idx["name"]}
                if "user_campfire_avatars" in tables
                else set()
            )
            preset_idx = (
                {idx["name"] for idx in insp.get_indexes("avatar_presets") if idx["name"]}
                if "avatar_presets" in tables
                else set()
            )
            return tables, ss_cols, avatar_idx, preset_idx
        finally:
            eng.dispose()

    tables, ss_cols, avatar_idx, preset_idx = _inspect_state()
    assert "user_campfire_avatars" in tables
    assert "default_campfire_scene_id" in ss_cols
    assert "ix_user_campfire_avatars_channel_id" in avatar_idx
    assert "ix_user_campfire_avatars_preset_id" in avatar_idx
    assert "uq_avatar_presets_user_default" in preset_idx

    command.downgrade(sq_cfg, "0007_scalability_indexes")
    tables, ss_cols, avatar_idx, preset_idx = _inspect_state()
    assert "user_campfire_avatars" not in tables
    assert "default_campfire_scene_id" not in ss_cols
    assert not avatar_idx
    assert "uq_avatar_presets_user_default" not in preset_idx

    command.upgrade(sq_cfg, "0009_avatar_integrity_indexes")
    tables, ss_cols, avatar_idx, preset_idx = _inspect_state()
    assert "user_campfire_avatars" in tables
    assert "default_campfire_scene_id" in ss_cols
    assert "ix_user_campfire_avatars_channel_id" in avatar_idx
    assert "ix_user_campfire_avatars_preset_id" in avatar_idx
    assert "uq_avatar_presets_user_default" in preset_idx


def test_wave6_security_hardening_avatars_manifests_channels_and_bootstrap(tmp_path: Path) -> None:
    import asyncio

    from campfire_server.db.bootstrap import ensure_server_initialized
    from campfire_server.pqc import sig_keygen

    # Manifest registry format/stem/element validation
    bad_dir = tmp_path / "bad_manifests"
    bad_dir.mkdir()
    bad_id = bad_dir / "BadID.manifest.json"
    bad_id.write_text(
        json.dumps({"schema_version": 1, "scene_id": "BadID", "max_occupants": 8}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid 'scene_id'"):
        RoomManifestRegistry(bad_dir)
    bad_id.unlink()

    mismatch = bad_dir / "wrong_name.manifest.json"
    mismatch.write_text(
        json.dumps({"schema_version": 1, "scene_id": "right_name", "max_occupants": 8}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="does not match"):
        RoomManifestRegistry(bad_dir)
    mismatch.unlink()

    bad_marker = bad_dir / "bad_marker.manifest.json"
    bad_marker.write_text(
        json.dumps(
            {
                "schema_version": 1,
                "scene_id": "bad_marker",
                "max_occupants": 8,
                "seats": [{"id": "../seat_evil"}],
            }
        ),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="invalid seat id"):
        RoomManifestRegistry(bad_dir)
    bad_marker.unlink()

    db = _SqliteTestDb()
    cfg = _make_settings(default_campfire_scene_id="forest_camp_v1")
    app = create_app(cfg, session_factory=db.session_factory, livekit_service=_FakeLiveKitService())
    try:
        with TestClient(app) as client:
            owner = _register_user(client, db, username="owner", role="owner")
            alice = _register_user(client, db, username="alice", role="member")

            # Legacy empty slots still allowed
            ok_legacy = client.post(
                "/api/v1/avatars/presets",
                headers=alice["headers"],
                json={
                    "name": "Legacy",
                    "theme_tag": "fantasy",
                    "recipe_json": {
                        "schema_version": 1,
                        "rig": "humanoid_v1",
                        "archetype": "camper",
                        "slots": {},
                        "tints": {},
                    },
                    "is_default": True,
                },
            )
            assert ok_legacy.status_code == 201, ok_legacy.text
            preset_id = ok_legacy.json()["id"]

            # Clearing is_default via PUT clears users.default_avatar_preset_id
            cleared = client.put(
                f"/api/v1/avatars/presets/{preset_id}",
                headers=alice["headers"],
                json={
                    "name": "Legacy",
                    "theme_tag": "fantasy",
                    "recipe_json": ok_legacy.json()["recipe_json"],
                    "is_default": False,
                },
            )
            assert cleared.status_code == 200, cleared.text
            with SyncSession(db.engine) as s:
                user_row = s.execute(select(User).where(User.username == "alice")).scalar_one()
                assert user_row.default_avatar_preset_id is None

            # Forbidden clothing tokens & empty/none core clothing slots rejected (422)
            for slot_key, bad_val in (
                ("outfit", "pfpn_boxr_v01"),
                ("outfit", "undi_base"),
                ("bottom", "0bot_shorts"),
                ("top", "naked_torso"),
                ("top", "nude_skin"),
                ("outfit", ""),
                ("top", "none"),
                ("bottom_3d", "NONE"),
            ):
                bad = client.post(
                    "/api/v1/avatars/presets",
                    headers=alice["headers"],
                    json={
                        "name": "BadLook",
                        "recipe_json": {
                            "schema_version": 1,
                            "rig": "humanoid_v1",
                            "archetype": "camper",
                            "slots": {slot_key: bad_val},
                            "tints": {},
                        },
                    },
                )
                assert bad.status_code == 422, f"{slot_key}={bad_val} -> {bad.status_code}"

            # Blank / control-char preset name and bad theme_tag rejected (422)
            for bad_name in ("   ", "Bad\x00Name", "Bad\nName"):
                r = client.post(
                    "/api/v1/avatars/presets",
                    headers=alice["headers"],
                    json=_preset_payload(bad_name),
                )
                assert r.status_code == 422
            bad_tag_payload = _preset_payload("Valid")
            bad_tag_payload["theme_tag"] = "../evil"
            assert (
                client.post(
                    "/api/v1/avatars/presets",
                    headers=alice["headers"],
                    json=bad_tag_payload,
                ).status_code
                == 422
            )

            # Channel avatar override rejected on non-campfire channels (422)
            channels = client.get("/api/v1/channels", headers=owner["headers"]).json()
            text_ch = next(c for c in channels if c["type"] == "text")
            camp_ch = next(c for c in channels if c["type"] == "campfire")
            assert (
                client.put(
                    f"/api/v1/avatars/channel-overrides/{text_ch['id']}",
                    headers=alice["headers"],
                    json={"preset_id": preset_id},
                ).status_code
                == 422
            )

            # Channel scene_id guards: reject scene_id on text channel, None on campfire
            assert (
                client.patch(
                    f"/api/v1/channels/{text_ch['id']}",
                    headers=owner["headers"],
                    json={"scene_id": "forest_camp_v1"},
                ).status_code
                == 422
            )
            assert (
                client.patch(
                    f"/api/v1/channels/{camp_ch['id']}",
                    headers=owner["headers"],
                    json={"scene_id": None},
                ).status_code
                == 422
            )
            assert (
                client.post(
                    "/api/v1/channels",
                    headers=owner["headers"],
                    json={
                        "name": "BadText",
                        "type": "text",
                        "scene_id": "forest_camp_v1",
                    },
                ).status_code
                == 422
            )

            # Bootstrap does NOT seed a duplicate campfire when default scene changes
            cfg2 = _make_settings(default_campfire_scene_id="medieval_tavern_2d_v1")
            pub_bytes = sig_keygen().public_key

            async def _reseed() -> None:
                async with db.session_factory() as s:
                    await ensure_server_initialized(s, cfg2, pub_bytes)

            asyncio.run(_reseed())
            with SyncSession(db.engine) as s:
                campfires = (
                    s.execute(select(Channel).where(Channel.type == "campfire")).scalars().all()
                )
                assert len(campfires) == 1
    finally:
        db.dispose()


def test_alembic_0011_remaps_retired_scenes_and_updates_default(tmp_path: Path) -> None:
    sqlite_path = tmp_path / "wave4_0011.db"
    sqlite_url = f"sqlite:///{sqlite_path}"
    sq_cfg = AlembicConfig(str(_SERVER_ROOT / "alembic.ini"))
    sq_cfg.set_main_option("script_location", str(_SERVER_ROOT / "alembic"))
    sq_cfg.set_main_option("sqlalchemy.url", sqlite_url)
    command.upgrade(sq_cfg, "0010_user_deleted_status")

    eng = create_engine(sqlite_url)
    try:
        with SyncSession(eng) as s:
            s.execute(
                text(
                    "INSERT INTO server_settings "
                    "(id, community_name, max_upload_bytes, user_quota_bytes, "
                    "max_stream_bitrate_kbps, max_concurrent_streams, require_invite, "
                    "require_mfa_for_staff, default_campfire_scene_id, "
                    "server_sig_public_key, nexus_list_publicly, telemetry_opt_in, "
                    "updated_at) "
                    "VALUES (1, 'Legacy', 52428800, 2147483648, 6000, 4, true, false, "
                    "'starship_bridge_2d_v1', :pub, false, false, CURRENT_TIMESTAMP)"
                ),
                {"pub": b"\x01" * 32},
            )
            for name, pos, scene_id, theme_tag in (
                ("Old Deck", 0, "starship_bridge_2d_v1", "scifi"),
                ("Old Outpost", 1, "scifi_outpost_v1", "scifi"),
                ("Keep 3D", 2, "forest_camp_v1", "fantasy"),
            ):
                s.execute(
                    text(
                        "INSERT INTO channels "
                        "(id, name, type, position, is_private, federation_access, "
                        "current_key_epoch, cek_rotation_pending, theme_tag, scene_id, "
                        "max_occupants, created_at) "
                        "VALUES (:id, :name, 'campfire', :position, false, 'local_only', "
                        "1, false, :theme_tag, :scene_id, 16, CURRENT_TIMESTAMP)"
                    ),
                    {
                        "id": uuid4().hex,
                        "name": name,
                        "position": pos,
                        "theme_tag": theme_tag,
                        "scene_id": scene_id,
                    },
                )
            s.commit()

        command.upgrade(sq_cfg, "head")

        with SyncSession(eng) as s:
            ss = s.get(ServerSettings, 1)
            assert ss is not None
            assert ss.default_campfire_scene_id == "retro_forest_camp_2d_v1"
            rows = {
                c.name: (c.scene_id, c.theme_tag)
                for c in s.execute(select(Channel)).scalars().all()
            }
            assert rows["Old Deck"] == ("retro_forest_camp_2d_v1", "fantasy")
            assert rows["Old Outpost"] == ("forest_camp_v1", "fantasy")
            assert rows["Keep 3D"] == ("forest_camp_v1", "fantasy")

        command.downgrade(sq_cfg, "0010_user_deleted_status")
    finally:
        eng.dispose()

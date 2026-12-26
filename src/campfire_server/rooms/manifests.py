"""Room manifest loader and registry for server-authoritative Campfire scenes."""

from __future__ import annotations

import json
import logging
import re
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("campfire_server.rooms.manifests")

DEFAULT_MANIFESTS_DIR = Path(__file__).resolve().parent.parent / "manifests"

_SCENE_ID_RE = re.compile(r"^[a-z0-9_]{1,64}$")
_TAG_RE = re.compile(r"^[a-z0-9_-]{1,64}$")
_ELEMENT_ID_RE = re.compile(r"^[a-zA-Z0-9_.-]{1,64}$")


def _extract_ids(entries: Any, *, field_name: str, manifest_name: str) -> frozenset[str]:
    if not isinstance(entries, list):
        return frozenset()
    ids: set[str] = set()
    for item in entries:
        if isinstance(item, dict):
            raw_id = item.get("id")
            if isinstance(raw_id, str) and raw_id:
                if not _ELEMENT_ID_RE.fullmatch(raw_id):
                    raise ValueError(
                        f"Manifest {manifest_name} has invalid {field_name} id {raw_id!r}"
                    )
                ids.add(raw_id)
    return frozenset(ids)


@dataclass(frozen=True, slots=True)
class RoomManifest:
    """Parsed read-only representation of a ``<scene_id>.manifest.json`` file."""

    scene_id: str
    schema_version: int
    theme_tag: str
    max_occupants: int
    spawn_ids: frozenset[str]
    seat_ids: frozenset[str]
    screen_ids: frozenset[str]
    keeper_ids: frozenset[str]
    raw: dict[str, Any]
    renderer: str = "3d"
    display_name: str = ""
    tile_size: int | None = None
    mood_preset: str | None = None


class RoomManifestRegistry:
    """Loads and indexes ``*.manifest.json`` files from a configured directory."""

    def __init__(self, manifests_dir: Path | None = None) -> None:
        self._dir = Path(manifests_dir) if manifests_dir is not None else DEFAULT_MANIFESTS_DIR
        self._manifests: dict[str, RoomManifest] = {}
        self.reload()

    def reload(self) -> None:
        """Read all ``*.manifest.json`` files from disk into memory."""
        loaded: dict[str, RoomManifest] = {}
        if not self._dir.exists():
            logger.warning(
                "room manifests directory does not exist",
                extra={"path": str(self._dir)},
            )
            self._manifests = loaded
            return

        for manifest_path in sorted(self._dir.glob("*.manifest.json")):
            data = json.loads(manifest_path.read_text(encoding="utf-8"))
            if not isinstance(data, dict):
                raise ValueError(f"Manifest {manifest_path.name} must contain a JSON object")
            scene_id = data.get("scene_id")
            if not isinstance(scene_id, str) or not scene_id.strip():
                raise ValueError(f"Manifest {manifest_path.name} missing valid 'scene_id'")
            scene_id = scene_id.strip()
            if not _SCENE_ID_RE.fullmatch(scene_id):
                raise ValueError(
                    f"Manifest {manifest_path.name} has invalid 'scene_id' {scene_id!r}"
                )
            expected_name = f"{scene_id}.manifest.json"
            if manifest_path.name != expected_name:
                raise ValueError(
                    f"Manifest filename {manifest_path.name!r} does not match {expected_name!r}"
                )
            if scene_id in loaded:
                raise ValueError(f"Duplicate scene_id {scene_id!r} in {manifest_path.name}")

            raw_max = data.get("max_occupants", 16)
            if (
                isinstance(raw_max, bool)
                or not isinstance(raw_max, int)
                or not (2 <= raw_max <= 16)
            ):
                raise ValueError(
                    f"Manifest {manifest_path.name} max_occupants must be an integer in [2, 16]"
                )

            schema_version = data.get("schema_version", 1)
            if isinstance(schema_version, bool) or not isinstance(schema_version, int):
                schema_version = 1

            theme_tag = data.get("theme_tag", "")
            if not isinstance(theme_tag, str):
                theme_tag = ""
            if theme_tag and not _TAG_RE.fullmatch(theme_tag):
                raise ValueError(
                    f"Manifest {manifest_path.name} has invalid theme_tag {theme_tag!r}"
                )

            raw_renderer = data.get("renderer", "3d")
            if not isinstance(raw_renderer, str) or raw_renderer not in {"3d", "2d"}:
                raise ValueError(
                    f"Manifest {manifest_path.name} renderer must be '3d' or '2d'"
                )

            raw_display_name = data.get("display_name")
            if isinstance(raw_display_name, str) and raw_display_name.strip():
                display_name = raw_display_name.strip()
            else:
                display_name = scene_id.replace("_", " ").title()

            raw_tile_size = data.get("tile_size")
            tile_size: int | None = None
            if raw_tile_size is not None:
                if (
                    isinstance(raw_tile_size, bool)
                    or not isinstance(raw_tile_size, int)
                    or raw_tile_size <= 0
                ):
                    raise ValueError(
                        f"Manifest {manifest_path.name} tile_size must be a positive integer"
                    )
                tile_size = raw_tile_size

            raw_mood_preset = data.get("mood_preset")
            mood_preset: str | None = None
            if raw_mood_preset is not None:
                if not isinstance(raw_mood_preset, str):
                    raise ValueError(
                        f"Manifest {manifest_path.name} mood_preset must be a string"
                    )
                mood_preset = raw_mood_preset.strip() or None
                if mood_preset is not None and not _TAG_RE.fullmatch(mood_preset):
                    raise ValueError(
                        f"Manifest {manifest_path.name} has invalid mood_preset {mood_preset!r}"
                    )

            loaded[scene_id] = RoomManifest(
                scene_id=scene_id,
                schema_version=schema_version,
                theme_tag=theme_tag,
                max_occupants=raw_max,
                spawn_ids=_extract_ids(
                    data.get("spawns"), field_name="spawn", manifest_name=manifest_path.name
                ),
                seat_ids=_extract_ids(
                    data.get("seats"), field_name="seat", manifest_name=manifest_path.name
                ),
                screen_ids=_extract_ids(
                    data.get("screens"), field_name="screen", manifest_name=manifest_path.name
                ),
                keeper_ids=_extract_ids(
                    data.get("keepers"), field_name="keeper", manifest_name=manifest_path.name
                ),
                raw=data,
                renderer=raw_renderer,
                display_name=display_name,
                tile_size=tile_size,
                mood_preset=mood_preset,
            )

        self._manifests = loaded

    def get(self, scene_id: str) -> RoomManifest | None:
        """Return the loaded manifest for ``scene_id``, or ``None`` if unknown."""
        return self._manifests.get(scene_id)

    def valid_seat_ids(self, scene_id: str) -> frozenset[str]:
        """Return the allowlisted seat IDs for ``scene_id`` (empty set if unknown)."""
        manifest = self._manifests.get(scene_id)
        if manifest is None:
            return frozenset()
        return manifest.seat_ids

    def valid_screen_ids(self, scene_id: str) -> frozenset[str]:
        """Return the allowlisted screen/surface IDs for ``scene_id`` (empty set if unknown)."""
        manifest = self._manifests.get(scene_id)
        if manifest is None:
            return frozenset()
        return manifest.screen_ids

    def max_occupants(self, scene_id: str, default: int = 16) -> int:
        """Return the manifest's ``max_occupants`` for ``scene_id``."""
        manifest = self._manifests.get(scene_id)
        if manifest is None:
            return default
        return manifest.max_occupants

    def list_scene_ids(self) -> list[str]:
        """Return sorted scene IDs loaded in this registry."""
        return sorted(self._manifests.keys())

    def list_manifests(self) -> list[RoomManifest]:
        """Return manifests sorted stably (3D first, ``forest_camp_v1`` pinned, then id)."""
        return sorted(
            self._manifests.values(),
            key=lambda m: (
                0 if m.renderer == "3d" else 1,
                0 if m.scene_id == "forest_camp_v1" else 1,
                m.scene_id,
            ),
        )

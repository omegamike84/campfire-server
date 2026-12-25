"""Room manifest loader and registry for server-authoritative Campfire scenes."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from pathlib import Path
from typing import Any

logger = logging.getLogger("campfire_server.rooms.manifests")

DEFAULT_MANIFESTS_DIR = Path(__file__).resolve().parent.parent / "manifests"


def _extract_ids(entries: Any) -> frozenset[str]:
    if not isinstance(entries, list):
        return frozenset()
    ids: set[str] = set()
    for item in entries:
        if isinstance(item, dict):
            raw_id = item.get("id")
            if isinstance(raw_id, str) and raw_id:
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

            loaded[scene_id] = RoomManifest(
                scene_id=scene_id,
                schema_version=schema_version,
                theme_tag=theme_tag,
                max_occupants=raw_max,
                spawn_ids=_extract_ids(data.get("spawns")),
                seat_ids=_extract_ids(data.get("seats")),
                screen_ids=_extract_ids(data.get("screens")),
                keeper_ids=_extract_ids(data.get("keepers")),
                raw=data,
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

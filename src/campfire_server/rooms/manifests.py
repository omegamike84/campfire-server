"""Room manifest loader and registry for server-authoritative Campfire scenes."""

from __future__ import annotations

import json
import logging
import math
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
class AudioZoneSpec:
    """Parsed audio/booth zone descriptor from a room manifest."""

    id: str
    position: tuple[float, float, float]
    size: tuple[float, float, float]
    radius: float
    acoustic_only: bool
    crypto_isolated: bool


@dataclass(frozen=True, slots=True)
class TableSpec:
    """Parsed tabletop game anchor descriptor from a room manifest."""

    id: str
    position: tuple[float, float, float]
    seat_ids: tuple[str, ...]


@dataclass(frozen=True, slots=True)
class PortalSpec:
    """Parsed diegetic portal anchor descriptor from a room manifest."""

    id: str
    position: tuple[float, float, float]
    target_hint: str = ""


def _parse_portals(
    entries: Any, *, manifest_name: str
) -> tuple[tuple[PortalSpec, ...], frozenset[str]]:
    if not isinstance(entries, list):
        return (), frozenset()
    portals: list[PortalSpec] = []
    portal_ids: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        raw_id = item.get("id")
        if not isinstance(raw_id, str) or not raw_id:
            continue
        if not _ELEMENT_ID_RE.fullmatch(raw_id):
            raise ValueError(
                f"Manifest {manifest_name} has invalid portal id {raw_id!r}"
            )
        if raw_id in portal_ids:
            raise ValueError(f"Manifest {manifest_name} has duplicate portal id {raw_id!r}")
        position = _parse_vec3(
            item.get("position"),
            field_name=f"portal {raw_id!r} position",
            manifest_name=manifest_name,
        )
        raw_hint = item.get("target_hint", "")
        if not isinstance(raw_hint, str):
            raise ValueError(
                f"Manifest {manifest_name} portal {raw_id!r} target_hint must be a string"
            )
        portals.append(
            PortalSpec(
                id=raw_id,
                position=position,
                target_hint=raw_hint.strip()[:120],
            )
        )
        portal_ids.add(raw_id)
    return tuple(portals), frozenset(portal_ids)


def _parse_tables(
    entries: Any, *, manifest_name: str
) -> tuple[tuple[TableSpec, ...], frozenset[str]]:
    if not isinstance(entries, list):
        return (), frozenset()
    tables: list[TableSpec] = []
    table_ids: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        raw_id = item.get("id")
        if not isinstance(raw_id, str) or not raw_id:
            continue
        if not _ELEMENT_ID_RE.fullmatch(raw_id):
            raise ValueError(
                f"Manifest {manifest_name} has invalid table id {raw_id!r}"
            )
        if raw_id in table_ids:
            raise ValueError(f"Manifest {manifest_name} has duplicate table id {raw_id!r}")
        position = _parse_vec3(
            item.get("position"),
            field_name=f"table {raw_id!r} position",
            manifest_name=manifest_name,
        )
        raw_seat_ids = item.get("seat_ids")
        parsed_seat_ids: list[str] = []
        if isinstance(raw_seat_ids, list):
            for seat_id in raw_seat_ids:
                if not isinstance(seat_id, str) or not _ELEMENT_ID_RE.fullmatch(seat_id):
                    raise ValueError(
                        f"Manifest {manifest_name} table {raw_id!r} has invalid seat_id {seat_id!r}"
                    )
                parsed_seat_ids.append(seat_id)
        tables.append(
            TableSpec(
                id=raw_id,
                position=position,
                seat_ids=tuple(parsed_seat_ids),
            )
        )
        table_ids.add(raw_id)
    return tuple(tables), frozenset(table_ids)


def _parse_vec3(raw: Any, *, field_name: str, manifest_name: str) -> tuple[float, float, float]:
    if raw is None:
        return (0.0, 0.0, 0.0)
    if not isinstance(raw, list) or len(raw) != 3:
        raise ValueError(f"Manifest {manifest_name} {field_name} must be a 3-element number array")
    values: list[float] = []
    for elem in raw:
        if isinstance(elem, bool) or not isinstance(elem, (int, float)) or not math.isfinite(elem):
            raise ValueError(
                f"Manifest {manifest_name} {field_name} elements must be finite numbers"
            )
        values.append(float(elem))
    return (values[0], values[1], values[2])


def _parse_audio_zones(
    entries: Any, *, manifest_name: str
) -> tuple[tuple[AudioZoneSpec, ...], frozenset[str]]:
    if not isinstance(entries, list):
        return (), frozenset()
    zones: list[AudioZoneSpec] = []
    booth_ids: set[str] = set()
    seen_ids: set[str] = set()
    for item in entries:
        if not isinstance(item, dict):
            continue
        raw_id = item.get("id")
        if not isinstance(raw_id, str) or not raw_id:
            continue
        if not _ELEMENT_ID_RE.fullmatch(raw_id):
            raise ValueError(
                f"Manifest {manifest_name} has invalid audio_zone id {raw_id!r}"
            )
        if raw_id in seen_ids:
            raise ValueError(f"Manifest {manifest_name} has duplicate audio_zone id {raw_id!r}")
        seen_ids.add(raw_id)

        raw_crypto = item.get("crypto_isolated", False)
        if not isinstance(raw_crypto, bool):
            raise ValueError(
                f"Manifest {manifest_name} audio_zone {raw_id!r} crypto_isolated must be a boolean"
            )
        if "acoustic_only" in item:
            raw_acoustic = item["acoustic_only"]
            if not isinstance(raw_acoustic, bool):
                raise ValueError(
                    f"Manifest {manifest_name} audio_zone {raw_id!r} "
                    "acoustic_only must be a boolean"
                )
        else:
            raw_acoustic = not raw_crypto

        if raw_crypto and raw_acoustic:
            raise ValueError(
                f"Manifest {manifest_name} audio_zone {raw_id!r} cannot set both "
                "crypto_isolated=true and acoustic_only=true"
            )

        position = _parse_vec3(
            item.get("position"),
            field_name=f"audio_zone {raw_id!r} position",
            manifest_name=manifest_name,
        )
        size = _parse_vec3(
            item.get("size"), field_name=f"audio_zone {raw_id!r} size", manifest_name=manifest_name
        )
        raw_radius = item.get("radius", 0.0)
        if (
            isinstance(raw_radius, bool)
            or not isinstance(raw_radius, (int, float))
            or not math.isfinite(raw_radius)
            or raw_radius < 0
        ):
            raise ValueError(
                f"Manifest {manifest_name} audio_zone {raw_id!r} "
                "radius must be a non-negative finite number"
            )

        zones.append(
            AudioZoneSpec(
                id=raw_id,
                position=position,
                size=size,
                radius=float(raw_radius),
                acoustic_only=raw_acoustic,
                crypto_isolated=raw_crypto,
            )
        )
        if raw_crypto:
            booth_ids.add(raw_id)
    return tuple(zones), frozenset(booth_ids)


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
    raw: dict[str, Any]
    trace_ids: frozenset[str] = frozenset()
    audio_zones: tuple[AudioZoneSpec, ...] = ()
    crypto_booth_ids: frozenset[str] = frozenset()
    tables: tuple[TableSpec, ...] = ()
    table_ids: frozenset[str] = frozenset()
    portals: tuple[PortalSpec, ...] = ()
    portal_ids: frozenset[str] = frozenset()
    renderer: str = "3d"
    display_name: str = ""
    tile_size: int | None = None
    mood_preset: str | None = None
    scene_source: str = "builtin"
    scene_sha384: str | None = None
    workshop_id: str | None = None


class RoomManifestRegistry:
    """Loads and indexes ``*.manifest.json`` files from a configured directory."""

    def __init__(self, manifests_dir: Path | None = None) -> None:
        self._dir = Path(manifests_dir) if manifests_dir is not None else DEFAULT_MANIFESTS_DIR
        self._manifests: dict[str, RoomManifest] = {}
        self._builtin_ids: set[str] = set()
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
            self._builtin_ids = set()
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

            audio_zones, crypto_booth_ids = _parse_audio_zones(
                data.get("audio_zones"), manifest_name=manifest_path.name
            )
            tables, table_ids = _parse_tables(
                data.get("tables"), manifest_name=manifest_path.name
            )
            portals, portal_ids = _parse_portals(
                data.get("portals"), manifest_name=manifest_path.name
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
                trace_ids=_extract_ids(
                    data.get("traces"), field_name="trace", manifest_name=manifest_path.name
                ),
                audio_zones=audio_zones,
                crypto_booth_ids=crypto_booth_ids,
                tables=tables,
                table_ids=table_ids,
                portals=portals,
                portal_ids=portal_ids,
                raw=data,
                renderer=raw_renderer,
                display_name=display_name,
                tile_size=tile_size,
                mood_preset=mood_preset,
            )

        self._manifests = loaded
        self._builtin_ids = set(loaded.keys())

    def is_builtin(self, scene_id: str) -> bool:
        """Return ``True`` if ``scene_id`` belongs to a built-in manifest loaded from disk."""
        return scene_id in self._builtin_ids

    def register_custom_manifest(self, manifest: RoomManifest) -> None:
        """Register or replace a custom room manifest; refuses to overwrite built-in scenes."""
        if manifest.scene_id in self._builtin_ids:
            raise ValueError(
                f"Cannot overwrite built-in scene manifest {manifest.scene_id!r}"
            )
        if manifest.scene_source not in {"server_e2ee", "workshop"}:
            raise ValueError(
                f"Custom manifest scene_source must be 'server_e2ee' or 'workshop', "
                f"got {manifest.scene_source!r}"
            )
        existing = self._manifests.get(manifest.scene_id)
        if existing is not None and existing.scene_source == "builtin":
            raise ValueError(
                f"Cannot overwrite built-in scene manifest {manifest.scene_id!r}"
            )
        self._manifests[manifest.scene_id] = manifest

    def unregister_custom_manifest(self, scene_id: str) -> bool:
        """Remove a custom room manifest; never removes built-in scenes."""
        if scene_id in self._builtin_ids:
            return False
        existing = self._manifests.get(scene_id)
        if existing is None or existing.scene_source == "builtin":
            return False
        del self._manifests[scene_id]
        return True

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

    def valid_trace_ids(self, scene_id: str | None) -> frozenset[str]:
        """Return allowlisted trace surface IDs, falling back to ``Trace_noticeboard_01``."""
        if not scene_id:
            return frozenset({"Trace_noticeboard_01"})
        manifest = self._manifests.get(scene_id)
        if manifest is None or not manifest.trace_ids:
            return frozenset({"Trace_noticeboard_01"})
        return manifest.trace_ids

    def valid_booth_ids(self, scene_id: str | None) -> frozenset[str]:
        """Return allowlisted crypto-isolated booth IDs for ``scene_id``."""
        if not scene_id:
            return frozenset()
        manifest = self._manifests.get(scene_id)
        if manifest is None:
            return frozenset()
        return manifest.crypto_booth_ids

    def valid_table_ids(self, scene_id: str | None) -> frozenset[str]:
        """Return allowlisted tabletop anchor IDs for ``scene_id``."""
        if not scene_id:
            return frozenset()
        manifest = self._manifests.get(scene_id)
        if manifest is None:
            return frozenset()
        return manifest.table_ids

    def valid_portal_ids(self, scene_id: str | None) -> frozenset[str]:
        """Return allowlisted diegetic portal anchor IDs for ``scene_id``."""
        if not scene_id:
            return frozenset()
        manifest = self._manifests.get(scene_id)
        if manifest is None:
            return frozenset()
        return manifest.portal_ids

    def get_audio_zone(self, scene_id: str | None, zone_id: str) -> AudioZoneSpec | None:
        """Return the ``AudioZoneSpec`` matching ``zone_id`` in ``scene_id``, or ``None``."""
        if not scene_id:
            return None
        manifest = self._manifests.get(scene_id)
        if manifest is None:
            return None
        for zone in manifest.audio_zones:
            if zone.id == zone_id:
                return zone
        return None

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
        """Return manifests sorted stably (``retro_forest_camp_2d_v1`` pinned, 2D first)."""
        return sorted(
            self._manifests.values(),
            key=lambda m: (
                0 if m.scene_id == "retro_forest_camp_2d_v1" else 1,
                0 if m.renderer == "2d" else 1,
                m.scene_id,
            ),
        )


def manifest_from_custom_room(row: Any) -> RoomManifest:
    """Build a ``RoomManifest`` from a ``CustomRoom`` ORM row."""
    data = row.manifest_json if isinstance(row.manifest_json, dict) else {}
    schema_version = data.get("schema_version", 1)
    if isinstance(schema_version, bool) or not isinstance(schema_version, int):
        schema_version = 1
    audio_zones, crypto_booth_ids = _parse_audio_zones(
        data.get("audio_zones"), manifest_name=row.scene_id
    )
    tables, table_ids = _parse_tables(
        data.get("tables"), manifest_name=row.scene_id
    )
    portals, portal_ids = _parse_portals(
        data.get("portals"), manifest_name=row.scene_id
    )
    return RoomManifest(
        scene_id=row.scene_id,
        schema_version=schema_version,
        theme_tag=row.theme_tag,
        max_occupants=int(row.max_occupants),
        spawn_ids=_extract_ids(data.get("spawns"), field_name="spawn", manifest_name=row.scene_id),
        seat_ids=_extract_ids(data.get("seats"), field_name="seat", manifest_name=row.scene_id),
        screen_ids=_extract_ids(
            data.get("screens"), field_name="screen", manifest_name=row.scene_id
        ),
        trace_ids=_extract_ids(
            data.get("traces"), field_name="trace", manifest_name=row.scene_id
        ),
        audio_zones=audio_zones,
        crypto_booth_ids=crypto_booth_ids,
        tables=tables,
        table_ids=table_ids,
        portals=portals,
        portal_ids=portal_ids,
        raw=data,
        renderer=row.renderer,
        display_name=row.display_name,
        tile_size=row.tile_size,
        mood_preset=row.mood_preset,
        scene_source=row.source,
        scene_sha384=row.scene_sha384,
        workshop_id=row.workshop_id,
    )

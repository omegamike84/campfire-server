"""Single-worker async authoritative room state manager.

Enforces:
- 30-second join token reservations against ``max_occupants`` (2..16)
- Atomic per-channel seat claiming/releasing via per-channel ``asyncio.Lock``
- Automatic release of held seats and ``toast_active`` on leave / room_finished
- Webhook-driven active LiveKit occupancy count
"""

from __future__ import annotations

import asyncio
import base64
import time
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from typing import TYPE_CHECKING, Any, TypeVar
from uuid import UUID, uuid4

if TYPE_CHECKING:
    from campfire_server.scale.room_backend import RoomStateBackend

_T = TypeVar("_T")
_NON_CHANNEL_KEY_PREFIXES = ("dmcall:", "gscope:", "leader:")

DEFAULT_RESERVATION_TTL_S = 30.0
DEFAULT_KICK_EXCLUSION_TTL_S = 900.0
MAX_PARTY_SIZE = 6
DEFAULT_OPEN_GUESTS_MAX_CONCURRENT = 6
MAX_PARTY_WHISPER_ENVELOPES_STORED = 256
MAX_VISIT_KEY_ENVELOPES_STORED = 256
VALID_POSTURES = frozenset({"open", "listening", "heads_down"})
MAX_BOOTH_ENVELOPES_PER_BATCH = 64
MAX_BOOTH_ENVELOPES_STORED = 256
MAX_TABLE_SEATS = 8
MAX_TABLE_ENVELOPE_BYTES = 32768
MAX_TABLE_WRAPPED_SLICE_BYTES = 8192
MAX_TABLE_SLICES_STORED = 256
MAX_BARD_QUEUE_ITEMS = 50
DEFAULT_COWATCH_MAX_BITRATE_KBPS = 6000
VALID_TABLE_ENVELOPE_KINDS = frozenset({"state", "rng_commit", "rng_reveal"})
VALID_TABLE_SEAT_ACTIONS = frozenset({"join", "leave"})
VALID_BARD_SOURCE_KINDS = frozenset({"jukebox", "local_stream"})
VALID_BARD_ACTIONS = frozenset(
    {"enable", "disable", "play", "pause", "seek", "next", "prev", "clear", "claim_aux"}
)
VALID_COWATCH_ACTIONS = frozenset({"start", "stop", "play", "pause", "seek"})
VALID_COWATCH_HANDOFF_ACTIONS = frozenset({"offer", "accept", "decline", "cancel"})


class SeatConflictError(Exception):
    """Raised when attempting to claim a seat already occupied by another user."""

    def __init__(self, seat_id: str, holder_user_id: str) -> None:
        self.seat_id = seat_id
        self.holder_user_id = holder_user_id
        super().__init__(f"Seat '{seat_id}' is already occupied")


class StreamLimitError(Exception):
    """Raised when starting a new stream would exceed ``max_concurrent_streams``."""

    def __init__(self, max_concurrent: int) -> None:
        self.max_concurrent = max_concurrent
        super().__init__(
            f"Maximum concurrent streams reached ({max_concurrent}/{max_concurrent})"
        )


class SurfaceConflictError(Exception):
    """Raised when attempting to bind a surface already held by another broadcaster."""

    def __init__(self, surface_id: str, holder_user_id: str) -> None:
        self.surface_id = surface_id
        self.holder_user_id = holder_user_id
        super().__init__(f"Surface '{surface_id}' is already bound")


class StreamNotActiveError(Exception):
    """Raised when attempting to bind a surface for a user without an active stream."""

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__(f"User '{user_id}' does not have an active stream")


class NotJoinedError(Exception):
    """Raised when attempting to start a stream without an active slot or live reservation."""

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__("You must join this channel before starting a stream")


class NotInRoomError(Exception):
    """Raised when attempting to claim a seat without being an occupant or holding a reservation."""

    def __init__(self, user_id: str) -> None:
        self.user_id = user_id
        super().__init__("You must join this channel before claiming a seat")


class BoothNotInError(Exception):
    """Raised when a caller attempts a booth-scoped operation without being in that booth."""

    def __init__(self, user_id: str, booth_id: str) -> None:
        self.user_id = user_id
        self.booth_id = booth_id
        super().__init__("not_in_booth")


class BoothEpochMismatchError(Exception):
    """Raised when a booth envelope upload targets a stale or future booth epoch."""

    def __init__(self, current_epoch: int, requested_epoch: int) -> None:
        self.current_epoch = current_epoch
        self.requested_epoch = requested_epoch
        super().__init__(
            f"Booth epoch mismatch: current is {current_epoch}, got {requested_epoch}"
        )


class RecipientNotInBoothError(Exception):
    """Raised when an envelope targets a device whose owner is not currently in the booth."""

    def __init__(self, recipient_device_id: str) -> None:
        self.recipient_device_id = recipient_device_id
        super().__init__("recipient_not_in_booth")


class NotBoothLeaderError(Exception):
    """Raised when a non-leader attempts to upload booth key envelopes."""

    def __init__(self, user_id: str, booth_id: str) -> None:
        self.user_id = user_id
        self.booth_id = booth_id
        super().__init__("not_booth_leader")


class BoothEnvelopeConflictError(Exception):
    """Raised on conflicting overwrite of an existing booth envelope."""

    def __init__(self, booth_epoch: int, recipient_device_id: str) -> None:
        self.booth_epoch = booth_epoch
        self.recipient_device_id = recipient_device_id
        super().__init__("booth_envelope_already_exists")


class BardQueueFullError(Exception):
    """Raised when enqueuing into a Bard queue already at ``MAX_BARD_QUEUE_ITEMS``."""

    def __init__(self, max_items: int = MAX_BARD_QUEUE_ITEMS) -> None:
        self.max_items = max_items
        super().__init__(f"Bard queue is full ({max_items}/{max_items})")


class BardItemNotFoundError(Exception):
    """Raised when a requested Bard queue item ID does not exist."""

    def __init__(self, item_id: str) -> None:
        self.item_id = item_id
        super().__init__(f"Bard queue item '{item_id}' not found")


class CoWatchConflictError(Exception):
    """Raised when starting Co-Watch while another active presenter holds it."""

    def __init__(self, presenter_user_id: str) -> None:
        self.presenter_user_id = presenter_user_id
        super().__init__("Another presenter currently holds the Co-Watch session")


class CoWatchNotActiveError(Exception):
    """Raised when controlling or handing off an inactive Co-Watch session."""

    def __init__(self, detail: str = "Co-Watch is not active") -> None:
        super().__init__(detail)


class TableNotOpenError(Exception):
    """Raised when an operation targets a tabletop session that is not open."""

    def __init__(self, table_id: str) -> None:
        self.table_id = table_id
        super().__init__(f"Table '{table_id}' is not open")


class TableAlreadyOpenError(Exception):
    """Raised when attempting to open a tabletop session that is already open."""

    def __init__(self, table_id: str) -> None:
        self.table_id = table_id
        super().__init__(f"Table '{table_id}' is already open")


class TableFullError(Exception):
    """Raised when attempting to join a full tabletop session."""

    def __init__(self, table_id: str, max_seats: int) -> None:
        self.table_id = table_id
        self.max_seats = max_seats
        super().__init__(f"Table '{table_id}' is full ({max_seats}/{max_seats})")


class TableSeatConflictError(Exception):
    """Raised when attempting to claim a tabletop seat already occupied by another user."""

    def __init__(self, table_id: str, seat_index: int, holder_user_id: str) -> None:
        self.table_id = table_id
        self.seat_index = seat_index
        self.holder_user_id = holder_user_id
        super().__init__(f"Table '{table_id}' seat {seat_index} is already occupied")


class TableEpochMismatchError(Exception):
    """Raised when a tabletop envelope or slice targets a stale or future table_epoch."""

    def __init__(self, current_epoch: int, requested_epoch: int) -> None:
        self.current_epoch = current_epoch
        self.requested_epoch = requested_epoch
        super().__init__(
            f"Table epoch mismatch: current is {current_epoch}, got {requested_epoch}"
        )


class TableSeqConflictError(Exception):
    """Raised when a tabletop envelope sequence number is not strictly monotonic."""

    def __init__(self, current_seq: int, requested_seq: int) -> None:
        self.current_seq = current_seq
        self.requested_seq = requested_seq
        super().__init__(
            f"Table seq must be strictly greater than {current_seq}, got {requested_seq}"
        )


class TableNotSeatedError(Exception):
    """Raised when a caller attempts a seated-only tabletop operation without holding a seat."""

    def __init__(self, user_id: str, table_id: str) -> None:
        self.user_id = user_id
        self.table_id = table_id
        super().__init__("not_seated_at_table")


class TableRecipientNotSeatedError(Exception):
    """Raised when a slice targets a user who does not hold the specified table seat."""

    def __init__(self, recipient_user_id: str, seat_index: int) -> None:
        self.recipient_user_id = recipient_user_id
        self.seat_index = seat_index
        super().__init__("recipient_not_in_table_seat")


class TableSliceConflictError(Exception):
    """Raised on conflicting overwrite of an existing tabletop private slice."""

    def __init__(self, table_epoch: int, seat_index: int, recipient_device_id: str) -> None:
        self.table_epoch = table_epoch
        self.seat_index = seat_index
        self.recipient_device_id = recipient_device_id
        super().__init__("table_slice_already_exists")


class PartyCapacityError(Exception):
    """Raised when an atomic all-or-nothing party reservation lacks capacity."""

    def __init__(
        self,
        *,
        requested: int,
        open_seats: int,
        open_guest_slots: int | None = None,
    ) -> None:
        self.requested = requested
        self.open_seats = open_seats
        self.open_guest_slots = open_guest_slots
        super().__init__("party_insufficient_capacity")


def _now_ms() -> int:
    return int(time.time() * 1000)


@dataclass(slots=True)
class BardQueueItem:
    """Ephemeral in-memory Bard queue entry (zero plaintext filenames stored)."""

    item_id: str
    source_kind: str
    jukebox_track_id: str | None
    title_ciphertext: str | None
    duration_ms: int
    queued_by_user_id: str
    queued_at_ms: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "item_id": self.item_id,
            "source_kind": self.source_kind,
            "jukebox_track_id": self.jukebox_track_id,
            "title_ciphertext": self.title_ciphertext,
            "duration_ms": self.duration_ms,
            "queued_by_user_id": self.queued_by_user_id,
            "queued_at_ms": self.queued_at_ms,
        }


@dataclass(slots=True)
class BardModeState:
    """Ephemeral in-memory room Bard (synchronized aux/jukebox) state."""

    enabled: bool = False
    controller_user_id: str | None = None
    queue: list[BardQueueItem] = field(default_factory=list)
    current_index: int = 0
    playing: bool = False
    position_ms: int = 0
    updated_at_ms: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "enabled": self.enabled,
            "controller_user_id": self.controller_user_id,
            "queue": [item.to_dict() for item in self.queue],
            "current_index": self.current_index,
            "playing": self.playing,
            "position_ms": self.position_ms,
            "updated_at_ms": self.updated_at_ms,
        }


@dataclass(slots=True)
class CoWatchState:
    """Ephemeral in-memory room Co-Watch synchronization state."""

    active: bool = False
    presenter_user_id: str | None = None
    surface_id: str | None = None
    playing: bool = False
    position_ms: int = 0
    playback_rate: float = 1.0
    max_bitrate_kbps: int = DEFAULT_COWATCH_MAX_BITRATE_KBPS
    updated_at_ms: int = 0
    pending_handoff_to_user_id: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "active": self.active,
            "presenter_user_id": self.presenter_user_id,
            "surface_id": self.surface_id,
            "playing": self.playing,
            "position_ms": self.position_ms,
            "playback_rate": self.playback_rate,
            "max_bitrate_kbps": self.max_bitrate_kbps,
            "updated_at_ms": self.updated_at_ms,
            "pending_handoff_to_user_id": self.pending_handoff_to_user_id,
        }


@dataclass(slots=True)
class StreamSlotState:
    """Server-authoritative state for one active screen/webcam stream."""

    user_id: str
    stream_type: str
    preset: str
    max_bitrate_kbps: int
    has_audio: bool
    surface_id: str | None
    started_at: datetime

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "stream_type": self.stream_type,
            "preset": self.preset,
            "max_bitrate_kbps": self.max_bitrate_kbps,
            "has_audio": self.has_audio,
            "surface_id": self.surface_id,
            "started_at": self.started_at.isoformat(),
        }


@dataclass(slots=True)
class OccupantState:
    """Server-authoritative state for one active LiveKit participant."""

    user_id: str
    device_id: str = ""
    display_name: str = ""
    role: str = "member"
    seat_id: str = ""
    booth_id: str = ""
    posture: str = "open"
    toast_active: bool = False
    muted: bool = False
    avatar_recipe: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "user_id": self.user_id,
            "device_id": self.device_id,
            "display_name": self.display_name,
            "role": self.role,
            "seat_id": self.seat_id,
            "booth_id": self.booth_id,
            "posture": self.posture,
            "toast_active": self.toast_active,
            "muted": self.muted,
            "avatar_recipe": self.avatar_recipe,
        }


@dataclass(frozen=True, slots=True)
class BoothKeyEnvelopeRecord:
    """Ephemeral PQ-wrapped spatial booth key envelope held strictly in memory."""

    channel_id: str
    booth_id: str
    booth_epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: bytes
    recipient_device_id: str
    kem_ciphertext: bytes
    wrapped_booth_key: bytes
    sender_sig: bytes
    created_at: datetime


@dataclass(slots=True)
class BoothState:
    """In-memory authoritative state for one crypto-isolated spatial booth."""

    booth_id: str
    epoch: int = 0
    occupants: set[str] = field(default_factory=set)
    envelopes: dict[tuple[int, str], BoothKeyEnvelopeRecord] = field(default_factory=dict)

    @property
    def key_leader_user_id(self) -> str | None:
        return min(self.occupants) if self.occupants else None

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "booth_id": self.booth_id,
            "epoch": self.epoch,
            "occupant_ids": sorted(self.occupants),
            "key_leader_user_id": self.key_leader_user_id,
        }

    def to_event_dict(
        self,
        channel_id: str,
        action: str,
        actor_user_id: str,
    ) -> dict[str, Any]:
        return {
            "channel_id": channel_id,
            "booth_id": self.booth_id,
            "booth_epoch": self.epoch,
            "occupant_ids": sorted(self.occupants),
            "key_leader_user_id": self.key_leader_user_id,
            "action": action,
            "actor_user_id": actor_user_id,
        }


@dataclass(frozen=True, slots=True)
class BoothTransitionResult:
    """Result of entering, switching, or leaving a crypto-isolated spatial booth."""

    exited_booth: dict[str, Any] | None
    entered_booth: dict[str, Any] | None
    actor_user_id: str


@dataclass(frozen=True, slots=True)
class TableEnvelopeRecord:
    """Ephemeral signed tabletop state/RNG envelope held strictly in memory."""

    channel_id: str
    table_id: str
    table_epoch: int
    seq: int
    envelope_kind: str
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: bytes
    nonce: bytes
    ciphertext: bytes
    sender_sig: bytes
    created_at: datetime


@dataclass(frozen=True, slots=True)
class TableSliceRecord:
    """Ephemeral PQ-wrapped private seat slice held strictly in memory."""

    channel_id: str
    table_id: str
    table_epoch: int
    seat_index: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: bytes
    recipient_user_id: str
    recipient_device_id: str
    kem_ciphertext: bytes
    wrapped_slice: bytes
    sender_sig: bytes
    created_at: datetime


@dataclass(slots=True)
class TableSessionState:
    """In-memory authoritative state for one ephemeral tabletop WASM session."""

    table_id: str
    table_epoch: int = 0
    cartridge_id: str = ""
    cartridge_sha384: str = ""
    max_seats: int = MAX_TABLE_SEATS
    host_user_id: str | None = None
    seats: dict[int, str] = field(default_factory=dict)
    seq: int = -1
    open: bool = False
    latest_envelope: TableEnvelopeRecord | None = None
    slices: dict[tuple[int, int, str], TableSliceRecord] = field(default_factory=dict)

    def seat_index_of(self, user_key: str) -> int | None:
        for seat_idx, holder in self.seats.items():
            if holder == user_key:
                return seat_idx
        return None

    def close_and_purge(self) -> None:
        """Close the session and purge all ephemeral envelopes and slices from RAM."""
        self.open = False
        self.cartridge_id = ""
        self.cartridge_sha384 = ""
        self.host_user_id = None
        self.seats.clear()
        self.seq = -1
        self.latest_envelope = None
        self.slices.clear()

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "table_id": self.table_id,
            "table_epoch": self.table_epoch,
            "cartridge_id": self.cartridge_id,
            "cartridge_sha384": self.cartridge_sha384,
            "max_seats": self.max_seats,
            "host_user_id": self.host_user_id,
            "seats": {str(idx): uid for idx, uid in sorted(self.seats.items())},
            "seq": self.seq,
            "open": self.open,
        }


@dataclass(frozen=True, slots=True)
class RoomLeaveResult:
    """Delta returned when a participant leaves or is kicked from a room."""

    removed: bool
    released_seat_id: str | None
    released_toast: bool
    occupant_count: int
    max_occupants: int
    stopped_stream: bool = False
    released_surface_id: str | None = None
    exited_booth: dict[str, Any] | None = None
    bard_updated: dict[str, Any] | None = None
    cowatch_updated: dict[str, Any] | None = None
    tables_updated: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class RoomFinishedResult:
    """Delta returned when LiveKit emits ``room_finished``."""

    released_seat_ids: list[str]
    released_toast: bool
    previous_toast_user_id: str | None
    max_occupants: int
    stopped_stream_user_ids: list[str] = field(default_factory=list)
    released_surface_ids: list[str] = field(default_factory=list)
    stopped_stream_releases: dict[str, str | None] = field(default_factory=dict)
    released_surface_holders: dict[str, str] = field(default_factory=dict)
    removed_occupant_ids: list[str] = field(default_factory=list)
    cleared_booths: list[dict[str, Any]] = field(default_factory=list)
    bard_updated: dict[str, Any] | None = None
    cowatch_updated: dict[str, Any] | None = None
    tables_updated: list[dict[str, Any]] = field(default_factory=list)


@dataclass(frozen=True, slots=True)
class StreamStartResult:
    """Result of an atomic stream start or idempotent update."""

    stream: StreamSlotState
    previous_surface_id: str | None
    bound_surface_id: str | None
    replaced_user_id: str | None


@dataclass(frozen=True, slots=True)
class StreamStopResult:
    """Result of stopping a user's active stream."""

    stopped: bool
    released_surface_id: str | None


@dataclass(frozen=True, slots=True)
class SurfaceBindResult:
    """Result of binding a broadcaster's active stream to a manifest surface."""

    surface_id: str
    user_id: str
    previous_user_id: str | None
    previous_surface_id: str | None


@dataclass(frozen=True, slots=True)
class SurfaceUnbindResult:
    """Result of unbinding a manifest surface."""

    unbound: bool
    previous_user_id: str | None


@dataclass(frozen=True, slots=True)
class SeatClaimResult:
    """Result of an atomic seat claim."""

    seat_id: str
    user_id: str
    previous_seat_id: str | None


@dataclass(frozen=True, slots=True)
class ToastUpdateResult:
    """Result of setting or clearing a room Toast/Announce state."""

    active: bool
    actor_id: str
    previous_toast_user_id: str | None
    expires_at: datetime | None


@dataclass(frozen=True, slots=True)
class PartyWhisperEnvelopeRecord:
    """Ephemeral PQ-wrapped squad whisper (``MEK_party``) envelope held strictly in memory."""

    channel_id: str
    party_id: str
    party_epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: bytes
    recipient_user_id: str
    recipient_device_id: str
    kem_ciphertext: bytes
    wrapped_key: bytes
    sender_sig: bytes
    created_at: datetime


@dataclass(slots=True)
class PartyState:
    """Ephemeral in-memory party travel squad state (2-6 friends)."""

    party_id: str
    channel_id: str
    leader_user_id: str
    member_ids: set[str] = field(default_factory=set)
    target_domain: str = ""
    target_channel_id: str | None = None
    party_epoch: int = 1
    whisper_envelopes: dict[tuple[int, str], PartyWhisperEnvelopeRecord] = field(
        default_factory=dict
    )
    created_at: datetime = field(default_factory=lambda: datetime.now(UTC))

    def to_dict(self) -> dict[str, Any]:
        return {
            "party_id": self.party_id,
            "channel_id": self.channel_id,
            "leader_user_id": self.leader_user_id,
            "member_ids": sorted(self.member_ids),
            "party_size": len(self.member_ids),
            "target_domain": self.target_domain,
            "target_channel_id": self.target_channel_id,
            "party_epoch": self.party_epoch,
            "created_at": self.created_at.isoformat(),
        }


@dataclass(frozen=True, slots=True)
class VisitKeyEnvelopeRecord:
    """Ephemeral PQ-wrapped visitor key (``CEK_visit``) envelope held strictly in memory."""

    channel_id: str
    visit_epoch: int
    sender_user_id: str
    sender_device_id: str
    sender_ik_sig_pub: bytes
    recipient_device_id: str
    kem_ciphertext: bytes
    wrapped_key: bytes
    sender_sig: bytes
    created_at: datetime


@dataclass(slots=True)
class _ChannelRoom:
    max_occupants: int = 16
    occupants: dict[str, OccupantState] = field(default_factory=dict)
    reservations: dict[str, float] = field(default_factory=dict)
    reservation_domains: dict[str, str] = field(default_factory=dict)
    reservation_names: dict[str, str] = field(default_factory=dict)
    seats: dict[str, str] = field(default_factory=dict)
    streams: dict[str, StreamSlotState] = field(default_factory=dict)
    surface_bindings: dict[str, str] = field(default_factory=dict)
    toast_user_id: str | None = None
    toast_expires_at: datetime | None = None
    kick_exclusions: dict[str, float] = field(default_factory=dict)
    pending_pruned_streams: list[tuple[str, str | None]] = field(default_factory=list)
    booths: dict[str, BoothState] = field(default_factory=dict)
    pending_booth_exits: list[dict[str, Any]] = field(default_factory=list)
    tables: dict[str, TableSessionState] = field(default_factory=dict)
    pending_table_updates: list[dict[str, Any]] = field(default_factory=list)
    pending_postures: dict[str, str] = field(default_factory=dict)
    bard: BardModeState = field(default_factory=BardModeState)
    cowatch: CoWatchState = field(default_factory=CoWatchState)
    parties: dict[str, PartyState] = field(default_factory=dict)
    visit_epoch: int = 0
    visit_envelopes: dict[tuple[int, str], VisitKeyEnvelopeRecord] = field(default_factory=dict)
    channel_id: str = ""


def _norm_id(value: str | UUID) -> str:
    return str(value).lower()


def _b64e(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value)


def _serialize_booth_env(rec: BoothKeyEnvelopeRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "booth_id": rec.booth_id,
        "booth_epoch": rec.booth_epoch,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub": _b64e(rec.sender_ik_sig_pub),
        "recipient_device_id": rec.recipient_device_id,
        "kem_ciphertext": _b64e(rec.kem_ciphertext),
        "wrapped_booth_key": _b64e(rec.wrapped_booth_key),
        "sender_sig": _b64e(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


def _deserialize_booth_env(d: dict[str, Any]) -> BoothKeyEnvelopeRecord:
    return BoothKeyEnvelopeRecord(
        channel_id=str(d["channel_id"]),
        booth_id=str(d["booth_id"]),
        booth_epoch=int(d["booth_epoch"]),
        sender_user_id=str(d["sender_user_id"]),
        sender_device_id=str(d["sender_device_id"]),
        sender_ik_sig_pub=_b64d(d["sender_ik_sig_pub"]),
        recipient_device_id=str(d["recipient_device_id"]),
        kem_ciphertext=_b64d(d["kem_ciphertext"]),
        wrapped_booth_key=_b64d(d["wrapped_booth_key"]),
        sender_sig=_b64d(d["sender_sig"]),
        created_at=datetime.fromisoformat(str(d["created_at"])),
    )


def _serialize_table_env(rec: TableEnvelopeRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "table_id": rec.table_id,
        "table_epoch": rec.table_epoch,
        "seq": rec.seq,
        "envelope_kind": rec.envelope_kind,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub": _b64e(rec.sender_ik_sig_pub),
        "nonce": _b64e(rec.nonce),
        "ciphertext": _b64e(rec.ciphertext),
        "sender_sig": _b64e(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


def _deserialize_table_env(d: dict[str, Any]) -> TableEnvelopeRecord:
    return TableEnvelopeRecord(
        channel_id=str(d["channel_id"]),
        table_id=str(d["table_id"]),
        table_epoch=int(d["table_epoch"]),
        seq=int(d["seq"]),
        envelope_kind=str(d["envelope_kind"]),
        sender_user_id=str(d["sender_user_id"]),
        sender_device_id=str(d["sender_device_id"]),
        sender_ik_sig_pub=_b64d(d["sender_ik_sig_pub"]),
        nonce=_b64d(d["nonce"]),
        ciphertext=_b64d(d["ciphertext"]),
        sender_sig=_b64d(d["sender_sig"]),
        created_at=datetime.fromisoformat(str(d["created_at"])),
    )


def _serialize_table_slice(rec: TableSliceRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "table_id": rec.table_id,
        "table_epoch": rec.table_epoch,
        "seat_index": rec.seat_index,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub": _b64e(rec.sender_ik_sig_pub),
        "recipient_user_id": rec.recipient_user_id,
        "recipient_device_id": rec.recipient_device_id,
        "kem_ciphertext": _b64e(rec.kem_ciphertext),
        "wrapped_slice": _b64e(rec.wrapped_slice),
        "sender_sig": _b64e(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


def _deserialize_table_slice(d: dict[str, Any]) -> TableSliceRecord:
    return TableSliceRecord(
        channel_id=str(d["channel_id"]),
        table_id=str(d["table_id"]),
        table_epoch=int(d["table_epoch"]),
        seat_index=int(d["seat_index"]),
        sender_user_id=str(d["sender_user_id"]),
        sender_device_id=str(d["sender_device_id"]),
        sender_ik_sig_pub=_b64d(d["sender_ik_sig_pub"]),
        recipient_user_id=str(d["recipient_user_id"]),
        recipient_device_id=str(d["recipient_device_id"]),
        kem_ciphertext=_b64d(d["kem_ciphertext"]),
        wrapped_slice=_b64d(d["wrapped_slice"]),
        sender_sig=_b64d(d["sender_sig"]),
        created_at=datetime.fromisoformat(str(d["created_at"])),
    )


def _serialize_party_env(rec: PartyWhisperEnvelopeRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "party_id": rec.party_id,
        "party_epoch": rec.party_epoch,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub": _b64e(rec.sender_ik_sig_pub),
        "recipient_user_id": rec.recipient_user_id,
        "recipient_device_id": rec.recipient_device_id,
        "kem_ciphertext": _b64e(rec.kem_ciphertext),
        "wrapped_key": _b64e(rec.wrapped_key),
        "sender_sig": _b64e(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


def _deserialize_party_env(d: dict[str, Any]) -> PartyWhisperEnvelopeRecord:
    return PartyWhisperEnvelopeRecord(
        channel_id=str(d["channel_id"]),
        party_id=str(d["party_id"]),
        party_epoch=int(d["party_epoch"]),
        sender_user_id=str(d["sender_user_id"]),
        sender_device_id=str(d["sender_device_id"]),
        sender_ik_sig_pub=_b64d(d["sender_ik_sig_pub"]),
        recipient_user_id=str(d["recipient_user_id"]),
        recipient_device_id=str(d["recipient_device_id"]),
        kem_ciphertext=_b64d(d["kem_ciphertext"]),
        wrapped_key=_b64d(d["wrapped_key"]),
        sender_sig=_b64d(d["sender_sig"]),
        created_at=datetime.fromisoformat(str(d["created_at"])),
    )


def _serialize_visit_env(rec: VisitKeyEnvelopeRecord) -> dict[str, Any]:
    return {
        "channel_id": rec.channel_id,
        "visit_epoch": rec.visit_epoch,
        "sender_user_id": rec.sender_user_id,
        "sender_device_id": rec.sender_device_id,
        "sender_ik_sig_pub": _b64e(rec.sender_ik_sig_pub),
        "recipient_device_id": rec.recipient_device_id,
        "kem_ciphertext": _b64e(rec.kem_ciphertext),
        "wrapped_key": _b64e(rec.wrapped_key),
        "sender_sig": _b64e(rec.sender_sig),
        "created_at": rec.created_at.isoformat(),
    }


def _deserialize_visit_env(d: dict[str, Any]) -> VisitKeyEnvelopeRecord:
    return VisitKeyEnvelopeRecord(
        channel_id=str(d["channel_id"]),
        visit_epoch=int(d["visit_epoch"]),
        sender_user_id=str(d["sender_user_id"]),
        sender_device_id=str(d["sender_device_id"]),
        sender_ik_sig_pub=_b64d(d["sender_ik_sig_pub"]),
        recipient_device_id=str(d["recipient_device_id"]),
        kem_ciphertext=_b64d(d["kem_ciphertext"]),
        wrapped_key=_b64d(d["wrapped_key"]),
        sender_sig=_b64d(d["sender_sig"]),
        created_at=datetime.fromisoformat(str(d["created_at"])),
    )


def _serialize_channel_room(
    room: _ChannelRoom | None,
    *,
    now_mono: float,
    now_wall: float,
    booth_floors: dict[str, int],
    table_floors: dict[str, int],
    party_floors: dict[str, int],
    visit_floor: int,
) -> dict[str, Any]:
    floors_obj = {
        "booth": booth_floors,
        "table": table_floors,
        "party": party_floors,
        "visit": visit_floor,
    }
    if room is None:
        return {"has_room": False, "floors": floors_obj}
    return {
        "has_room": True,
        "floors": floors_obj,
        "channel_id": room.channel_id,
        "max_occupants": room.max_occupants,
        "occupants": {uid: occ.to_dict() for uid, occ in room.occupants.items()},
        "reservations_wall": {
            uid: now_wall + (exp - now_mono) for uid, exp in room.reservations.items()
        },
        "reservation_domains": dict(room.reservation_domains),
        "reservation_names": dict(room.reservation_names),
        "seats": dict(room.seats),
        "streams": {uid: s.to_dict() for uid, s in room.streams.items()},
        "surface_bindings": dict(room.surface_bindings),
        "toast_user_id": room.toast_user_id,
        "toast_expires_at": (
            room.toast_expires_at.isoformat() if room.toast_expires_at is not None else None
        ),
        "kick_exclusions_wall": {
            uid: now_wall + (exp - now_mono) for uid, exp in room.kick_exclusions.items()
        },
        "pending_pruned_streams": [[u, s] for u, s in room.pending_pruned_streams],
        "booths": {
            bid: {
                "booth_id": b.booth_id,
                "epoch": b.epoch,
                "occupants": sorted(b.occupants),
                "envelopes": [_serialize_booth_env(rec) for rec in b.envelopes.values()],
            }
            for bid, b in room.booths.items()
        },
        "pending_booth_exits": list(room.pending_booth_exits),
        "tables": {
            tid: {
                "table_id": t.table_id,
                "table_epoch": t.table_epoch,
                "cartridge_id": t.cartridge_id,
                "cartridge_sha384": t.cartridge_sha384,
                "max_seats": t.max_seats,
                "host_user_id": t.host_user_id,
                "seats": {str(idx): uid for idx, uid in t.seats.items()},
                "seq": t.seq,
                "open": t.open,
                "latest_envelope": (
                    _serialize_table_env(t.latest_envelope)
                    if t.latest_envelope is not None
                    else None
                ),
                "slices": [_serialize_table_slice(rec) for rec in t.slices.values()],
            }
            for tid, t in room.tables.items()
        },
        "pending_table_updates": list(room.pending_table_updates),
        "pending_postures": dict(room.pending_postures),
        "bard": room.bard.to_dict(),
        "cowatch": room.cowatch.to_dict(),
        "parties": {
            pid: {
                "party_id": p.party_id,
                "channel_id": p.channel_id,
                "leader_user_id": p.leader_user_id,
                "member_ids": sorted(p.member_ids),
                "target_domain": p.target_domain,
                "target_channel_id": p.target_channel_id,
                "party_epoch": p.party_epoch,
                "whisper_envelopes": [
                    _serialize_party_env(rec) for rec in p.whisper_envelopes.values()
                ],
                "created_at": p.created_at.isoformat(),
            }
            for pid, p in room.parties.items()
        },
        "visit_epoch": room.visit_epoch,
        "visit_envelopes": [_serialize_visit_env(rec) for rec in room.visit_envelopes.values()],
    }


def _deserialize_channel_room(
    ckey: str,
    data: dict[str, Any],
    *,
    now_mono: float,
    now_wall: float,
) -> tuple[_ChannelRoom | None, dict[str, int], dict[str, int], dict[str, int], int]:
    floors = data.get("floors") or {}
    booth_floors = {str(k): int(v) for k, v in (floors.get("booth") or {}).items()}
    table_floors = {str(k): int(v) for k, v in (floors.get("table") or {}).items()}
    party_floors = {str(k): int(v) for k, v in (floors.get("party") or {}).items()}
    visit_floor = int(floors.get("visit") or 0)
    if not data or not data.get("has_room"):
        return None, booth_floors, table_floors, party_floors, visit_floor

    room = _ChannelRoom(
        max_occupants=int(data.get("max_occupants", 16)),
        channel_id=str(data.get("channel_id") or ckey),
    )
    for uid, o in (data.get("occupants") or {}).items():
        room.occupants[str(uid)] = OccupantState(
            user_id=str(o["user_id"]),
            device_id=str(o.get("device_id", "")),
            display_name=str(o.get("display_name", "")),
            role=str(o.get("role", "member")),
            seat_id=str(o.get("seat_id", "")),
            booth_id=str(o.get("booth_id", "")),
            posture=str(o.get("posture", "open")),
            toast_active=bool(o.get("toast_active", False)),
            muted=bool(o.get("muted", False)),
            avatar_recipe=str(o.get("avatar_recipe", "")),
        )
    room.reservations = {
        str(uid): now_mono + (float(exp_w) - now_wall)
        for uid, exp_w in (data.get("reservations_wall") or {}).items()
    }
    room.reservation_domains = {
        str(k): str(v) for k, v in (data.get("reservation_domains") or {}).items()
    }
    room.reservation_names = {
        str(k): str(v) for k, v in (data.get("reservation_names") or {}).items()
    }
    room.seats = {str(k): str(v) for k, v in (data.get("seats") or {}).items()}
    for uid, s in (data.get("streams") or {}).items():
        room.streams[str(uid)] = StreamSlotState(
            user_id=str(s["user_id"]),
            stream_type=str(s["stream_type"]),
            preset=str(s["preset"]),
            max_bitrate_kbps=int(s["max_bitrate_kbps"]),
            has_audio=bool(s["has_audio"]),
            surface_id=s.get("surface_id"),
            started_at=datetime.fromisoformat(str(s["started_at"])),
        )
    room.surface_bindings = {
        str(k): str(v) for k, v in (data.get("surface_bindings") or {}).items()
    }
    room.toast_user_id = data.get("toast_user_id")
    toast_exp = data.get("toast_expires_at")
    room.toast_expires_at = datetime.fromisoformat(str(toast_exp)) if toast_exp else None
    room.kick_exclusions = {
        str(uid): now_mono + (float(exp_w) - now_wall)
        for uid, exp_w in (data.get("kick_exclusions_wall") or {}).items()
    }
    room.pending_pruned_streams = [
        (str(pair[0]), pair[1]) for pair in (data.get("pending_pruned_streams") or ())
    ]
    for bid, b in (data.get("booths") or {}).items():
        envs = {}
        for ed in b.get("envelopes") or ():
            rec = _deserialize_booth_env(ed)
            envs[(rec.booth_epoch, rec.recipient_device_id)] = rec
        room.booths[str(bid)] = BoothState(
            booth_id=str(b["booth_id"]),
            epoch=int(b.get("epoch", 0)),
            occupants={str(u) for u in (b.get("occupants") or ())},
            envelopes=envs,
        )
    room.pending_booth_exits = list(data.get("pending_booth_exits") or ())
    for tid, t in (data.get("tables") or {}).items():
        latest_raw = t.get("latest_envelope")
        slices = {}
        for sd in t.get("slices") or ():
            rec = _deserialize_table_slice(sd)
            slices[(rec.table_epoch, rec.seat_index, rec.recipient_device_id)] = rec
        room.tables[str(tid)] = TableSessionState(
            table_id=str(t["table_id"]),
            table_epoch=int(t.get("table_epoch", 0)),
            cartridge_id=str(t.get("cartridge_id", "")),
            cartridge_sha384=str(t.get("cartridge_sha384", "")),
            max_seats=int(t.get("max_seats", MAX_TABLE_SEATS)),
            host_user_id=t.get("host_user_id"),
            seats={int(k): str(v) for k, v in (t.get("seats") or {}).items()},
            seq=int(t.get("seq", -1)),
            open=bool(t.get("open", False)),
            latest_envelope=_deserialize_table_env(latest_raw) if latest_raw else None,
            slices=slices,
        )
    room.pending_table_updates = list(data.get("pending_table_updates") or ())
    room.pending_postures = {
        str(k): str(v) for k, v in (data.get("pending_postures") or {}).items()
    }
    bard_raw = data.get("bard") or {}
    room.bard = BardModeState(
        enabled=bool(bard_raw.get("enabled", False)),
        controller_user_id=bard_raw.get("controller_user_id"),
        queue=[
            BardQueueItem(
                item_id=str(it["item_id"]),
                source_kind=str(it["source_kind"]),
                jukebox_track_id=it.get("jukebox_track_id"),
                title_ciphertext=it.get("title_ciphertext"),
                duration_ms=int(it["duration_ms"]),
                queued_by_user_id=str(it["queued_by_user_id"]),
                queued_at_ms=int(it["queued_at_ms"]),
            )
            for it in (bard_raw.get("queue") or ())
        ],
        current_index=int(bard_raw.get("current_index", 0)),
        playing=bool(bard_raw.get("playing", False)),
        position_ms=int(bard_raw.get("position_ms", 0)),
        updated_at_ms=int(bard_raw.get("updated_at_ms", 0)),
    )
    cw_raw = data.get("cowatch") or {}
    room.cowatch = CoWatchState(
        active=bool(cw_raw.get("active", False)),
        presenter_user_id=cw_raw.get("presenter_user_id"),
        surface_id=cw_raw.get("surface_id"),
        playing=bool(cw_raw.get("playing", False)),
        position_ms=int(cw_raw.get("position_ms", 0)),
        playback_rate=float(cw_raw.get("playback_rate", 1.0)),
        max_bitrate_kbps=int(cw_raw.get("max_bitrate_kbps", DEFAULT_COWATCH_MAX_BITRATE_KBPS)),
        updated_at_ms=int(cw_raw.get("updated_at_ms", 0)),
        pending_handoff_to_user_id=cw_raw.get("pending_handoff_to_user_id"),
    )
    for pid, p in (data.get("parties") or {}).items():
        wenvs = {}
        for wd in p.get("whisper_envelopes") or ():
            rec = _deserialize_party_env(wd)
            wenvs[(rec.party_epoch, rec.recipient_device_id)] = rec
        room.parties[str(pid)] = PartyState(
            party_id=str(p["party_id"]),
            channel_id=str(p["channel_id"]),
            leader_user_id=str(p["leader_user_id"]),
            member_ids={str(m) for m in (p.get("member_ids") or ())},
            target_domain=str(p.get("target_domain", "")),
            target_channel_id=p.get("target_channel_id"),
            party_epoch=int(p.get("party_epoch", 1)),
            whisper_envelopes=wenvs,
            created_at=datetime.fromisoformat(str(p["created_at"])),
        )
    room.visit_epoch = int(data.get("visit_epoch", 0))
    for vd in data.get("visit_envelopes") or ():
        rec = _deserialize_visit_env(vd)
        room.visit_envelopes[(rec.visit_epoch, rec.recipient_device_id)] = rec
    return room, booth_floors, table_floors, party_floors, visit_floor


class RoomStateManager:
    """Authoritative room state manager (in-memory or backed by ``RoomStateBackend``)."""

    def __init__(
        self,
        *,
        clock: Callable[[], float] | None = None,
        backend: RoomStateBackend | None = None,
    ) -> None:
        self._clock: Callable[[], float] = clock or time.monotonic
        self._backend = backend
        self._locks: dict[str, asyncio.Lock] = {}
        self._rooms: dict[str, _ChannelRoom] = {}
        self._booth_epoch_floors: dict[tuple[str, str], int] = {}
        self._table_epoch_floors: dict[tuple[str, str], int] = {}
        self._party_epoch_floors: dict[tuple[str, str], int] = {}
        self._visit_epoch_floors: dict[str, int] = {}

    async def delete_channel_state(self, channel_id: str | UUID) -> None:
        """Remove all in-memory & backend room state, epoch floors, and locks for a channel."""
        ckey = _norm_id(channel_id)
        if self._backend is not None:
            del_fn = getattr(self._backend, "delete_channel", None)
            if callable(del_fn):
                res = del_fn(ckey)
                if asyncio.iscoroutine(res):
                    await res
        self._rooms.pop(ckey, None)
        for map_obj in (
            self._booth_epoch_floors,
            self._table_epoch_floors,
            self._party_epoch_floors,
        ):
            for k in [k for k in map_obj if k[0] == ckey]:
                map_obj.pop(k, None)
        self._visit_epoch_floors.pop(ckey, None)
        self._locks.pop(ckey, None)

    def _cap_party_epoch_floors(self, ckey: str, *, max_per_channel: int = 256) -> None:
        channel_keys = [k for k in self._party_epoch_floors if k[0] == ckey]
        if len(channel_keys) > max_per_channel:
            for k in channel_keys[: len(channel_keys) - max_per_channel]:
                self._party_epoch_floors.pop(k, None)

    def _hydrate_channel(
        self,
        ckey: str,
        raw: dict[str, Any] | None,
        *,
        now_mono: float,
        now_wall: float,
    ) -> None:
        for map_obj in (
            self._booth_epoch_floors,
            self._table_epoch_floors,
            self._party_epoch_floors,
        ):
            for k in [k for k in map_obj if k[0] == ckey]:
                map_obj.pop(k, None)
        self._visit_epoch_floors.pop(ckey, None)
        if not raw:
            self._rooms.pop(ckey, None)
            return
        room, bf, tf, pf, vf = _deserialize_channel_room(
            ckey, raw, now_mono=now_mono, now_wall=now_wall
        )
        if room is None:
            self._rooms.pop(ckey, None)
        else:
            self._rooms[ckey] = room
        for bid, val in bf.items():
            self._booth_epoch_floors[(ckey, bid)] = val
        for tid, val in tf.items():
            self._table_epoch_floors[(ckey, tid)] = val
        for pid, val in pf.items():
            self._party_epoch_floors[(ckey, pid)] = val
        if vf:
            self._visit_epoch_floors[ckey] = vf

    def _export_channel(
        self,
        ckey: str,
        *,
        now_mono: float,
        now_wall: float,
    ) -> tuple[dict[str, Any], bool]:
        bf = {k[1]: v for k, v in self._booth_epoch_floors.items() if k[0] == ckey}
        tf = {k[1]: v for k, v in self._table_epoch_floors.items() if k[0] == ckey}
        pf = {k[1]: v for k, v in self._party_epoch_floors.items() if k[0] == ckey}
        vf = self._visit_epoch_floors.get(ckey, 0)
        room = self._rooms.get(ckey)
        is_empty = room is None and not bf and not tf and not pf and vf == 0
        payload = _serialize_channel_room(
            room,
            now_mono=now_mono,
            now_wall=now_wall,
            booth_floors=bf,
            table_floors=tf,
            party_floors=pf,
            visit_floor=vf,
        )
        return payload, is_empty

    async def _run_channel_op(
        self,
        ckey: str,
        fn: Callable[[], _T],
        *,
        delete_if_empty: bool = False,
    ) -> _T:
        if self._backend is None:
            async with self._lock_for(ckey):
                return fn()
        should_delete = False

        def _mutator(raw_state: dict[str, Any]) -> tuple[dict[str, Any], _T]:
            nonlocal should_delete
            now_mono = self._clock()
            now_wall = time.time()
            self._hydrate_channel(ckey, raw_state, now_mono=now_mono, now_wall=now_wall)
            result = fn()
            updated, is_empty = self._export_channel(ckey, now_mono=now_mono, now_wall=now_wall)
            should_delete = delete_if_empty and is_empty
            return updated, result

        async with self._lock_for(ckey):
            result = await self._backend.update_room_atomic(ckey, _mutator)
            if should_delete:
                await self._backend.delete_room(ckey)
            return result

    async def _run_channel_read(self, ckey: str, fn: Callable[[], _T]) -> _T:
        if self._backend is None:
            async with self._lock_for(ckey):
                return fn()
        async with self._lock_for(ckey):
            raw = await self._backend.get_room(ckey)
            now_mono = self._clock()
            now_wall = time.time()
            self._hydrate_channel(ckey, raw, now_mono=now_mono, now_wall=now_wall)
            return fn()

    async def _list_backend_channel_keys(self) -> list[str]:
        assert self._backend is not None
        all_keys = await self._backend.list_keys("")
        return [
            k for k in all_keys if not any(k.startswith(pfx) for pfx in _NON_CHANNEL_KEY_PREFIXES)
        ]

    async def ais_kicked_excluded(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> bool:
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)

        def _op() -> bool:
            return self.is_kicked_excluded(ckey, ukey)

        return await self._run_channel_read(ckey, _op)

    async def aexcluded_user_ids(self, channel_id: str | UUID) -> set[str]:
        ckey = _norm_id(channel_id)
        return await self._run_channel_read(ckey, lambda: self.excluded_user_ids(ckey))

    async def aoccupancy_count(self, channel_id: str | UUID) -> int:
        ckey = _norm_id(channel_id)
        return await self._run_channel_read(ckey, lambda: self.occupancy_count(ckey))

    async def aoccupant_summaries(self, channel_id: str | UUID) -> list[dict[str, str]]:
        ckey = _norm_id(channel_id)
        return await self._run_channel_read(ckey, lambda: self.occupant_summaries(ckey))

    async def aoccupant_ids(self, channel_id: str | UUID) -> set[str]:
        ckey = _norm_id(channel_id)
        return await self._run_channel_read(ckey, lambda: self.occupant_ids(ckey))

    async def aall_active_occupant_ids(self) -> set[str]:
        if self._backend is None:
            return self.all_active_occupant_ids()
        now = self._clock()
        found: set[str] = set()
        for ckey in await self._list_backend_channel_keys():
            found.update(
                await self._run_channel_read(ckey, lambda ck=ckey: self._room_occ_ids(ck, now))
            )
        return found

    def _room_occ_ids(self, ckey: str, now: float) -> set[str]:
        room = self._rooms.get(ckey)
        if room is None:
            return set()
        self._prune_expired_reservations(room, now)
        return set(room.occupants.keys()) | set(room.reservations.keys())

    async def aactive_channel_ids_for_user(self, user_id: str | UUID) -> list[str]:
        if self._backend is None:
            return self.active_channel_ids_for_user(user_id)
        ukey = _norm_id(user_id)
        now = self._clock()
        found: list[str] = []
        for ckey in await self._list_backend_channel_keys():

            def _check(ck: str = ckey) -> bool:
                room = self._rooms.get(ck)
                if room is None:
                    return False
                self._prune_expired_reservations(room, now)
                return ukey in room.occupants or ukey in room.reservations

            if await self._run_channel_read(ckey, _check):
                found.append(ckey)
        return found

    def _record_booth_epoch_floors(self, ckey: str, room: _ChannelRoom) -> None:
        for bid, booth in room.booths.items():
            key = (ckey, bid)
            prev = self._booth_epoch_floors.get(key, 0)
            if booth.epoch > prev:
                self._booth_epoch_floors[key] = booth.epoch

    def _record_table_epoch_floors(self, ckey: str, room: _ChannelRoom) -> None:
        for tid, table in room.tables.items():
            key = (ckey, tid)
            prev = self._table_epoch_floors.get(key, 0)
            if table.table_epoch > prev:
                self._table_epoch_floors[key] = table.table_epoch

    def _lock_for(self, channel_key: str) -> asyncio.Lock:
        lock = self._locks.get(channel_key)
        if lock is None:
            lock = asyncio.Lock()
            self._locks[channel_key] = lock
        return lock

    def _room_for(self, channel_key: str) -> _ChannelRoom:
        room = self._rooms.get(channel_key)
        if room is None:
            room = _ChannelRoom(channel_id=channel_key)
            self._rooms[channel_key] = room
        elif not room.channel_id:
            room.channel_id = channel_key
        return room

    def _remove_user_from_booth(
        self,
        channel_key: str,
        room: _ChannelRoom,
        user_key: str,
    ) -> dict[str, Any] | None:
        exited: dict[str, Any] | None = None
        for booth in room.booths.values():
            if user_key in booth.occupants:
                booth.occupants.discard(user_key)
                booth.epoch += 1
                booth.envelopes.clear()
                exited = booth.to_event_dict(channel_key, "leave", user_key)
        occ = room.occupants.get(user_key)
        if occ is not None:
            occ.booth_id = ""
        return exited

    def _bump_table_epoch_and_purge_slices(
        self,
        channel_key: str,
        table: TableSessionState,
    ) -> None:
        table.table_epoch += 1
        table.slices.clear()
        table.latest_envelope = None
        floor_key = (channel_key, table.table_id)
        if table.table_epoch > self._table_epoch_floors.get(floor_key, 0):
            self._table_epoch_floors[floor_key] = table.table_epoch

    def _remove_user_from_tables(
        self,
        channel_key: str,
        room: _ChannelRoom,
        user_key: str,
    ) -> list[dict[str, Any]]:
        updated: list[dict[str, Any]] = []
        for table in sorted(room.tables.values(), key=lambda t: t.table_id):
            if not table.open:
                continue
            removed_any = False
            for seat_idx, holder in list(table.seats.items()):
                if holder == user_key:
                    del table.seats[seat_idx]
                    removed_any = True
            if not removed_any:
                continue
            if not table.seats:
                table.close_and_purge()
                floor_key = (channel_key, table.table_id)
                if table.table_epoch > self._table_epoch_floors.get(floor_key, 0):
                    self._table_epoch_floors[floor_key] = table.table_epoch
            else:
                self._bump_table_epoch_and_purge_slices(channel_key, table)
                if table.host_user_id == user_key:
                    table.host_user_id = table.seats[min(table.seats.keys())]
            updated.append(table.to_summary_dict())
        return updated

    def _prune_expired_reservations(self, room: _ChannelRoom, now: float) -> None:
        expired = [uid for uid, exp in room.reservations.items() if exp <= now]
        for uid in expired:
            del room.reservations[uid]
            room.reservation_domains.pop(uid, None)
            room.reservation_names.pop(uid, None)
            if uid not in room.occupants:
                room.pending_postures.pop(uid, None)
                self._remove_user_from_parties_unlocked(room.channel_id, room, uid)
        for seat_id, holder in list(room.seats.items()):
            if holder not in room.occupants and holder not in room.reservations:
                del room.seats[seat_id]
        for booth in room.booths.values():
            for holder in list(booth.occupants):
                if holder not in room.occupants and holder not in room.reservations:
                    booth.occupants.discard(holder)
                    booth.epoch += 1
                    booth.envelopes.clear()
                    room.pending_booth_exits.append(
                        booth.to_event_dict(room.channel_id, "leave", holder)
                    )
        for table in sorted(room.tables.values(), key=lambda t: t.table_id):
            if not table.open:
                continue
            table_changed = False
            for seat_idx, holder in list(table.seats.items()):
                if holder not in room.occupants and holder not in room.reservations:
                    del table.seats[seat_idx]
                    table_changed = True
            if table_changed:
                if not table.seats:
                    table.close_and_purge()
                    floor_key = (room.channel_id, table.table_id)
                    if table.table_epoch > self._table_epoch_floors.get(floor_key, 0):
                        self._table_epoch_floors[floor_key] = table.table_epoch
                else:
                    self._bump_table_epoch_and_purge_slices(room.channel_id, table)
                    if table.host_user_id not in table.seats.values():
                        table.host_user_id = table.seats[min(table.seats.keys())]
                room.pending_table_updates.append(table.to_summary_dict())
        for uid in list(room.pending_postures.keys()):
            if uid not in room.occupants and uid not in room.reservations:
                room.pending_postures.pop(uid, None)
        if (
            room.bard.controller_user_id is not None
            and room.bard.controller_user_id not in room.occupants
            and room.bard.controller_user_id not in room.reservations
        ):
            room.bard.controller_user_id = None
            if room.bard.playing:
                room.bard.playing = False
            room.bard.updated_at_ms = _now_ms()
        if (
            room.cowatch.presenter_user_id is not None
            and room.cowatch.presenter_user_id not in room.occupants
            and room.cowatch.presenter_user_id not in room.reservations
        ):
            room.cowatch = CoWatchState(updated_at_ms=_now_ms())
        elif (
            room.cowatch.pending_handoff_to_user_id is not None
            and room.cowatch.pending_handoff_to_user_id not in room.occupants
            and room.cowatch.pending_handoff_to_user_id not in room.reservations
        ):
            room.cowatch.pending_handoff_to_user_id = None
            room.cowatch.updated_at_ms = _now_ms()

    def _prune_stale_streams(self, room: _ChannelRoom) -> list[tuple[str, str | None]]:
        """Drop streams and surface bindings whose user is neither joined nor reserved."""
        pruned: list[tuple[str, str | None]] = []
        for uid in list(room.streams.keys()):
            if uid in room.occupants or uid in room.reservations:
                continue
            slot = room.streams.pop(uid)
            released_surface_id: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == uid:
                    del room.surface_bindings[surf_id]
                    released_surface_id = surf_id
            if released_surface_id is None and slot.surface_id is not None:
                released_surface_id = slot.surface_id
            pruned.append((uid, released_surface_id))

        # Defensive cleanup of any orphaned surface binding without an active occupant/reservation.
        for surf_id, holder in list(room.surface_bindings.items()):
            if holder not in room.occupants and holder not in room.reservations:
                del room.surface_bindings[surf_id]
        if pruned:
            room.pending_pruned_streams.extend(pruned)
        return pruned

    async def drain_pruned_streams(
        self,
        channel_id: str | UUID,
    ) -> list[tuple[str, str | None]]:
        """Pop and return ``(user_id, released_surface_id)`` tuples pruned since last drain."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None or not room.pending_pruned_streams:
                return []
            drained = list(room.pending_pruned_streams)
            room.pending_pruned_streams.clear()
            return drained

        return await self._run_channel_op(ckey, _op)

    async def drain_pruned_booth_exits(
        self,
        channel_id: str | UUID,
    ) -> list[dict[str, Any]]:
        """Pop and return ``booth_state_changed`` exit payloads pruned since last drain."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None or not room.pending_booth_exits:
                return []
            drained = list(room.pending_booth_exits)
            room.pending_booth_exits.clear()
            return drained

        return await self._run_channel_op(ckey, _op)

    async def drain_pruned_table_updates(
        self,
        channel_id: str | UUID,
    ) -> list[dict[str, Any]]:
        """Pop and return ``table_session_updated`` payloads pruned since last drain."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None or not room.pending_table_updates:
                return []
            drained = list(room.pending_table_updates)
            room.pending_table_updates.clear()
            return drained

        return await self._run_channel_op(ckey, _op)

    def _prune_expired_exclusions(self, room: _ChannelRoom, now: float) -> None:
        expired = [uid for uid, exp in room.kick_exclusions.items() if exp <= now]
        for uid in expired:
            del room.kick_exclusions[uid]

    async def record_kick_exclusion(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        ttl_s: float = DEFAULT_KICK_EXCLUSION_TTL_S,
    ) -> None:
        """Record a timed non-ban kick exclusion for ``user_id`` in ``channel_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._room_for(ckey)
            now = self._clock()
            self._prune_expired_exclusions(room, now)
            room.kick_exclusions[ukey] = now + ttl_s

        return await self._run_channel_op(ckey, _op)

    async def clear_kick_exclusion(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> bool:
        """Clear an active kick exclusion for ``user_id`` in ``channel_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return False
            return room.kick_exclusions.pop(ukey, None) is not None

        return await self._run_channel_op(ckey, _op)

    def is_kicked_excluded(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> bool:
        """Return ``True`` if ``user_id`` is currently within a kick-exclusion TTL."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return False
        now = self._clock()
        self._prune_expired_exclusions(room, now)
        return _norm_id(user_id) in room.kick_exclusions

    def excluded_user_ids(self, channel_id: str | UUID) -> set[str]:
        """Return the set of normalized user IDs currently kick-excluded from ``channel_id``."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return set()
        now = self._clock()
        self._prune_expired_exclusions(room, now)
        return set(room.kick_exclusions.keys())

    def occupancy_count(self, channel_id: str | UUID) -> int:
        """Return active LiveKit occupant count (webhook-driven)."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return 0
        return len(room.occupants)

    def occupant_summaries(self, channel_id: str | UUID) -> list[dict[str, str]]:
        """Return active occupant user IDs and display names for a channel."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return []
        return [
            {"user_id": occ.user_id, "display_name": occ.display_name}
            for occ in room.occupants.values()
        ]

    def occupant_ids(self, channel_id: str | UUID) -> set[str]:
        """Return normalized user IDs currently active or holding a live reservation."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return set()
        self._prune_expired_reservations(room, self._clock())
        return set(room.occupants.keys()) | set(room.reservations.keys())

    def all_active_occupant_ids(self) -> set[str]:
        """Return normalized user IDs active or reserved in ANY channel room."""
        now = self._clock()
        found: set[str] = set()
        for room in list(self._rooms.values()):
            self._prune_expired_reservations(room, now)
            found.update(room.occupants.keys())
            found.update(room.reservations.keys())
        return found

    def active_channel_ids_for_user(self, user_id: str | UUID) -> list[str]:
        """Return normalized channel IDs where ``user_id`` holds any room/stream state."""
        ukey = _norm_id(user_id)
        now = self._clock()
        found: list[str] = []
        for ckey, room in list(self._rooms.items()):
            self._prune_expired_reservations(room, now)
            if (
                ukey in room.occupants
                or ukey in room.reservations
                or ukey in room.streams
                or room.toast_user_id == ukey
                or room.bard.controller_user_id == ukey
                or room.cowatch.presenter_user_id == ukey
                or room.cowatch.pending_handoff_to_user_id == ukey
                or any(holder == ukey for holder in room.seats.values())
                or any(holder == ukey for holder in room.surface_bindings.values())
                or any(ukey in table.seats.values() for table in room.tables.values() if table.open)
            ):
                found.append(ckey)
        return found

    def stats(self) -> dict[str, int]:
        """Return aggregate active rooms, occupants, and streams across all channels."""
        now = self._clock()
        active_rooms = 0
        active_occupants = 0
        active_streams = 0
        for room in list(self._rooms.values()):
            self._prune_expired_reservations(room, now)
            occ_count = len(room.occupants)
            stream_count = len(room.streams)
            if occ_count > 0 or stream_count > 0:
                active_rooms += 1
            active_occupants += occ_count
            active_streams += stream_count
        return {
            "active_rooms": active_rooms,
            "active_occupants": active_occupants,
            "active_streams": active_streams,
        }

    def get_max_occupants(self, channel_id: str | UUID, default: int = 16) -> int:
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return default
        return room.max_occupants

    def active_reservation_count(self, channel_id: str | UUID) -> int:
        """Return count of non-expired pending join reservations."""
        room = self._rooms.get(_norm_id(channel_id))
        if room is None:
            return 0
        now = self._clock()
        return sum(
            1
            for uid, exp in room.reservations.items()
            if exp > now and uid not in room.occupants
        )

    async def reserve_slot(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        max_occupants: int,
        ttl_s: float = DEFAULT_RESERVATION_TTL_S,
        *,
        display_name: str = "",
    ) -> bool:
        """Reserve a join slot if ``occupants + pending_reservations < max_occupants``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._room_for(ckey)
            room.max_occupants = max_occupants
            now = self._clock()
            self._prune_expired_reservations(room, now)
            self._prune_stale_streams(room)

            # Rejoining / refreshing token for an existing occupant or reservation is allowed.
            if ukey in room.occupants:
                return True
            if ukey in room.reservations:
                room.reservations[ukey] = now + ttl_s
                if display_name:
                    room.reservation_names[ukey] = display_name
                return True

            active_reserved = sum(1 for uid in room.reservations if uid not in room.occupants)
            if len(room.occupants) + active_reserved >= max_occupants:
                return False

            room.reservations[ukey] = now + ttl_s
            if display_name:
                room.reservation_names[ukey] = display_name
            return True

        return await self._run_channel_op(ckey, _op)

    async def release_reservation(self, channel_id: str | UUID, user_id: str | UUID) -> bool:
        """Release a pending join reservation for ``user_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return False
            room.reservation_domains.pop(ukey, None)
            room.reservation_names.pop(ukey, None)
            return room.reservations.pop(ukey, None) is not None

        return await self._run_channel_op(ckey, _op)

    async def mark_joined(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        participant_info: dict[str, Any] | None = None,
        *,
        max_occupants: int | None = None,
    ) -> tuple[OccupantState, int]:
        """Upgrade a reservation to an active occupant after LiveKit ``participant_joined``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        info = participant_info or {}
        def _op() -> Any:
            room = self._room_for(ckey)
            if max_occupants is not None:
                room.max_occupants = max_occupants
            room.reservations.pop(ukey, None)
            room.reservation_domains.pop(ukey, None)
            reserved_name = room.reservation_names.pop(ukey, "")

            existing = room.occupants.get(ukey)
            seat_id = existing.seat_id if existing else ""
            # Also reflect any seat currently recorded in authoritative seat table.
            for s_id, holder in room.seats.items():
                if holder == ukey:
                    seat_id = s_id
                    break

            booth_id = existing.booth_id if existing else ""
            for b_id, booth in room.booths.items():
                if ukey in booth.occupants:
                    booth_id = b_id
                    break

            pending_posture = room.pending_postures.pop(ukey, None)
            posture = (
                pending_posture
                if pending_posture is not None
                else (existing.posture if existing else "open")
            )

            toast_active = room.toast_user_id == ukey
            muted = existing.muted if existing else False
            if "muted" in info:
                muted = bool(info["muted"])

            state = OccupantState(
                user_id=ukey,
                device_id=str(info.get("device_id", existing.device_id if existing else "")),
                display_name=str(
                    info.get("display_name")
                    or (existing.display_name if existing else "")
                    or reserved_name
                ),
                role=str(info.get("role", existing.role if existing else "member")),
                seat_id=seat_id,
                booth_id=booth_id,
                posture=posture,
                toast_active=toast_active,
                muted=muted,
                avatar_recipe=str(
                    info.get("avatar_recipe", existing.avatar_recipe if existing else "")
                ),
            )
            room.occupants[ukey] = state
            return state, len(room.occupants)

        return await self._run_channel_op(ckey, _op)

    async def has_active_or_reserved(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> bool:
        """Return ``True`` if ``user_id`` is an active occupant or holds a live reservation."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return False
            self._prune_expired_reservations(room, self._clock())
            return ukey in room.occupants or ukey in room.reservations

        return await self._run_channel_read(ckey, _op)

    async def mark_left(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> RoomLeaveResult:
        """Remove participant and release held seat, toast, stream, and surface binding."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return RoomLeaveResult(
                    removed=False,
                    released_seat_id=None,
                    released_toast=False,
                    occupant_count=0,
                    max_occupants=16,
                    stopped_stream=False,
                    released_surface_id=None,
                )

            had_occupant = room.occupants.pop(ukey, None) is not None
            had_reservation = room.reservations.pop(ukey, None) is not None
            room.reservation_domains.pop(ukey, None)
            room.reservation_names.pop(ukey, None)
            room.pending_postures.pop(ukey, None)

            released_seat_id: str | None = None
            for s_id, holder in list(room.seats.items()):
                if holder == ukey:
                    del room.seats[s_id]
                    released_seat_id = s_id

            exited_booth = self._remove_user_from_booth(ckey, room, ukey)
            tables_updated = self._remove_user_from_tables(ckey, room, ukey)
            self._remove_user_from_parties_unlocked(ckey, room, ukey)

            stopped_stream = room.streams.pop(ukey, None) is not None
            released_surface_id: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == ukey:
                    del room.surface_bindings[surf_id]
                    released_surface_id = surf_id

            released_toast = False
            if room.toast_user_id == ukey:
                room.toast_user_id = None
                room.toast_expires_at = None
                released_toast = True

            now_ms = _now_ms()
            bard_updated: dict[str, Any] | None = None
            if room.bard.controller_user_id == ukey:
                room.bard.controller_user_id = None
                if room.bard.playing:
                    room.bard.playing = False
                room.bard.updated_at_ms = now_ms
                bard_updated = room.bard.to_dict()

            cowatch_updated: dict[str, Any] | None = None
            if room.cowatch.presenter_user_id == ukey:
                room.cowatch = CoWatchState(updated_at_ms=now_ms)
                cowatch_updated = room.cowatch.to_dict()
            elif room.cowatch.pending_handoff_to_user_id == ukey:
                room.cowatch.pending_handoff_to_user_id = None
                room.cowatch.updated_at_ms = now_ms
                cowatch_updated = room.cowatch.to_dict()

            return RoomLeaveResult(
                removed=had_occupant or had_reservation,
                released_seat_id=released_seat_id,
                released_toast=released_toast,
                occupant_count=len(room.occupants),
                max_occupants=room.max_occupants,
                stopped_stream=stopped_stream,
                released_surface_id=released_surface_id,
                exited_booth=exited_booth,
                bard_updated=bard_updated,
                cowatch_updated=cowatch_updated,
                tables_updated=tables_updated,
            )

        return await self._run_channel_op(ckey, _op)

    async def mark_room_finished(self, channel_id: str | UUID) -> RoomFinishedResult:
        """Clear all occupants, reservations, seats, streams, surfaces, and toast state."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return RoomFinishedResult(
                    released_seat_ids=[],
                    released_toast=False,
                    previous_toast_user_id=None,
                    max_occupants=16,
                    stopped_stream_user_ids=[],
                    released_surface_ids=[],
                )

            released_seats = list(room.seats.keys())
            stopped_streams = sorted(room.streams.keys())
            stopped_stream_releases = {
                uid: room.streams[uid].surface_id for uid in stopped_streams
            }
            released_surface_holders = dict(room.surface_bindings)
            released_surfaces = sorted(released_surface_holders.keys())
            removed_occupants = sorted(set(room.occupants.keys()) | set(room.streams.keys()))
            prev_toast = room.toast_user_id
            max_occ = room.max_occupants
            cleared_booths: list[dict[str, Any]] = []
            for booth in sorted(room.booths.values(), key=lambda b: b.booth_id):
                if booth.occupants:
                    booth.occupants.clear()
                    booth.epoch += 1
                    booth.envelopes.clear()
                    cleared_booths.append(booth.to_event_dict(ckey, "leave", ""))

            tables_updated: list[dict[str, Any]] = []
            for table in sorted(room.tables.values(), key=lambda t: t.table_id):
                if table.open:
                    table.close_and_purge()
                    tables_updated.append(table.to_summary_dict())

            now_ms = _now_ms()
            bard_updated: dict[str, Any] | None = None
            if (
                room.bard.enabled
                or room.bard.controller_user_id is not None
                or room.bard.queue
                or room.bard.playing
            ):
                room.bard = BardModeState(updated_at_ms=now_ms)
                bard_updated = room.bard.to_dict()

            cowatch_updated: dict[str, Any] | None = None
            if (
                room.cowatch.active
                or room.cowatch.presenter_user_id is not None
                or room.cowatch.pending_handoff_to_user_id is not None
            ):
                room.cowatch = CoWatchState(updated_at_ms=now_ms)
                cowatch_updated = room.cowatch.to_dict()

            room.occupants.clear()
            room.reservations.clear()
            room.reservation_domains.clear()
            room.reservation_names.clear()
            room.seats.clear()
            room.streams.clear()
            room.surface_bindings.clear()
            room.pending_pruned_streams.clear()
            self._record_booth_epoch_floors(ckey, room)
            room.booths.clear()
            room.pending_booth_exits.clear()
            self._record_table_epoch_floors(ckey, room)
            room.tables.clear()
            room.pending_table_updates.clear()
            for pid, party in room.parties.items():
                if party.party_epoch > self._party_epoch_floors.get((ckey, pid), 0):
                    self._party_epoch_floors[(ckey, pid)] = party.party_epoch
            room.parties.clear()
            if room.visit_epoch > self._visit_epoch_floors.get(ckey, 0):
                self._visit_epoch_floors[ckey] = room.visit_epoch
            room.visit_envelopes.clear()
            room.pending_postures.clear()
            room.toast_user_id = None
            room.toast_expires_at = None

            self._prune_expired_exclusions(room, self._clock())
            if not room.kick_exclusions:
                self._rooms.pop(ckey, None)
                self._locks.pop(ckey, None)

            return RoomFinishedResult(
                released_seat_ids=released_seats,
                released_toast=prev_toast is not None,
                previous_toast_user_id=prev_toast,
                max_occupants=max_occ,
                stopped_stream_user_ids=stopped_streams,
                released_surface_ids=released_surfaces,
                stopped_stream_releases=stopped_stream_releases,
                released_surface_holders=released_surface_holders,
                removed_occupant_ids=removed_occupants,
                cleared_booths=cleared_booths,
                bard_updated=bard_updated,
                cowatch_updated=cowatch_updated,
                tables_updated=tables_updated,
            )

        return await self._run_channel_op(ckey, _op, delete_if_empty=True)

    async def prune_idle_rooms(self) -> int:
        """Remove empty rooms (no occupants, reservations, streams, or active exclusions)."""
        pruned_count = 0
        if self._backend is not None:
            keys = await self._list_backend_channel_keys()
            for ckey in keys:

                def _prune_one(ck: str = ckey) -> bool:
                    room = self._rooms.get(ck)
                    if room is None:
                        return False
                    now = self._clock()
                    self._prune_expired_reservations(room, now)
                    self._prune_stale_streams(room)
                    self._prune_expired_exclusions(room, now)
                    if (
                        not room.occupants
                        and not room.reservations
                        and not room.streams
                        and not room.kick_exclusions
                    ):
                        room.seats.clear()
                        room.surface_bindings.clear()
                        room.pending_pruned_streams.clear()
                        self._record_booth_epoch_floors(ck, room)
                        room.booths.clear()
                        room.pending_booth_exits.clear()
                        for table in room.tables.values():
                            table.close_and_purge()
                        self._record_table_epoch_floors(ck, room)
                        room.tables.clear()
                        room.pending_table_updates.clear()
                        room.pending_postures.clear()
                        room.toast_user_id = None
                        room.toast_expires_at = None
                        room.bard = BardModeState()
                        room.cowatch = CoWatchState()
                        room.parties.clear()
                        room.visit_envelopes.clear()
                        self._cap_party_epoch_floors(ck)
                        self._rooms.pop(ck, None)
                        return True
                    return False

                if await self._run_channel_op(ckey, _prune_one, delete_if_empty=True):
                    pruned_count += 1
            return pruned_count

        for ckey in list(self._rooms.keys()):
            lock = self._locks.get(ckey)
            if lock is None:
                continue
            async with lock:
                room = self._rooms.get(ckey)
                if room is None:
                    if self._locks.get(ckey) is lock:
                        self._locks.pop(ckey, None)
                    continue
                now = self._clock()
                self._prune_expired_reservations(room, now)
                self._prune_stale_streams(room)
                self._prune_expired_exclusions(room, now)
                if (
                    not room.occupants
                    and not room.reservations
                    and not room.streams
                    and not room.kick_exclusions
                ):
                    room.seats.clear()
                    room.surface_bindings.clear()
                    room.pending_pruned_streams.clear()
                    self._record_booth_epoch_floors(ckey, room)
                    room.booths.clear()
                    room.pending_booth_exits.clear()
                    for table in room.tables.values():
                        table.close_and_purge()
                    self._record_table_epoch_floors(ckey, room)
                    room.tables.clear()
                    room.pending_table_updates.clear()
                    room.pending_postures.clear()
                    room.toast_user_id = None
                    room.toast_expires_at = None
                    room.bard = BardModeState()
                    room.cowatch = CoWatchState()
                    room.parties.clear()
                    room.visit_envelopes.clear()
                    self._cap_party_epoch_floors(ckey)
                    self._rooms.pop(ckey, None)
                    if self._locks.get(ckey) is lock:
                        self._locks.pop(ckey, None)
                    pruned_count += 1
        return pruned_count

    async def claim_seat(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        seat_id: str,
        valid_seats: frozenset[str] | set[str],
    ) -> SeatClaimResult:
        """Atomically claim ``seat_id`` for ``user_id``; moves off previous seat if held."""
        if seat_id not in valid_seats:
            raise ValueError(f"Unknown seat_id '{seat_id}'")

        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)
            current_holder = room.seats.get(seat_id)
            if current_holder is not None and current_holder != ukey:
                raise SeatConflictError(seat_id, current_holder)

            previous_seat_id: str | None = None
            for existing_seat, holder in list(room.seats.items()):
                if holder == ukey and existing_seat != seat_id:
                    del room.seats[existing_seat]
                    previous_seat_id = existing_seat

            room.seats[seat_id] = ukey
            occupant = room.occupants.get(ukey)
            if occupant is not None:
                occupant.seat_id = seat_id

            return SeatClaimResult(
                seat_id=seat_id,
                user_id=ukey,
                previous_seat_id=previous_seat_id,
            )

        return await self._run_channel_op(ckey, _op)

    async def release_seat(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        seat_id: str | None = None,
    ) -> str | None:
        """Release ``user_id``'s held seat (optionally restricted to ``seat_id``)."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return None

            released: str | None = None
            if seat_id is not None:
                if room.seats.get(seat_id) == ukey:
                    del room.seats[seat_id]
                    released = seat_id
            else:
                for existing_seat, holder in list(room.seats.items()):
                    if holder == ukey:
                        del room.seats[existing_seat]
                        released = existing_seat
                        break

            if released is not None:
                occupant = room.occupants.get(ukey)
                if occupant is not None and occupant.seat_id == released:
                    occupant.seat_id = ""
            return released

        return await self._run_channel_op(ckey, _op)

    async def set_toast(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        active: bool,
        *,
        expires_at: datetime | None = None,
    ) -> ToastUpdateResult:
        """Set or clear the authoritative Toast/Announce speaker for a channel."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._room_for(ckey)
            prev_user = room.toast_user_id

            if active:
                if prev_user is not None and prev_user != ukey:
                    prev_occ = room.occupants.get(prev_user)
                    if prev_occ is not None:
                        prev_occ.toast_active = False
                room.toast_user_id = ukey
                room.toast_expires_at = expires_at
                curr_occ = room.occupants.get(ukey)
                if curr_occ is not None:
                    curr_occ.toast_active = True
                return ToastUpdateResult(
                    active=True,
                    actor_id=ukey,
                    previous_toast_user_id=prev_user,
                    expires_at=expires_at,
                )

            # Deactivating Toast clears active room toast state.
            if prev_user is not None:
                prev_occ = room.occupants.get(prev_user)
                if prev_occ is not None:
                    prev_occ.toast_active = False
            room.toast_user_id = None
            room.toast_expires_at = None
            return ToastUpdateResult(
                active=False,
                actor_id=ukey,
                previous_toast_user_id=prev_user,
                expires_at=None,
            )

        return await self._run_channel_op(ckey, _op)

    async def set_muted(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        muted: bool,
    ) -> None:
        """Update cached muted flag for an active participant."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return
            occupant = room.occupants.get(ukey)
            if occupant is not None:
                occupant.muted = muted

        return await self._run_channel_op(ckey, _op)

    async def enter_booth(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        booth_id: str,
    ) -> BoothTransitionResult:
        """Move ``user_id`` into crypto-isolated ``booth_id`` (idempotent if already inside)."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        bid = booth_id.strip()
        if not bid:
            raise ValueError("booth_id must be non-empty")
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)

            current_booth = room.booths.get(bid)
            if current_booth is not None and ukey in current_booth.occupants:
                return BoothTransitionResult(
                    exited_booth=None,
                    entered_booth=None,
                    actor_user_id=ukey,
                )

            exited_booth = self._remove_user_from_booth(ckey, room, ukey)

            booth = room.booths.get(bid)
            if booth is None:
                floor_epoch = self._booth_epoch_floors.get((ckey, bid), 0)
                booth = BoothState(booth_id=bid, epoch=floor_epoch)
                room.booths[bid] = booth
            booth.occupants.add(ukey)
            booth.epoch += 1
            booth.envelopes.clear()
            occ = room.occupants.get(ukey)
            if occ is not None:
                occ.booth_id = bid

            entered_booth = booth.to_event_dict(ckey, "enter", ukey)
            return BoothTransitionResult(
                exited_booth=exited_booth,
                entered_booth=entered_booth,
                actor_user_id=ukey,
            )

        return await self._run_channel_op(ckey, _op)

    async def leave_booth(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> BoothTransitionResult:
        """Remove ``user_id`` from their current booth, bumping epoch and purging envelopes."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return BoothTransitionResult(
                    exited_booth=None,
                    entered_booth=None,
                    actor_user_id=ukey,
                )
            self._prune_expired_reservations(room, self._clock())
            exited = self._remove_user_from_booth(ckey, room, ukey)
            return BoothTransitionResult(
                exited_booth=exited,
                entered_booth=None,
                actor_user_id=ukey,
            )

        return await self._run_channel_op(ckey, _op)

    async def get_booth_summary(
        self,
        channel_id: str | UUID,
        booth_id: str,
    ) -> dict[str, Any] | None:
        """Return the current booth summary dict, or ``None`` if booth has no state."""
        ckey = _norm_id(channel_id)
        bid = booth_id.strip()
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return None
            self._prune_expired_reservations(room, self._clock())
            booth = room.booths.get(bid)
            if booth is None:
                return None
            return booth.to_summary_dict()

        return await self._run_channel_read(ckey, _op)

    async def is_user_in_booth(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        booth_id: str,
    ) -> bool:
        """Return ``True`` if ``user_id`` is currently inside ``booth_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        bid = booth_id.strip()
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return False
            self._prune_expired_reservations(room, self._clock())
            booth = room.booths.get(bid)
            return booth is not None and ukey in booth.occupants

        return await self._run_channel_read(ckey, _op)

    async def get_booth_epoch(
        self,
        channel_id: str | UUID,
        booth_id: str,
    ) -> int | None:
        """Return current epoch for ``booth_id`` or ``None`` if not yet initialized."""
        ckey = _norm_id(channel_id)
        bid = booth_id.strip()
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return None
            self._prune_expired_reservations(room, self._clock())
            booth = room.booths.get(bid)
            return booth.epoch if booth is not None else None

        return await self._run_channel_read(ckey, _op)

    async def store_booth_envelopes(
        self,
        channel_id: str | UUID,
        booth_id: str,
        booth_epoch: int,
        sender_user_id: str | UUID,
        records: list[BoothKeyEnvelopeRecord],
        recipient_user_ids_by_device: dict[str, str],
    ) -> list[tuple[str, BoothKeyEnvelopeRecord]]:
        """Atomically validate booth membership/epoch and store PQ booth key envelopes."""
        if not records:
            raise ValueError("records must be non-empty")
        if len(records) > MAX_BOOTH_ENVELOPES_PER_BATCH:
            raise ValueError(
                f"Cannot store more than {MAX_BOOTH_ENVELOPES_PER_BATCH} envelopes per batch"
            )
        ckey = _norm_id(channel_id)
        ukey = _norm_id(sender_user_id)
        bid = booth_id.strip()
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise BoothNotInError(ukey, bid)
            self._prune_expired_reservations(room, self._clock())
            booth = room.booths.get(bid)
            if booth is None or ukey not in booth.occupants:
                raise BoothNotInError(ukey, bid)
            if booth.key_leader_user_id != ukey:
                raise NotBoothLeaderError(ukey, bid)
            if booth_epoch != booth.epoch:
                raise BoothEpochMismatchError(booth.epoch, booth_epoch)
            for rec in records:
                rec_dev_key = rec.recipient_device_id.lower()
                owner_uid = recipient_user_ids_by_device.get(rec_dev_key)
                if owner_uid is None or owner_uid.lower() not in booth.occupants:
                    raise RecipientNotInBoothError(rec.recipient_device_id)
                existing = booth.envelopes.get((booth_epoch, rec_dev_key))
                if existing is not None and (
                    existing.kem_ciphertext != rec.kem_ciphertext
                    or existing.wrapped_booth_key != rec.wrapped_booth_key
                    or existing.sender_sig != rec.sender_sig
                    or existing.sender_device_id != rec.sender_device_id
                ):
                    raise BoothEnvelopeConflictError(booth_epoch, rec.recipient_device_id)

            new_keys = sum(
                1
                for rec in records
                if (booth_epoch, rec.recipient_device_id.lower()) not in booth.envelopes
            )
            if len(booth.envelopes) + new_keys > MAX_BOOTH_ENVELOPES_STORED:
                raise ValueError("Booth envelope storage limit exceeded for current epoch")

            deliveries: list[tuple[str, BoothKeyEnvelopeRecord]] = []
            for rec in records:
                rec_dev_key = rec.recipient_device_id.lower()
                existing = booth.envelopes.get((booth_epoch, rec_dev_key))
                if existing is not None:
                    deliveries.append((recipient_user_ids_by_device[rec_dev_key].lower(), existing))
                else:
                    booth.envelopes[(booth_epoch, rec_dev_key)] = rec
                    deliveries.append((recipient_user_ids_by_device[rec_dev_key].lower(), rec))
            return deliveries

        return await self._run_channel_op(ckey, _op)

    async def get_booth_envelopes(
        self,
        channel_id: str | UUID,
        booth_id: str,
        user_id: str | UUID,
        device_id: str | UUID,
        *,
        epoch: int | None = None,
    ) -> list[BoothKeyEnvelopeRecord]:
        """Return booth key envelopes strictly scoped to current booth occupants & epoch."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id)
        bid = booth_id.strip()
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise BoothNotInError(ukey, bid)
            self._prune_expired_reservations(room, self._clock())
            booth = room.booths.get(bid)
            if booth is None or ukey not in booth.occupants:
                raise BoothNotInError(ukey, bid)
            target_epoch = booth.epoch if epoch is None else epoch
            if target_epoch != booth.epoch:
                return []
            rec = booth.envelopes.get((target_epoch, dkey))
            return [rec] if rec is not None else []

        return await self._run_channel_read(ckey, _op)

    async def set_posture(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        posture: str,
    ) -> str:
        """Update graduated presence posture for an active occupant or reservation holder."""
        if posture not in VALID_POSTURES:
            raise ValueError(f"Invalid posture '{posture}'")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)
            occ = room.occupants.get(ukey)
            if occ is not None:
                occ.posture = posture
            else:
                room.pending_postures[ukey] = posture
            return posture

        return await self._run_channel_op(ckey, _op)

    async def start_stream(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        *,
        stream_type: str,
        preset: str,
        max_bitrate_kbps: int,
        has_audio: bool,
        max_concurrent_streams: int,
        surface_id: str | None = None,
        force_surface_override: bool = False,
        require_active_or_reserved: bool = False,
    ) -> StreamStartResult:
        """Atomically start or update a user's stream and optional surface binding."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._room_for(ckey)
            now = self._clock()
            self._prune_expired_reservations(room, now)
            self._prune_stale_streams(room)
            if (
                require_active_or_reserved
                and ukey not in room.occupants
                and ukey not in room.reservations
            ):
                raise NotJoinedError(ukey)

            existing = room.streams.get(ukey)

            if existing is None and len(room.streams) >= max_concurrent_streams:
                raise StreamLimitError(max_concurrent_streams)

            replaced_user_id: str | None = None
            if surface_id is not None:
                current_holder = room.surface_bindings.get(surface_id)
                if current_holder is not None and current_holder != ukey:
                    if not force_surface_override:
                        raise SurfaceConflictError(surface_id, current_holder)
                    replaced_user_id = current_holder

            # Identify any previous surface held by this user.
            previous_surface_id: str | None = None
            for surf_id, holder in room.surface_bindings.items():
                if holder == ukey:
                    previous_surface_id = surf_id
                    break
            if previous_surface_id is None and existing is not None:
                previous_surface_id = existing.surface_id

            released_previous_surface: str | None = None
            bound_surface_id: str | None = None

            if previous_surface_id is not None and previous_surface_id != surface_id:
                if room.surface_bindings.get(previous_surface_id) == ukey:
                    del room.surface_bindings[previous_surface_id]
                released_previous_surface = previous_surface_id

            if surface_id is not None:
                if replaced_user_id is not None:
                    displaced = room.streams.get(replaced_user_id)
                    if displaced is not None and displaced.surface_id == surface_id:
                        displaced.surface_id = None
                already_bound_to_self = room.surface_bindings.get(surface_id) == ukey
                room.surface_bindings[surface_id] = ukey
                if not already_bound_to_self or replaced_user_id is not None:
                    bound_surface_id = surface_id

            slot = StreamSlotState(
                user_id=ukey,
                stream_type=stream_type,
                preset=preset,
                max_bitrate_kbps=max_bitrate_kbps,
                has_audio=has_audio,
                surface_id=surface_id,
                started_at=existing.started_at if existing is not None else datetime.now(UTC),
            )
            room.streams[ukey] = slot

            return StreamStartResult(
                stream=slot,
                previous_surface_id=released_previous_surface,
                bound_surface_id=bound_surface_id,
                replaced_user_id=replaced_user_id,
            )

        return await self._run_channel_op(ckey, _op)

    async def stop_stream(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
    ) -> StreamStopResult:
        """Stop ``user_id``'s active stream and clear any surface binding held by them."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return StreamStopResult(stopped=False, released_surface_id=None)

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)

            stopped = room.streams.pop(ukey, None) is not None
            released_surface_id: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == ukey:
                    del room.surface_bindings[surf_id]
                    released_surface_id = surf_id

            return StreamStopResult(
                stopped=stopped,
                released_surface_id=released_surface_id,
            )

        return await self._run_channel_op(ckey, _op)

    async def bind_surface(
        self,
        channel_id: str | UUID,
        surface_id: str,
        broadcaster_user_id: str | UUID,
        *,
        force_override: bool = False,
    ) -> SurfaceBindResult:
        """Bind an active broadcaster's stream to ``surface_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(broadcaster_user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise StreamNotActiveError(ukey)

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)
            if ukey not in room.streams:
                raise StreamNotActiveError(ukey)

            current_holder = room.surface_bindings.get(surface_id)
            displaced_user_id: str | None = None
            if current_holder is not None and current_holder != ukey:
                if not force_override:
                    raise SurfaceConflictError(surface_id, current_holder)
                displaced_user_id = current_holder

            released_previous_surface: str | None = None
            for surf_id, holder in list(room.surface_bindings.items()):
                if holder == ukey and surf_id != surface_id:
                    del room.surface_bindings[surf_id]
                    released_previous_surface = surf_id

            if displaced_user_id is not None:
                displaced = room.streams.get(displaced_user_id)
                if displaced is not None and displaced.surface_id == surface_id:
                    displaced.surface_id = None

            room.surface_bindings[surface_id] = ukey
            room.streams[ukey].surface_id = surface_id

            return SurfaceBindResult(
                surface_id=surface_id,
                user_id=ukey,
                previous_user_id=displaced_user_id,
                previous_surface_id=released_previous_surface,
            )

        return await self._run_channel_op(ckey, _op)

    async def unbind_surface(
        self,
        channel_id: str | UUID,
        surface_id: str,
        actor_user_id: str | UUID,
        *,
        is_staff: bool = False,
    ) -> SurfaceUnbindResult:
        """Unbind ``surface_id`` (holder or staff only)."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(actor_user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return SurfaceUnbindResult(unbound=False, previous_user_id=None)

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)

            holder = room.surface_bindings.get(surface_id)
            if holder is None:
                return SurfaceUnbindResult(unbound=False, previous_user_id=None)
            if holder != ukey and not is_staff:
                raise PermissionError(f"Not authorized to unbind surface '{surface_id}'")

            del room.surface_bindings[surface_id]
            stream = room.streams.get(holder)
            if stream is not None and stream.surface_id == surface_id:
                stream.surface_id = None

            return SurfaceUnbindResult(unbound=True, previous_user_id=holder)

        return await self._run_channel_op(ckey, _op)

    async def get_media_sync_snapshot(self, channel_id: str | UUID) -> dict[str, Any]:
        """Return current ephemeral ``{bard, cowatch}`` state for ``channel_id``."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return {
                    "bard": BardModeState().to_dict(),
                    "cowatch": CoWatchState().to_dict(),
                    "parties": [],
                    "visit_epoch": self._visit_epoch_floors.get(ckey, 0),
                }
            self._prune_expired_reservations(room, self._clock())
            return {
                "bard": room.bard.to_dict(),
                "cowatch": room.cowatch.to_dict(),
                "parties": [
                    p.to_dict()
                    for p in sorted(room.parties.values(), key=lambda p: (p.created_at, p.party_id))
                ],
                "visit_epoch": max(room.visit_epoch, self._visit_epoch_floors.get(ckey, 0)),
            }

        return await self._run_channel_read(ckey, _op)

    async def bard_enqueue(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        *,
        source_kind: str,
        jukebox_track_id: str | UUID | None = None,
        title_ciphertext: str | None = None,
        duration_ms: int = 0,
    ) -> dict[str, Any]:
        """Append an opaque track reference to the channel's in-memory Bard queue."""
        if source_kind not in VALID_BARD_SOURCE_KINDS:
            raise ValueError(f"Invalid source_kind '{source_kind}'")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)
            if len(room.bard.queue) >= MAX_BARD_QUEUE_ITEMS:
                raise BardQueueFullError(MAX_BARD_QUEUE_ITEMS)
            from uuid import uuid4

            now_ms = _now_ms()
            item = BardQueueItem(
                item_id=str(uuid4()),
                source_kind=source_kind,
                jukebox_track_id=_norm_id(jukebox_track_id) if jukebox_track_id else None,
                title_ciphertext=title_ciphertext,
                duration_ms=max(0, int(duration_ms)),
                queued_by_user_id=ukey,
                queued_at_ms=now_ms,
            )
            room.bard.queue.append(item)
            room.bard.updated_at_ms = now_ms
            return room.bard.to_dict()

        return await self._run_channel_op(ckey, _op)

    async def bard_remove(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        item_id: str | UUID,
        *,
        allow_mod_override: bool = False,
    ) -> dict[str, Any]:
        """Remove an item from the Bard queue (queued-by, controller, or staff)."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        target_item_id = _norm_id(item_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                if allow_mod_override:
                    raise BardItemNotFoundError(target_item_id)
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if (
                not allow_mod_override
                and ukey not in room.occupants
                and ukey not in room.reservations
            ):
                raise NotInRoomError(ukey)

            idx: int | None = None
            for i, entry in enumerate(room.bard.queue):
                if entry.item_id == target_item_id:
                    idx = i
                    break
            if idx is None:
                raise BardItemNotFoundError(target_item_id)

            entry = room.bard.queue[idx]
            if (
                entry.queued_by_user_id != ukey
                and room.bard.controller_user_id != ukey
                and not allow_mod_override
            ):
                raise PermissionError(
                    "Only the item creator, Bard controller, or staff may remove this item"
                )

            room.bard.queue.pop(idx)
            if not room.bard.queue:
                room.bard.current_index = 0
                room.bard.playing = False
                room.bard.position_ms = 0
            elif idx < room.bard.current_index:
                room.bard.current_index -= 1
            elif idx == room.bard.current_index:
                room.bard.position_ms = 0
                if room.bard.current_index >= len(room.bard.queue):
                    room.bard.current_index = len(room.bard.queue) - 1
                    room.bard.playing = False
            room.bard.updated_at_ms = _now_ms()
            return room.bard.to_dict()

        return await self._run_channel_op(ckey, _op)

    async def bard_transport(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        action: str,
        *,
        position_ms: int | None = None,
        queue_index: int | None = None,
        allow_mod_override: bool = False,
    ) -> dict[str, Any]:
        """Apply an authoritative Bard playback/control transition."""
        if action not in VALID_BARD_ACTIONS:
            raise ValueError(f"Invalid Bard transport action '{action}'")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)

            bard = room.bard
            now_ms = _now_ms()

            if action == "claim_aux":
                if (
                    bard.controller_user_id is not None
                    and bard.controller_user_id != ukey
                    and (
                        bard.controller_user_id in room.occupants
                        or bard.controller_user_id in room.reservations
                    )
                    and not allow_mod_override
                ):
                    raise PermissionError(
                        "Only staff may override an active Bard controller"
                    )
                bard.enabled = True
                bard.controller_user_id = ukey
                bard.updated_at_ms = now_ms
                return bard.to_dict()

            if action == "enable":
                bard.enabled = True
                if bard.controller_user_id is None:
                    bard.controller_user_id = ukey
                bard.updated_at_ms = now_ms
                return bard.to_dict()

            if (
                bard.controller_user_id is not None
                and bard.controller_user_id != ukey
                and not allow_mod_override
            ):
                raise PermissionError(
                    "Only the Bard controller or staff may control playback"
                )

            if action == "disable":
                bard.enabled = False
                bard.playing = False
                bard.controller_user_id = None
            elif action == "play":
                bard.enabled = True
                if bard.controller_user_id is None:
                    bard.controller_user_id = ukey
                if queue_index is not None:
                    if not bard.queue:
                        raise ValueError("Cannot select queue_index on an empty queue")
                    if queue_index < 0 or queue_index >= len(bard.queue):
                        raise ValueError("queue_index out of range")
                    bard.current_index = queue_index
                    bard.position_ms = 0
                if position_ms is not None:
                    cur_dur = (
                        bard.queue[bard.current_index].duration_ms
                        if 0 <= bard.current_index < len(bard.queue)
                        else 0
                    )
                    pos = max(0, int(position_ms))
                    bard.position_ms = min(pos, cur_dur) if cur_dur > 0 else pos
                bard.playing = bool(bard.queue)
            elif action == "pause":
                bard.playing = False
                if position_ms is not None:
                    pos = max(0, int(position_ms))
                    if 0 <= bard.current_index < len(bard.queue):
                        cur_dur = bard.queue[bard.current_index].duration_ms
                        if cur_dur > 0:
                            pos = min(pos, cur_dur)
                    bard.position_ms = pos
            elif action == "seek":
                if position_ms is None:
                    raise ValueError("position_ms is required for seek")
                pos = max(0, int(position_ms))
                if 0 <= bard.current_index < len(bard.queue):
                    cur_dur = bard.queue[bard.current_index].duration_ms
                    if cur_dur > 0:
                        pos = min(pos, cur_dur)
                bard.position_ms = pos
            elif action == "next":
                if bard.queue:
                    bard.current_index = (bard.current_index + 1) % len(bard.queue)
                    bard.position_ms = 0
                else:
                    bard.current_index = 0
                    bard.position_ms = 0
                    bard.playing = False
            elif action == "prev":
                if bard.queue:
                    bard.current_index = (bard.current_index - 1) % len(bard.queue)
                    bard.position_ms = 0
                else:
                    bard.current_index = 0
                    bard.position_ms = 0
                    bard.playing = False
            elif action == "clear":
                bard.queue.clear()
                bard.current_index = 0
                bard.position_ms = 0
                bard.playing = False

            bard.updated_at_ms = now_ms
            return bard.to_dict()

        return await self._run_channel_op(ckey, _op)

    async def cowatch_transport(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        action: str,
        *,
        surface_id: str | None = "Screen_main",
        position_ms: int | None = None,
        playback_rate: float | None = None,
        requested_bitrate_kbps: int | None = None,
        server_max_bitrate_kbps: int = DEFAULT_COWATCH_MAX_BITRATE_KBPS,
        allow_mod_override: bool = False,
    ) -> dict[str, Any]:
        """Apply an authoritative Co-Watch session/transport transition."""
        if action not in VALID_COWATCH_ACTIONS:
            raise ValueError(f"Invalid Co-Watch transport action '{action}'")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        server_cap = max(250, int(server_max_bitrate_kbps))
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)

            cw = room.cowatch
            now_ms = _now_ms()

            if action == "start":
                if cw.active and cw.presenter_user_id not in (None, ukey):
                    raise CoWatchConflictError(cw.presenter_user_id or "")
                eff_bitrate = (
                    min(max(250, int(requested_bitrate_kbps)), server_cap)
                    if requested_bitrate_kbps is not None
                    else server_cap
                )
                cw.active = True
                cw.presenter_user_id = ukey
                cw.surface_id = (surface_id or "Screen_main").strip() or "Screen_main"
                cw.playing = False
                cw.position_ms = max(0, int(position_ms)) if position_ms is not None else 0
                cw.playback_rate = float(playback_rate) if playback_rate is not None else 1.0
                cw.max_bitrate_kbps = eff_bitrate
                cw.pending_handoff_to_user_id = None
                cw.updated_at_ms = now_ms
                return cw.to_dict()

            if action == "stop":
                if (
                    cw.active
                    and cw.presenter_user_id not in (None, ukey)
                    and not allow_mod_override
                ):
                    raise PermissionError("Only the active presenter or staff can stop Co-Watch")
                room.cowatch = CoWatchState(max_bitrate_kbps=server_cap, updated_at_ms=now_ms)
                return room.cowatch.to_dict()

            if not cw.active:
                raise CoWatchNotActiveError("Co-Watch is not active")
            if cw.presenter_user_id != ukey:
                raise PermissionError("Only the active presenter can control Co-Watch playback")

            if position_ms is not None:
                cw.position_ms = max(0, int(position_ms))
            if playback_rate is not None:
                cw.playback_rate = float(playback_rate)
            if requested_bitrate_kbps is not None:
                cw.max_bitrate_kbps = min(max(250, int(requested_bitrate_kbps)), server_cap)
            else:
                cw.max_bitrate_kbps = min(cw.max_bitrate_kbps, server_cap)

            if action == "play":
                cw.playing = True
            elif action == "pause":
                cw.playing = False

            cw.updated_at_ms = now_ms
            return cw.to_dict()

        return await self._run_channel_op(ckey, _op)

    async def cowatch_handoff(
        self,
        channel_id: str | UUID,
        user_id: str | UUID,
        action: str,
        *,
        target_user_id: str | UUID | None = None,
        server_max_bitrate_kbps: int = DEFAULT_COWATCH_MAX_BITRATE_KBPS,
        allow_mod_override: bool = False,
    ) -> dict[str, Any]:
        """Execute a Co-Watch 'Pass the Remote' handoff transition."""
        if action not in VALID_COWATCH_HANDOFF_ACTIONS:
            raise ValueError(f"Invalid Co-Watch handoff action '{action}'")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        server_cap = max(250, int(server_max_bitrate_kbps))
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)

            cw = room.cowatch
            if not cw.active:
                raise CoWatchNotActiveError("Co-Watch is not active")

            now_ms = _now_ms()
            if action == "offer":
                if cw.presenter_user_id != ukey and not allow_mod_override:
                    raise PermissionError("Only the active presenter or staff can offer handoff")
                if target_user_id is None:
                    raise ValueError("target_user_id is required for offer")
                tkey = _norm_id(target_user_id)
                if tkey == cw.presenter_user_id:
                    raise ValueError("Target user is already the active presenter")
                if tkey not in room.occupants and tkey not in room.reservations:
                    raise NotInRoomError(tkey)
                cw.pending_handoff_to_user_id = tkey
                cw.updated_at_ms = now_ms
                return cw.to_dict()

            if action == "accept":
                if cw.pending_handoff_to_user_id != ukey:
                    raise PermissionError("No pending Co-Watch handoff offer for caller")
                cw.presenter_user_id = ukey
                cw.pending_handoff_to_user_id = None
                cw.playing = False
                cw.max_bitrate_kbps = min(cw.max_bitrate_kbps, server_cap)
                cw.updated_at_ms = now_ms
                return cw.to_dict()

            if action == "decline":
                if cw.pending_handoff_to_user_id != ukey and not allow_mod_override:
                    raise PermissionError("No pending Co-Watch handoff offer for caller")
                cw.pending_handoff_to_user_id = None
                cw.updated_at_ms = now_ms
                return cw.to_dict()

            # action == "cancel"
            if cw.presenter_user_id != ukey and not allow_mod_override:
                raise PermissionError("Only the active presenter or staff can cancel handoff")
            cw.pending_handoff_to_user_id = None
            cw.updated_at_ms = now_ms
            return cw.to_dict()

        return await self._run_channel_op(ckey, _op)

    async def list_tables(self, channel_id: str | UUID) -> list[dict[str, Any]]:
        """Return summaries of all open ephemeral tabletop sessions in ``channel_id``."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return []
            self._prune_expired_reservations(room, self._clock())
            return [
                table.to_summary_dict()
                for table in sorted(room.tables.values(), key=lambda t: t.table_id)
                if table.open
            ]

        return await self._run_channel_read(ckey, _op)

    async def get_table_summary(
        self,
        channel_id: str | UUID,
        table_id: str,
    ) -> dict[str, Any] | None:
        """Return the summary dict for ``table_id``, or ``None`` if no state exists."""
        ckey = _norm_id(channel_id)
        tid = table_id
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return None
            self._prune_expired_reservations(room, self._clock())
            table = room.tables.get(tid)
            if table is None:
                return None
            return table.to_summary_dict()

        return await self._run_channel_read(ckey, _op)

    async def open_table(
        self,
        channel_id: str | UUID,
        table_id: str,
        user_id: str | UUID,
        *,
        cartridge_id: str,
        cartridge_sha384: str,
        max_seats: int,
    ) -> dict[str, Any]:
        """Open a new ephemeral tabletop session at ``table_id`` with a monotonic epoch."""
        if isinstance(max_seats, bool) or not isinstance(max_seats, int) or not (
            1 <= max_seats <= MAX_TABLE_SEATS
        ):
            raise ValueError(f"max_seats must be in [1, {MAX_TABLE_SEATS}]")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)
            existing = room.tables.get(table_id)
            if existing is not None and existing.open:
                raise TableAlreadyOpenError(table_id)
            floor_key = (ckey, table_id)
            base_epoch = max(
                existing.table_epoch if existing is not None else 0,
                self._table_epoch_floors.get(floor_key, 0),
            )
            next_epoch = base_epoch + 1
            self._table_epoch_floors[floor_key] = next_epoch
            table = TableSessionState(
                table_id=table_id,
                table_epoch=next_epoch,
                cartridge_id=cartridge_id,
                cartridge_sha384=cartridge_sha384.lower(),
                max_seats=max_seats,
                host_user_id=ukey,
                seats={0: ukey},
                seq=-1,
                open=True,
            )
            room.tables[table_id] = table
            return table.to_summary_dict()

        return await self._run_channel_op(ckey, _op)

    async def seat_table(
        self,
        channel_id: str | UUID,
        table_id: str,
        user_id: str | UUID,
        action: str,
        *,
        seat_index: int | None = None,
    ) -> dict[str, Any]:
        """Join or leave a seat at an open tabletop session."""
        if action not in VALID_TABLE_SEAT_ACTIONS:
            raise ValueError(f"Invalid table seat action '{action}'")
        if seat_index is not None and (
            isinstance(seat_index, bool)
            or not isinstance(seat_index, int)
            or not (0 <= seat_index < MAX_TABLE_SEATS)
        ):
            raise ValueError(f"seat_index must be in [0, {MAX_TABLE_SEATS - 1}]")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise NotInRoomError(ukey)
            self._prune_expired_reservations(room, self._clock())
            if ukey not in room.occupants and ukey not in room.reservations:
                raise NotInRoomError(ukey)
            table = room.tables.get(table_id)
            if table is None or not table.open:
                raise TableNotOpenError(table_id)

            if action == "join":
                current_seat = table.seat_index_of(ukey)
                if seat_index is not None:
                    if seat_index >= table.max_seats:
                        raise ValueError(
                            f"seat_index must be < max_seats ({table.max_seats})"
                        )
                    target_idx = seat_index
                elif current_seat is not None:
                    return table.to_summary_dict()
                else:
                    free_seats = [
                        idx for idx in range(table.max_seats) if idx not in table.seats
                    ]
                    if not free_seats:
                        raise TableFullError(table_id, table.max_seats)
                    target_idx = free_seats[0]

                holder = table.seats.get(target_idx)
                if holder is not None and holder != ukey:
                    raise TableSeatConflictError(table_id, target_idx, holder)
                if current_seat is not None and current_seat != target_idx:
                    del table.seats[current_seat]
                table.seats[target_idx] = ukey
                if table.host_user_id is None:
                    table.host_user_id = ukey
                return table.to_summary_dict()

            # action == "leave"
            removed = False
            if seat_index is not None:
                if table.seats.get(seat_index) == ukey:
                    del table.seats[seat_index]
                    removed = True
            else:
                for idx, holder in list(table.seats.items()):
                    if holder == ukey:
                        del table.seats[idx]
                        removed = True
            if removed:
                if not table.seats:
                    table.close_and_purge()
                    floor_key = (ckey, table.table_id)
                    if table.table_epoch > self._table_epoch_floors.get(floor_key, 0):
                        self._table_epoch_floors[floor_key] = table.table_epoch
                else:
                    self._bump_table_epoch_and_purge_slices(ckey, table)
                    if table.host_user_id == ukey:
                        table.host_user_id = table.seats[min(table.seats.keys())]
            return table.to_summary_dict()

        return await self._run_channel_op(ckey, _op)

    async def close_table(
        self,
        channel_id: str | UUID,
        table_id: str,
        actor_user_id: str | UUID,
        *,
        is_staff: bool = False,
    ) -> dict[str, Any]:
        """Close an open tabletop session and purge its RAM envelopes and slices."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(actor_user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise TableNotOpenError(table_id)
            self._prune_expired_reservations(room, self._clock())
            table = room.tables.get(table_id)
            if table is None or not table.open:
                raise TableNotOpenError(table_id)
            if (
                not is_staff
                and table.host_user_id != ukey
                and ukey not in table.seats.values()
            ):
                raise PermissionError(
                    "Only the table host, a seated member, or staff may close this table"
                )
            table.close_and_purge()
            floor_key = (ckey, table.table_id)
            if table.table_epoch > self._table_epoch_floors.get(floor_key, 0):
                self._table_epoch_floors[floor_key] = table.table_epoch
            return table.to_summary_dict()

        return await self._run_channel_op(ckey, _op)

    async def store_table_envelope(
        self,
        channel_id: str | UUID,
        table_id: str,
        table_epoch: int,
        seq: int,
        envelope_kind: str,
        sender_user_id: str | UUID,
        record: TableEnvelopeRecord,
    ) -> dict[str, Any]:
        """Validate seating, epoch, and monotonic seq, then store latest table envelope in RAM."""
        if envelope_kind not in VALID_TABLE_ENVELOPE_KINDS:
            raise ValueError(f"Invalid envelope_kind '{envelope_kind}'")
        if len(record.ciphertext) > MAX_TABLE_ENVELOPE_BYTES:
            raise ValueError(f"ciphertext exceeds {MAX_TABLE_ENVELOPE_BYTES} bytes")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(sender_user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise TableNotOpenError(table_id)
            self._prune_expired_reservations(room, self._clock())
            table = room.tables.get(table_id)
            if table is None or not table.open:
                raise TableNotOpenError(table_id)
            if table.seat_index_of(ukey) is None:
                raise TableNotSeatedError(ukey, table_id)
            if table_epoch != table.table_epoch:
                raise TableEpochMismatchError(table.table_epoch, table_epoch)
            if seq <= table.seq:
                raise TableSeqConflictError(table.seq, seq)
            table.seq = seq
            table.latest_envelope = record
            return table.to_summary_dict()

        return await self._run_channel_op(ckey, _op)

    async def store_table_slices(
        self,
        channel_id: str | UUID,
        table_id: str,
        table_epoch: int,
        seat_index: int,
        sender_user_id: str | UUID,
        records: list[TableSliceRecord],
    ) -> list[TableSliceRecord]:
        """Validate seat holder, epoch, and store private seat slices strictly in RAM."""
        if not records:
            raise ValueError("records must be non-empty")
        ckey = _norm_id(channel_id)
        ukey = _norm_id(sender_user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise TableNotOpenError(table_id)
            self._prune_expired_reservations(room, self._clock())
            table = room.tables.get(table_id)
            if table is None or not table.open:
                raise TableNotOpenError(table_id)
            if table.seat_index_of(ukey) is None:
                raise TableNotSeatedError(ukey, table_id)
            if table_epoch != table.table_epoch:
                raise TableEpochMismatchError(table.table_epoch, table_epoch)
            seat_holder = table.seats.get(seat_index)
            if seat_holder is None:
                raise TableRecipientNotSeatedError("", seat_index)
            for rec in records:
                if len(rec.wrapped_slice) > MAX_TABLE_WRAPPED_SLICE_BYTES:
                    raise ValueError(
                        f"wrapped_slice exceeds {MAX_TABLE_WRAPPED_SLICE_BYTES} bytes"
                    )
                if rec.recipient_user_id.lower() != seat_holder:
                    raise TableRecipientNotSeatedError(rec.recipient_user_id, seat_index)
                rec_key = (table_epoch, seat_index, rec.recipient_device_id.lower())
                existing = table.slices.get(rec_key)
                if existing is not None and (
                    existing.kem_ciphertext != rec.kem_ciphertext
                    or existing.wrapped_slice != rec.wrapped_slice
                    or existing.sender_sig != rec.sender_sig
                    or existing.sender_device_id != rec.sender_device_id
                ):
                    raise TableSliceConflictError(
                        table_epoch, seat_index, rec.recipient_device_id
                    )

            new_count = sum(
                1
                for rec in records
                if (table_epoch, seat_index, rec.recipient_device_id.lower())
                not in table.slices
            )
            if len(table.slices) + new_count > MAX_TABLE_SLICES_STORED:
                raise ValueError("Table slice storage limit exceeded for current epoch")

            stored: list[TableSliceRecord] = []
            for rec in records:
                rec_key = (table_epoch, seat_index, rec.recipient_device_id.lower())
                existing = table.slices.get(rec_key)
                if existing is not None:
                    stored.append(existing)
                else:
                    table.slices[rec_key] = rec
                    stored.append(rec)
            return stored

        return await self._run_channel_op(ckey, _op)

    async def get_table_slices(
        self,
        channel_id: str | UUID,
        table_id: str,
        user_id: str | UUID,
        device_id: str | UUID,
        *,
        epoch: int | None = None,
    ) -> list[TableSliceRecord]:
        """Return private slices strictly scoped to ``(caller_device_id, caller_seat_index)``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise TableNotSeatedError(ukey, table_id)
            self._prune_expired_reservations(room, self._clock())
            table = room.tables.get(table_id)
            if table is None or not table.open:
                raise TableNotSeatedError(ukey, table_id)
            caller_seat = table.seat_index_of(ukey)
            if caller_seat is None:
                raise TableNotSeatedError(ukey, table_id)
            target_epoch = table.table_epoch if epoch is None else epoch
            if target_epoch != table.table_epoch:
                return []
            rec = table.slices.get((target_epoch, caller_seat, dkey))
            return [rec] if rec is not None else []

        return await self._run_channel_read(ckey, _op)

    # ------------------------------------------------------------------
    # Phase 14 Wave 14.1: Ephemeral Party Travel, Squad Whisper & CEK_visit
    # ------------------------------------------------------------------

    def _remove_user_from_parties_unlocked(
        self,
        channel_key: str,
        room: _ChannelRoom,
        user_key: str,
    ) -> list[dict[str, Any]]:
        updated: list[dict[str, Any]] = []
        for pid, party in list(room.parties.items()):
            if user_key not in party.member_ids:
                continue
            party.member_ids.discard(user_key)
            party.party_epoch += 1
            party.whisper_envelopes.clear()
            if party.party_epoch > self._party_epoch_floors.get((channel_key, pid), 0):
                self._party_epoch_floors[(channel_key, pid)] = party.party_epoch
            if not party.member_ids:
                del room.parties[pid]
                summary = party.to_dict()
                summary["disbanded"] = True
                updated.append(summary)
            else:
                if party.leader_user_id == user_key:
                    party.leader_user_id = min(party.member_ids)
                updated.append(party.to_dict())
        return updated

    async def gather_party(
        self,
        channel_id: str | UUID,
        leader_user_id: str | UUID,
        *,
        target_domain: str = "",
        target_channel_id: str | UUID | None = None,
        party_id: str | UUID | None = None,
    ) -> PartyState:
        """Create a new ephemeral party in ``channel_id`` led by ``leader_user_id``."""
        ckey = _norm_id(channel_id)
        ukey = _norm_id(leader_user_id)
        pid = _norm_id(party_id) if party_id is not None else str(uuid4())
        t_ch = _norm_id(target_channel_id) if target_channel_id is not None else None
        def _op() -> Any:
            room = self._room_for(ckey)
            self._prune_expired_reservations(room, self._clock())
            self._remove_user_from_parties_unlocked(ckey, room, ukey)
            floor = self._party_epoch_floors.get((ckey, pid), 0)
            party = PartyState(
                party_id=pid,
                channel_id=ckey,
                leader_user_id=ukey,
                member_ids={ukey},
                target_domain=target_domain.strip().lower(),
                target_channel_id=t_ch,
                party_epoch=max(1, floor + 1),
            )
            self._party_epoch_floors[(ckey, pid)] = party.party_epoch
            room.parties[pid] = party
            return party

        return await self._run_channel_op(ckey, _op)

    async def join_party(
        self,
        channel_id: str | UUID,
        party_id: str | UUID,
        user_id: str | UUID,
        *,
        max_size: int = MAX_PARTY_SIZE,
    ) -> PartyState:
        """Add ``user_id`` to an existing party (max 6 members; bumps ``party_epoch``)."""
        ckey = _norm_id(channel_id)
        pid = _norm_id(party_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise KeyError("party_not_found")
            self._prune_expired_reservations(room, self._clock())
            party = room.parties.get(pid)
            if party is None:
                raise KeyError("party_not_found")
            if ukey in party.member_ids:
                return party
            if len(party.member_ids) >= max_size:
                raise ValueError(f"party_full ({max_size}/{max_size})")
            self._remove_user_from_parties_unlocked(ckey, room, ukey)
            party.member_ids.add(ukey)
            party.party_epoch += 1
            party.whisper_envelopes.clear()
            self._party_epoch_floors[(ckey, pid)] = party.party_epoch
            return party

        return await self._run_channel_op(ckey, _op)

    async def leave_party(
        self,
        channel_id: str | UUID,
        party_id: str | UUID,
        user_id: str | UUID,
        *,
        require_exists: bool = False,
    ) -> PartyState | None:
        """Remove ``user_id`` from ``party_id``; disband if empty and bump ``party_epoch``."""
        ckey = _norm_id(channel_id)
        pid = _norm_id(party_id)
        ukey = _norm_id(user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                if require_exists:
                    raise KeyError("party_not_found")
                return None
            party = room.parties.get(pid)
            if party is None:
                if require_exists:
                    raise KeyError("party_not_found")
                return None
            if ukey not in party.member_ids:
                return party
            party.member_ids.discard(ukey)
            party.party_epoch += 1
            party.whisper_envelopes.clear()
            self._party_epoch_floors[(ckey, pid)] = party.party_epoch
            if not party.member_ids:
                del room.parties[pid]
                return None
            if party.leader_user_id == ukey:
                party.leader_user_id = min(party.member_ids)
            return party

        return await self._run_channel_op(ckey, _op)

    async def set_party_target(
        self,
        channel_id: str | UUID,
        party_id: str | UUID,
        target_domain: str,
        target_channel_id: str | UUID | None,
    ) -> PartyState | None:
        """Update a party's destination domain/channel under the channel lock."""
        ckey = _norm_id(channel_id)
        pid = _norm_id(party_id)
        t_ch = _norm_id(target_channel_id) if target_channel_id is not None else None
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return None
            party = room.parties.get(pid)
            if party is None:
                return None
            party.target_domain = target_domain.strip().lower()
            party.target_channel_id = t_ch
            return party

        return await self._run_channel_op(ckey, _op)

    async def get_party(
        self,
        channel_id: str | UUID,
        party_id: str | UUID,
    ) -> PartyState | None:
        ckey = _norm_id(channel_id)
        pid = _norm_id(party_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return None
            self._prune_expired_reservations(room, self._clock())
            return room.parties.get(pid)

        return await self._run_channel_read(ckey, _op)

    async def list_parties(self, channel_id: str | UUID) -> list[dict[str, Any]]:
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return []
            self._prune_expired_reservations(room, self._clock())
            return [
                p.to_dict()
                for p in sorted(room.parties.values(), key=lambda p: (p.created_at, p.party_id))
            ]

        return await self._run_channel_read(ckey, _op)

    async def reserve_party_slots(
        self,
        channel_id: str | UUID,
        member_user_ids: list[str | UUID] | set[str | UUID],
        max_occupants: int,
        *,
        max_concurrent_guests: int | None = None,
        current_guest_count: int = 0,
        origin_domain: str | None = None,
        committed_guest_user_ids: set[str] | None = None,
        ttl_s: float = DEFAULT_RESERVATION_TTL_S,
    ) -> list[str]:
        """Atomically reserve join slots for an entire party (ALL-OR-NOTHING).

        Raises ``PartyCapacityError`` if open room seats OR open peer guest slots
        are fewer than the number of new party members needing admission.
        When ``origin_domain`` is supplied, live in-RAM reservations attributed to
        that origin domain are counted alongside committed DB guest grants.
        """
        ckey = _norm_id(channel_id)
        norm_origin = origin_domain.strip().lower() if origin_domain else None
        unique_members = sorted({_norm_id(uid) for uid in member_user_ids})
        if not unique_members:
            raise ValueError("member_user_ids must be non-empty")
        def _op() -> Any:
            room = self._room_for(ckey)
            room.max_occupants = max_occupants
            now = self._clock()
            self._prune_expired_reservations(room, now)
            self._prune_stale_streams(room)

            new_members = [
                uid
                for uid in unique_members
                if uid not in room.occupants and uid not in room.reservations
            ]
            active_reserved = sum(1 for uid in room.reservations if uid not in room.occupants)
            used_seats = len(room.occupants) + active_reserved
            open_seats = max(0, max_occupants - used_seats)
            open_guest_slots: int | None = None
            if max_concurrent_guests is not None:
                committed_norm = (
                    {_norm_id(u) for u in committed_guest_user_ids}
                    if committed_guest_user_ids is not None
                    else set()
                )
                effective_guest_count = int(current_guest_count)
                if norm_origin is not None:
                    # Single-worker cooperative asyncio: scanning rooms with no await is atomic.
                    pending_origin_uids: set[str] = set()
                    for other_room in self._rooms.values():
                        self._prune_expired_reservations(other_room, now)
                        for r_uid, r_dom in other_room.reservation_domains.items():
                            if (
                                r_dom == norm_origin
                                and r_uid in other_room.reservations
                                and r_uid not in other_room.occupants
                                and r_uid not in committed_norm
                            ):
                                pending_origin_uids.add(r_uid)
                    if committed_guest_user_ids is not None:
                        effective_guest_count = len(committed_norm | pending_origin_uids)
                    else:
                        effective_guest_count += len(pending_origin_uids)
                open_guest_slots = max(0, int(max_concurrent_guests) - effective_guest_count)

            if len(new_members) > open_seats or (
                open_guest_slots is not None and len(new_members) > open_guest_slots
            ):
                raise PartyCapacityError(
                    requested=len(new_members),
                    open_seats=open_seats,
                    open_guest_slots=open_guest_slots,
                )

            expires_at = now + ttl_s
            for uid in unique_members:
                if uid not in room.occupants:
                    room.reservations[uid] = expires_at
                    if norm_origin is not None:
                        room.reservation_domains[uid] = norm_origin
            return unique_members

        return await self._run_channel_op(ckey, _op)

    async def store_party_whisper_envelopes(
        self,
        channel_id: str | UUID,
        party_id: str | UUID,
        party_epoch: int,
        sender_user_id: str | UUID,
        records: list[PartyWhisperEnvelopeRecord],
    ) -> list[PartyWhisperEnvelopeRecord]:
        """Store PQ-wrapped ``MEK_party`` whisper envelopes strictly in RAM."""
        if not records:
            raise ValueError("records must be non-empty")
        ckey = _norm_id(channel_id)
        pid = _norm_id(party_id)
        ukey = _norm_id(sender_user_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise KeyError("party_not_found")
            self._prune_expired_reservations(room, self._clock())
            party = room.parties.get(pid)
            if party is None:
                raise KeyError("party_not_found")
            if ukey not in party.member_ids:
                raise PermissionError("not_party_member")
            if party_epoch != party.party_epoch:
                raise ValueError(
                    f"party_epoch_mismatch: current is {party.party_epoch}, got {party_epoch}"
                )
            for rec in records:
                if rec.recipient_user_id.lower() not in party.member_ids:
                    raise PermissionError("recipient_not_in_party")
            new_count = sum(
                1
                for rec in records
                if (party_epoch, rec.recipient_device_id.lower()) not in party.whisper_envelopes
            )
            if len(party.whisper_envelopes) + new_count > MAX_PARTY_WHISPER_ENVELOPES_STORED:
                raise ValueError("Party whisper envelope storage limit exceeded")
            stored: list[PartyWhisperEnvelopeRecord] = []
            for rec in records:
                key = (party_epoch, rec.recipient_device_id.lower())
                party.whisper_envelopes[key] = rec
                stored.append(rec)
            return stored

        return await self._run_channel_op(ckey, _op)

    async def get_party_whisper_envelopes(
        self,
        channel_id: str | UUID,
        party_id: str | UUID,
        user_id: str | UUID,
        device_id: str | UUID,
        *,
        epoch: int | None = None,
    ) -> list[PartyWhisperEnvelopeRecord]:
        """Return ``MEK_party`` envelope scoped strictly to ``(party_member, device_id)``."""
        ckey = _norm_id(channel_id)
        pid = _norm_id(party_id)
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                raise KeyError("party_not_found")
            self._prune_expired_reservations(room, self._clock())
            party = room.parties.get(pid)
            if party is None:
                raise KeyError("party_not_found")
            if ukey not in party.member_ids:
                raise PermissionError("not_party_member")
            target_epoch = party.party_epoch if epoch is None else epoch
            rec = party.whisper_envelopes.get((target_epoch, dkey))
            return [rec] if rec is not None else []

        return await self._run_channel_read(ckey, _op)

    async def advance_visit_epoch(self, channel_id: str | UUID) -> int:
        """Ratchet ephemeral ``CEK_visit`` epoch floor and purge prior visitor envelopes."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._room_for(ckey)
            next_epoch = max(room.visit_epoch, self._visit_epoch_floors.get(ckey, 0)) + 1
            room.visit_epoch = next_epoch
            self._visit_epoch_floors[ckey] = next_epoch
            room.visit_envelopes.clear()
            return next_epoch

        return await self._run_channel_op(ckey, _op)

    async def get_visit_epoch(self, channel_id: str | UUID) -> int:
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            current = room.visit_epoch if room is not None else 0
            return max(current, self._visit_epoch_floors.get(ckey, 0))

        return await self._run_channel_read(ckey, _op)

    async def store_visit_key_envelopes(
        self,
        channel_id: str | UUID,
        visit_epoch: int,
        records: list[VisitKeyEnvelopeRecord],
    ) -> list[VisitKeyEnvelopeRecord]:
        """Store PQ-wrapped ephemeral ``CEK_visit`` envelopes strictly in RAM."""
        if not records:
            raise ValueError("records must be non-empty")
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._room_for(ckey)
            floor = max(room.visit_epoch, self._visit_epoch_floors.get(ckey, 0))
            if visit_epoch < floor:
                raise ValueError(
                    f"visit_epoch_stale: current floor is {floor}, got {visit_epoch}"
                )
            if visit_epoch > floor + 1:
                raise ValueError(
                    f"visit_epoch_jump_rejected: expected {floor} or {floor + 1}, got {visit_epoch}"
                )
            if visit_epoch > floor:
                room.visit_epoch = visit_epoch
                self._visit_epoch_floors[ckey] = visit_epoch
                # Clear superseded visit envelopes so repeated epoch bumps cannot exhaust RAM.
                for stale_k in [k for k in room.visit_envelopes if k[0] < visit_epoch]:
                    room.visit_envelopes.pop(stale_k, None)
            new_count = sum(
                1
                for rec in records
                if (visit_epoch, rec.recipient_device_id.lower()) not in room.visit_envelopes
            )
            if len(room.visit_envelopes) + new_count > MAX_VISIT_KEY_ENVELOPES_STORED:
                raise ValueError("Visit key envelope storage limit exceeded")
            stored: list[VisitKeyEnvelopeRecord] = []
            for rec in records:
                key = (visit_epoch, rec.recipient_device_id.lower())
                room.visit_envelopes[key] = rec
                stored.append(rec)
            return stored

        return await self._run_channel_op(ckey, _op)

    async def get_visit_key_envelopes(
        self,
        channel_id: str | UUID,
        device_id: str | UUID,
        *,
        epoch: int | None = None,
    ) -> list[VisitKeyEnvelopeRecord]:
        """Return ephemeral ``CEK_visit`` envelope strictly scoped to ``device_id``."""
        ckey = _norm_id(channel_id)
        dkey = _norm_id(device_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return []
            target_epoch = room.visit_epoch if epoch is None else epoch
            rec = room.visit_envelopes.get((target_epoch, dkey))
            return [rec] if rec is not None else []

        return await self._run_channel_read(ckey, _op)

    async def snapshot(
        self,
        channel_id: str | UUID,
        max_occupants: int,
        *,
        scene_id: str | None = None,
    ) -> dict[str, Any]:
        """Return a consistent late-joiner room snapshot."""
        ckey = _norm_id(channel_id)
        def _op() -> Any:
            room = self._rooms.get(ckey)
            if room is None:
                return {
                    "channel_id": ckey,
                    "scene_id": scene_id,
                    "occupancy": 0,
                    "max_occupants": max_occupants,
                    "occupants": [],
                    "seats": {},
                    "booths": [],
                    "tables": [],
                    "streams": [],
                    "surface_bindings": {},
                    "toast_user_id": None,
                    "toast": None,
                    "bard": BardModeState().to_dict(),
                    "cowatch": CoWatchState().to_dict(),
                    "parties": [],
                    "visit_epoch": self._visit_epoch_floors.get(ckey, 0),
                }

            self._prune_expired_reservations(room, self._clock())
            self._prune_stale_streams(room)

            if room.toast_user_id is not None and room.toast_expires_at is not None:
                exp = room.toast_expires_at
                if exp.tzinfo is None:
                    exp = exp.replace(tzinfo=UTC)
                if exp <= datetime.now(UTC):
                    expired_occ = room.occupants.get(room.toast_user_id)
                    if expired_occ is not None:
                        expired_occ.toast_active = False
                    room.toast_user_id = None
                    room.toast_expires_at = None

            toast_obj = (
                {
                    "active": True,
                    "actor_id": room.toast_user_id,
                    "expires_at": (
                        room.toast_expires_at.isoformat() if room.toast_expires_at else None
                    ),
                }
                if room.toast_user_id is not None
                else None
            )
            sorted_streams = sorted(
                room.streams.values(),
                key=lambda s: (s.started_at, s.user_id),
            )
            booths = [
                b.to_summary_dict()
                for b in sorted(room.booths.values(), key=lambda b: b.booth_id)
                if b.occupants or b.epoch > 0
            ]
            tables = [
                t.to_summary_dict()
                for t in sorted(room.tables.values(), key=lambda t: t.table_id)
                if t.open
            ]
            return {
                "channel_id": ckey,
                "scene_id": scene_id,
                "occupancy": len(room.occupants),
                "max_occupants": max_occupants,
                "occupants": [occ.to_dict() for occ in room.occupants.values()],
                "seats": dict(room.seats),
                "booths": booths,
                "tables": tables,
                "streams": [s.to_dict() for s in sorted_streams],
                "surface_bindings": dict(room.surface_bindings),
                "toast_user_id": room.toast_user_id,
                "toast": toast_obj,
                "bard": room.bard.to_dict(),
                "cowatch": room.cowatch.to_dict(),
                "parties": [
                    p.to_dict()
                    for p in sorted(room.parties.values(), key=lambda p: (p.created_at, p.party_id))
                ],
                "visit_epoch": max(room.visit_epoch, self._visit_epoch_floors.get(ckey, 0)),
            }

        return await self._run_channel_read(ckey, _op)

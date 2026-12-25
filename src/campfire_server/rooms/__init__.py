"""Authoritative room manifests, state management, and LiveKit integration."""

from campfire_server.rooms.livekit_service import (
    LIVEKIT_TOKEN_TTL_SECONDS,
    LiveKitNotConfiguredError,
    LiveKitService,
    LiveKitServiceProtocol,
    WebhookVerificationError,
    build_room_name,
)
from campfire_server.rooms.manifests import (
    DEFAULT_MANIFESTS_DIR,
    RoomManifest,
    RoomManifestRegistry,
)
from campfire_server.rooms.state import (
    DEFAULT_RESERVATION_TTL_S,
    OccupantState,
    RoomFinishedResult,
    RoomLeaveResult,
    RoomStateManager,
    SeatClaimResult,
    SeatConflictError,
    ToastUpdateResult,
)

__all__ = [
    "DEFAULT_MANIFESTS_DIR",
    "DEFAULT_RESERVATION_TTL_S",
    "LIVEKIT_TOKEN_TTL_SECONDS",
    "LiveKitNotConfiguredError",
    "LiveKitService",
    "LiveKitServiceProtocol",
    "OccupantState",
    "RoomFinishedResult",
    "RoomLeaveResult",
    "RoomManifest",
    "RoomManifestRegistry",
    "RoomStateManager",
    "SeatClaimResult",
    "SeatConflictError",
    "ToastUpdateResult",
    "WebhookVerificationError",
    "build_room_name",
]

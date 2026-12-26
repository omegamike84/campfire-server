"""LiveKit SFU token minting, RPC adapter, and webhook signature verification."""

from __future__ import annotations

import asyncio
import logging
from datetime import timedelta
from typing import Any, Protocol
from uuid import UUID

from livekit import api as livekit_api

from campfire_server.config import Settings

logger = logging.getLogger("campfire_server.rooms.livekit")

LIVEKIT_TOKEN_TTL_SECONDS = 600


class LiveKitNotConfiguredError(RuntimeError):
    """Raised when LiveKit credentials are missing for token minting or webhook verification."""


class WebhookVerificationError(ValueError):
    """Raised when a LiveKit webhook signature or body hash check fails."""


class LiveKitServiceProtocol(Protocol):
    """Injectable protocol for LiveKit operations (used by unit tests)."""

    @property
    def is_rpc_configured(self) -> bool: ...

    def mint_join_token(
        self,
        *,
        channel_id: UUID | str,
        user_id: UUID | str,
        device_id: UUID | str,
        display_name: str,
        ik_fingerprint: str,
        role: str,
        avatar_recipe: str = "",
        seat_id: str = "",
        toast_active: bool = False,
        home_domain: str = "",
        is_guest: bool = False,
        allow_stream_broadcast: bool = False,
        ttl_seconds: int = LIVEKIT_TOKEN_TTL_SECONDS,
    ) -> str: ...

    async def ensure_room_max_participants(
        self, room_name: str, max_participants: int
    ) -> None: ...

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None: ...

    async def remove_participant(self, room_name: str, identity: str) -> None: ...

    async def mute_published_track(
        self,
        room_name: str,
        identity: str,
        track_sid: str | None,
        muted: bool,
    ) -> list[str]: ...

    def verify_webhook(self, body_bytes: bytes, auth_header: str) -> Any: ...


def build_room_name(channel_id: UUID | str) -> str:
    """Return canonical LiveKit room name for a channel UUID."""
    return f"channel:{str(channel_id).lower()}"


class LiveKitService:
    """Production adapter wrapping ``livekit.api.LiveKitAPI`` and ``WebhookReceiver``."""

    def __init__(self, settings: Settings) -> None:
        self._internal_url = (settings.livekit_internal_url or "").strip()
        self._api_key = settings.livekit_api_key.strip()
        self._api_secret = settings.livekit_api_secret.get_secret_value().strip()
        self._client: livekit_api.LiveKitAPI | None = None
        self._client_loop: asyncio.AbstractEventLoop | None = None

    @property
    def is_credentials_configured(self) -> bool:
        return bool(self._api_key and self._api_secret)

    @property
    def is_rpc_configured(self) -> bool:
        return bool(self._internal_url and self._api_key and self._api_secret)

    def _get_client(self) -> livekit_api.LiveKitAPI:
        loop = asyncio.get_running_loop()
        if self._client is None or self._client_loop is not loop or self._client_loop.is_closed():
            self._client = livekit_api.LiveKitAPI(
                url=self._internal_url,
                api_key=self._api_key,
                api_secret=self._api_secret,
            )
            self._client_loop = loop
        return self._client

    async def aclose(self) -> None:
        """Close the persistent ``LiveKitAPI`` client session if open."""
        client = self._client
        client_loop = self._client_loop
        self._client = None
        self._client_loop = None
        if client is not None and (client_loop is None or not client_loop.is_closed()):
            await client.aclose()

    def mint_join_token(
        self,
        *,
        channel_id: UUID | str,
        user_id: UUID | str,
        device_id: UUID | str,
        display_name: str,
        ik_fingerprint: str,
        role: str,
        avatar_recipe: str = "",
        seat_id: str = "",
        toast_active: bool = False,
        home_domain: str = "",
        is_guest: bool = False,
        allow_stream_broadcast: bool = False,
        ttl_seconds: int = LIVEKIT_TOKEN_TTL_SECONDS,
    ) -> str:
        """Mint a 10-minute LiveKit JWT with ``canUpdateOwnMetadata = false``.

        Only compact Participant Attributes are embedded — never multi-KB PQ keys.
        """
        if not self.is_credentials_configured:
            raise LiveKitNotConfiguredError("LiveKit credentials are not configured")

        room_name = build_room_name(channel_id)
        attributes = {
            "user_id": str(user_id).lower(),
            "device_id": str(device_id).lower(),
            "ik_fingerprint": ik_fingerprint.lower(),
            "display_name": display_name,
            "role": role,
            "avatar_recipe": avatar_recipe,
            "seat_id": seat_id,
            "toast_active": "true" if toast_active else "false",
        }
        if home_domain:
            attributes["home_domain"] = home_domain.strip().lower()
        if is_guest:
            attributes["is_guest"] = "true"
        publish_sources: list[str] | None = (
            ["microphone"] if (is_guest and not allow_stream_broadcast) else None
        )
        grants = livekit_api.VideoGrants(
            room_join=True,
            room=room_name,
            can_publish=True,
            can_subscribe=True,
            can_publish_data=True,
            can_publish_sources=publish_sources,
            can_update_own_metadata=False,
        )
        return (
            livekit_api.AccessToken(self._api_key, self._api_secret)
            .with_identity(str(user_id).lower())
            .with_name(display_name)
            .with_ttl(timedelta(seconds=ttl_seconds))
            .with_attributes(attributes)
            .with_grants(grants)
            .to_jwt()
        )

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        """Ensure the LiveKit room exists with ``max_participants`` enforced by the SFU."""
        if not self.is_rpc_configured:
            return
        client = self._get_client()
        await client.room.create_room(
            livekit_api.CreateRoomRequest(
                name=room_name,
                max_participants=max_participants,
            )
        )

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        """Merge server-authoritative attributes onto an active LiveKit participant."""
        if not self.is_rpc_configured:
            return
        client = self._get_client()
        await client.room.update_participant(
            livekit_api.UpdateParticipantRequest(
                room=room_name,
                identity=identity,
                attributes=attributes,
            )
        )

    async def remove_participant(self, room_name: str, identity: str) -> None:
        """Forcefully disconnect ``identity`` from ``room_name`` on LiveKit."""
        if not self.is_rpc_configured:
            return
        client = self._get_client()
        await client.room.remove_participant(
            livekit_api.RoomParticipantIdentity(
                room=room_name,
                identity=identity,
            )
        )

    async def mute_published_track(
        self,
        room_name: str,
        identity: str,
        track_sid: str | None,
        muted: bool,
    ) -> list[str]:
        """Mute/unmute a participant's specified track or all published tracks."""
        if not self.is_rpc_configured:
            return []
        client = self._get_client()
        muted_sids: list[str] = []
        target_sids: list[str]
        if track_sid:
            target_sids = [track_sid]
        else:
            participant = await client.room.get_participant(
                livekit_api.RoomParticipantIdentity(
                    room=room_name,
                    identity=identity,
                )
            )
            target_sids = [
                track.sid for track in participant.tracks if getattr(track, "sid", "")
            ]

        for sid in target_sids:
            await client.room.mute_published_track(
                livekit_api.MuteRoomTrackRequest(
                    room=room_name,
                    identity=identity,
                    track_sid=sid,
                    muted=muted,
                )
            )
            muted_sids.append(sid)
        return muted_sids

    def verify_webhook(self, body_bytes: bytes, auth_header: str) -> Any:
        """Verify LiveKit webhook JWT signature and SHA-256 body hash."""
        if not self.is_credentials_configured:
            raise LiveKitNotConfiguredError("LiveKit credentials are not configured")
        if not auth_header or not auth_header.strip():
            raise WebhookVerificationError("Missing Authorization header")

        token = auth_header.strip()
        if token.lower().startswith("bearer "):
            token = token[7:].strip()
        if not token:
            raise WebhookVerificationError("Empty Authorization bearer token")

        try:
            body_text = body_bytes.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise WebhookVerificationError("Webhook body must be valid UTF-8") from exc

        verifier = livekit_api.TokenVerifier(self._api_key, self._api_secret)
        receiver = livekit_api.WebhookReceiver(verifier)
        try:
            return receiver.receive(body_text, token)
        except Exception as exc:
            raise WebhookVerificationError("Invalid LiveKit webhook signature") from exc

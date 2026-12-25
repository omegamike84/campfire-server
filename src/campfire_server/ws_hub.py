"""Realtime App WebSocket hub for single-worker async broadcasting and presence."""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from fastapi import WebSocket

logger = logging.getLogger("campfire_server.ws_hub")

VALID_PRESENCE_STATES = frozenset({"online", "idle", "dnd"})
MAX_CONNECTIONS_PER_USER = 8
WS_SEND_TIMEOUT_SECONDS = 5.0


class WsConnectionLimitError(Exception):
    """Raised when a user exceeds the maximum concurrent WebSocket connections."""


def _norm_id(value: str | UUID) -> str:
    return str(value).lower()


def _utc_iso() -> str:
    return datetime.now(UTC).isoformat()


def build_event_envelope(event_type: str, payload: dict[str, Any]) -> dict[str, Any]:
    """Build canonical WebSocket envelope ``{type, ts, payload}`` per PROTOCOL.md §8.2."""
    return {
        "type": event_type,
        "ts": _utc_iso(),
        "payload": payload,
    }


@dataclass(eq=False, slots=True)
class WsConnection:
    """One authenticated App WebSocket connection bound to a user and device."""

    websocket: WebSocket
    user_id: str
    device_id: str
    session_jti: str


class AppWsHub:
    """Tracks active WebSocket connections and fans out scoped JSON events."""

    def __init__(
        self,
        *,
        max_connections_per_user: int = MAX_CONNECTIONS_PER_USER,
        send_timeout_seconds: float = WS_SEND_TIMEOUT_SECONDS,
    ) -> None:
        self._connections: dict[str, set[WsConnection]] = {}
        self._presence: dict[str, str] = {}
        self._max_connections_per_user = max_connections_per_user
        self._send_timeout_seconds = send_timeout_seconds

    def connection_count(self, user_id: str | UUID) -> int:
        bucket = self._connections.get(_norm_id(user_id))
        return len(bucket) if bucket is not None else 0

    def register(
        self,
        websocket: WebSocket,
        user_id: str | UUID,
        device_id: str | UUID,
        session_jti: str,
    ) -> tuple[WsConnection, bool]:
        """Register an authenticated socket. Returns ``(connection, became_online)``."""
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id)
        bucket = self._connections.get(ukey)
        if bucket is not None and len(bucket) >= self._max_connections_per_user:
            raise WsConnectionLimitError(
                f"Maximum concurrent WebSocket connections ({self._max_connections_per_user}) "
                "reached for user"
            )
        conn = WsConnection(
            websocket=websocket,
            user_id=ukey,
            device_id=dkey,
            session_jti=session_jti,
        )
        became_online = False
        if bucket is None:
            bucket = set()
            self._connections[ukey] = bucket
            self._presence[ukey] = "online"
            became_online = True
        bucket.add(conn)
        return conn, became_online

    def unregister(self, conn: WsConnection) -> bool:
        """Remove a closed socket. Returns ``True`` if user has no remaining connections."""
        bucket = self._connections.get(conn.user_id)
        if bucket is None:
            return False
        bucket.discard(conn)
        if not bucket:
            del self._connections[conn.user_id]
            self._presence.pop(conn.user_id, None)
            return True
        return False

    def set_presence(self, user_id: str | UUID, status: str) -> bool:
        """Update user presence if valid and connected. Returns ``True`` if changed."""
        if status not in VALID_PRESENCE_STATES:
            return False
        ukey = _norm_id(user_id)
        if ukey not in self._connections:
            return False
        previous = self._presence.get(ukey)
        self._presence[ukey] = status
        return previous != status

    def get_presence(self, user_id: str | UUID) -> str:
        """Return ``online | idle | dnd | offline`` for ``user_id``."""
        return self._presence.get(_norm_id(user_id), "offline")

    def online_user_ids(self) -> list[str]:
        return list(self._connections.keys())

    def _serialize_envelope(self, event_type: str, payload: dict[str, Any]) -> str:
        return json.dumps(build_event_envelope(event_type, payload), separators=(",", ":"))

    async def _send_raw(self, conn: WsConnection, raw_frame: str) -> bool:
        try:
            await asyncio.wait_for(
                conn.websocket.send_text(raw_frame),
                timeout=self._send_timeout_seconds,
            )
            return True
        except Exception:
            logger.debug(
                "pruning stale websocket connection",
                extra={"user_id": conn.user_id, "device_id": conn.device_id},
            )
            self.unregister(conn)
            return False

    async def _fanout(self, targets: list[WsConnection], raw_frame: str) -> int:
        if not targets:
            return 0
        results = await asyncio.gather(
            *(self._send_raw(conn, raw_frame) for conn in targets),
            return_exceptions=True,
        )
        return sum(1 for result in results if result is True)

    async def send_to_user(
        self,
        user_id: str | UUID,
        event_type: str,
        payload: dict[str, Any],
    ) -> int:
        """Send an event envelope concurrently to all active connections for ``user_id``."""
        ukey = _norm_id(user_id)
        bucket = self._connections.get(ukey)
        if not bucket:
            return 0
        raw_frame = self._serialize_envelope(event_type, payload)
        return await self._fanout(list(bucket), raw_frame)

    async def broadcast_all(
        self,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        """Broadcast a pre-serialized event envelope concurrently to all connected users."""
        excluded = _norm_id(exclude_user_id) if exclude_user_id is not None else None
        targets: list[WsConnection] = []
        for ukey, bucket in list(self._connections.items()):
            if excluded is not None and ukey == excluded:
                continue
            targets.extend(bucket)
        if not targets:
            return 0
        raw_frame = self._serialize_envelope(event_type, payload)
        return await self._fanout(targets, raw_frame)

    async def broadcast_channel(
        self,
        channel_id: str | UUID,
        member_user_ids: set[str] | set[UUID] | None,
        event_type: str,
        payload: dict[str, Any],
        *,
        exclude_user_id: str | UUID | None = None,
    ) -> int:
        """Broadcast an event to a channel (all users if public; scoped set if private)."""
        del channel_id  # Reserved for future per-channel subscription filtering.
        excluded = _norm_id(exclude_user_id) if exclude_user_id is not None else None
        if member_user_ids is None:
            return await self.broadcast_all(
                event_type,
                payload,
                exclude_user_id=excluded,
            )

        target_ids = {_norm_id(uid) for uid in member_user_ids}
        if excluded is not None:
            target_ids.discard(excluded)

        targets: list[WsConnection] = []
        for ukey in target_ids:
            bucket = self._connections.get(ukey)
            if bucket:
                targets.extend(bucket)
        if not targets:
            return 0
        raw_frame = self._serialize_envelope(event_type, payload)
        return await self._fanout(targets, raw_frame)

    async def disconnect_user(
        self,
        user_id: str | UUID,
        *,
        code: int = 4403,
        reason: str = "kicked",
    ) -> int:
        """Close all WebSocket connections owned by ``user_id``."""
        ukey = _norm_id(user_id)
        bucket = self._connections.pop(ukey, None)
        self._presence.pop(ukey, None)
        if not bucket:
            return 0
        closed = 0
        for conn in list(bucket):
            try:
                await conn.websocket.close(code=code, reason=reason)
            except Exception as exc:
                logger.debug(
                    "failed closing websocket during disconnect_user",
                    extra={"user_id": ukey, "error": type(exc).__name__},
                )
            closed += 1
        return closed

    async def disconnect_device(
        self,
        user_id: str | UUID,
        device_id: str | UUID,
        *,
        code: int = 4401,
        reason: str = "device_revoked",
    ) -> int:
        """Close all WebSocket connections bound to ``(user_id, device_id)``."""
        ukey = _norm_id(user_id)
        dkey = _norm_id(device_id)
        bucket = self._connections.get(ukey)
        if not bucket:
            return 0
        targets = [conn for conn in list(bucket) if conn.device_id == dkey]
        closed = 0
        for conn in targets:
            self.unregister(conn)
            try:
                await conn.websocket.close(code=code, reason=reason)
            except Exception as exc:
                logger.debug(
                    "failed closing websocket during disconnect_device",
                    extra={"user_id": ukey, "device_id": dkey, "error": type(exc).__name__},
                )
            closed += 1
        return closed

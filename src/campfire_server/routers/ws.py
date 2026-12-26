"""Realtime App WebSocket endpoint with strict first-frame JWT authentication.

SECURITY INVARIANT:
- JWT access tokens are NEVER permitted in WebSocket query strings.
- Clients must send ``{"type": "auth", "token": "<access_jwt>"}`` within 5 seconds.
- Unauthenticated, expired, banned, or revoked connections are closed with ``4401``.
"""

from __future__ import annotations

import asyncio
import json
import logging
from datetime import UTC, datetime
from uuid import UUID

import jwt
from fastapi import APIRouter, HTTPException, WebSocket, WebSocketDisconnect
from sqlalchemy import or_, select

from campfire_server.config import Settings
from campfire_server.db.models import Friendship, Session, User, UserIdentityKey
from campfire_server.security.tokens import ensure_utc, verify_access_token
from campfire_server.ws_hub import (
    VALID_PRESENCE_STATES,
    AppWsHub,
    WsConnection,
    WsConnectionLimitError,
)

router = APIRouter(tags=["ws"])

logger = logging.getLogger("campfire_server.routers.ws")

WS_AUTH_TIMEOUT_SECONDS = 5.0
WS_CLOSE_UNAUTHORIZED = 4401
WS_CLOSE_TOO_MANY_CONNECTIONS = 4429
_FORBIDDEN_QUERY_PARAMS = ("token", "access_token", "jwt", "auth")


async def _authenticate_token(
    app: object,
    token: str,
) -> tuple[UUID, UUID, str, float] | None:
    """Verify an access JWT and confirm active user, device key, and session in DB."""
    state = app.state  # type: ignore[attr-defined]
    settings: Settings = state.settings
    try:
        claims = verify_access_token(
            secret_key_bytes=settings.secret_key_bytes,
            token=token.strip(),
        )
        user_id = UUID(str(claims["sub"]))
        device_id = UUID(str(claims["did"]))
        session_id = UUID(str(claims["sid"]))
        jti = str(claims["jti"])
        exp_ts = float(claims["exp"])
    except (jwt.PyJWTError, ValueError, KeyError, TypeError):
        return None

    session_factory = getattr(state, "db_session_factory", None)
    if session_factory is None:
        return None

    now = datetime.now(UTC)
    async with session_factory() as db:
        row = (
            await db.execute(
                select(
                    User.is_banned,
                    User.status,
                    Session.id,
                    Session.revoked_at,
                    Session.expires_at,
                    UserIdentityKey.id,
                    UserIdentityKey.revoked_at,
                )
                .outerjoin(
                    Session,
                    (Session.id == session_id)
                    & (Session.user_id == User.id)
                    & (Session.device_id == device_id),
                )
                .outerjoin(
                    UserIdentityKey,
                    (UserIdentityKey.user_id == User.id)
                    & (UserIdentityKey.device_id == device_id),
                )
                .where(User.id == user_id)
            )
        ).first()
        if row is None:
            return None
        (
            is_banned,
            user_status,
            sess_id,
            sess_revoked_at,
            sess_expires_at,
            key_id,
            key_revoked_at,
        ) = row
        if (
            is_banned
            or user_status != "active"
            or sess_id is None
            or sess_revoked_at is not None
            or sess_expires_at is None
            or ensure_utc(sess_expires_at) <= now
            or key_id is None
            or key_revoked_at is not None
        ):
            return None

    return user_id, device_id, jti, exp_ts


async def _authenticate_ws(
    websocket: WebSocket,
) -> tuple[UUID, UUID, str, float] | None:
    """Wait up to 5s for the first-frame auth message and verify token + session state."""
    try:
        raw_text = await asyncio.wait_for(
            websocket.receive_text(),
            timeout=WS_AUTH_TIMEOUT_SECONDS,
        )
    except (TimeoutError, WebSocketDisconnect, RuntimeError):
        return None

    try:
        msg = json.loads(raw_text)
    except json.JSONDecodeError:
        return None

    if not isinstance(msg, dict) or msg.get("type") != "auth":
        return None

    token = msg.get("token")
    if not isinstance(token, str) or not token.strip():
        return None

    return await _authenticate_token(websocket.app, token)


async def _load_blocked_user_ids(app: object, user_id: UUID) -> set[str]:
    """Return normalized user IDs that have a ``blocked`` relationship with ``user_id``."""
    session_factory = getattr(app.state, "db_session_factory", None)  # type: ignore[attr-defined]
    if session_factory is None:
        return set()
    async with session_factory() as db:
        rows = (
            await db.execute(
                select(Friendship.user_id, Friendship.peer_user_id).where(
                    Friendship.status == "blocked",
                    or_(
                        Friendship.user_id == user_id,
                        Friendship.peer_user_id == user_id,
                    ),
                )
            )
        ).all()
    blocked: set[str] = set()
    for uid, pid in rows:
        if uid == user_id and pid is not None:
            blocked.add(str(pid).lower())
        elif pid == user_id:
            blocked.add(str(uid).lower())
    return blocked


async def _broadcast_presence_update(
    app: object,
    hub: AppWsHub,
    user_id: UUID,
    status_val: str,
) -> None:
    blocked = await _load_blocked_user_ids(app, user_id)
    if blocked:
        await hub.broadcast_all(
            "presence_update",
            {"user_id": str(user_id), "status": status_val},
            exclude_user_ids=blocked,
        )
    else:
        await hub.broadcast_all(
            "presence_update",
            {"user_id": str(user_id), "status": status_val},
        )


@router.websocket("/api/v1/ws")
async def app_websocket(websocket: WebSocket) -> None:
    """Authenticated realtime event channel (ciphertext messages, presence, rooms)."""
    # Reject query-string tokens immediately before accepting the auth session.
    for param in _FORBIDDEN_QUERY_PARAMS:
        if param in websocket.query_params:
            await websocket.accept()
            await websocket.close(
                code=WS_CLOSE_UNAUTHORIZED,
                reason="Query-string tokens are forbidden; send first-frame auth",
            )
            return

    await websocket.accept()

    auth_result = await _authenticate_ws(websocket)
    if auth_result is None:
        try:
            await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Unauthorized")
        except Exception as exc:
            logger.debug(
                "websocket already closed on unauthorized reject",
                extra={"error": type(exc).__name__},
            )
        return

    user_id, device_id, jti, exp_ts = auth_result
    hub: AppWsHub = websocket.app.state.ws_hub
    conn: WsConnection
    try:
        conn, became_online = hub.register(websocket, user_id, device_id, jti)
    except WsConnectionLimitError:
        await websocket.close(
            code=WS_CLOSE_TOO_MANY_CONNECTIONS,
            reason="Too many concurrent connections",
        )
        return

    try:
        hub.enqueue_json(
            conn,
            {
                "type": "auth_ok",
                "user_id": str(user_id),
                "device_id": str(device_id),
                "presence": hub.get_presence(user_id),
            },
        )
        if became_online:
            await _broadcast_presence_update(websocket.app, hub, user_id, "online")

        while True:
            remaining = exp_ts - datetime.now(UTC).timestamp()
            if remaining <= 0:
                await hub.close_connection(conn, drain=True)
                await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Token expired")
                return
            try:
                raw = await asyncio.wait_for(websocket.receive_text(), timeout=remaining)
            except TimeoutError:
                await hub.close_connection(conn, drain=True)
                await websocket.close(code=WS_CLOSE_UNAUTHORIZED, reason="Token expired")
                return
            limiter = getattr(websocket.app.state, "rate_limiter", None)
            if limiter is not None:
                try:
                    limiter.check(
                        f"ws_control:{str(user_id).lower()}",
                        limit=30,
                        window_seconds=60,
                    )
                except HTTPException:
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "rate_limited",
                            "detail": "Rate limit exceeded; please retry shortly",
                        },
                    )
                    continue
            if len(raw.encode("utf-8")) > 4096:
                hub.enqueue_json(
                    conn,
                    {
                        "type": "error",
                        "code": "frame_too_large",
                        "detail": "Frame exceeds 4096 bytes",
                    },
                )
                continue
            try:
                frame = json.loads(raw)
            except json.JSONDecodeError:
                continue
            if not isinstance(frame, dict):
                continue

            frame_type = frame.get("type")
            if frame_type == "ping":
                hub.enqueue_json(
                    conn,
                    {"type": "pong", "ts": datetime.now(UTC).isoformat()},
                )
            elif frame_type == "reauth":
                new_token = frame.get("token")
                reauth_result = (
                    await _authenticate_token(websocket.app, new_token)
                    if isinstance(new_token, str) and new_token.strip()
                    else None
                )
                if (
                    reauth_result is None
                    or reauth_result[0] != user_id
                    or reauth_result[1] != device_id
                ):
                    hub.enqueue_json(
                        conn,
                        {
                            "type": "error",
                            "code": "reauth_failed",
                            "detail": "Re-authentication failed",
                        },
                    )
                    await hub.close_connection(conn, drain=True)
                    await websocket.close(
                        code=WS_CLOSE_UNAUTHORIZED,
                        reason="Re-authentication failed",
                    )
                    return
                _, _, new_jti, new_exp_ts = reauth_result
                jti = new_jti
                conn.session_jti = new_jti
                exp_ts = new_exp_ts
                hub.enqueue_json(
                    conn,
                    {"type": "reauth_ok", "expires_at": new_exp_ts},
                )
            elif frame_type == "presence":
                status_val = frame.get("status")
                if (
                    isinstance(status_val, str)
                    and status_val in VALID_PRESENCE_STATES
                    and hub.set_presence(user_id, status_val)
                ):
                    await _broadcast_presence_update(websocket.app, hub, user_id, status_val)
    except WebSocketDisconnect:
        pass
    except RuntimeError:
        pass
    finally:
        went_offline = hub.unregister(conn)
        await hub.close_connection(conn, drain=False)
        if went_offline:
            await _broadcast_presence_update(websocket.app, hub, user_id, "offline")

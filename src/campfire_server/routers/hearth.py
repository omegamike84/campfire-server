"""Phase 10 Wave 2: Hearth gathering rituals, E2EE Sparks, and zero-metadata push."""

from __future__ import annotations

import asyncio
import base64
import binascii
import logging
import time
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, or_, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    BotChannelGrant,
    Channel,
    ChannelMember,
    FederatedGuestGrant,
    Friendship,
    HearthSpark,
    PushSubscription,
    User,
    UserIdentityKey,
    UserNotificationPreferences,
)
from campfire_server.pqc import (
    AES256GCM_NONCE_LEN,
    AES256GCM_TAG_LEN,
    HYBRID_SIG_LEN,
    SPARK_SIG_DOMAIN,
    build_spark_note_aad,
    sig_verify_async,
)
from campfire_server.rooms.state import RoomStateManager
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.ssrf import SsrfValidationError
from campfire_server.security.webpush import (
    MAX_PUSH_ENDPOINT_LEN,
    WebPushError,
    _b64_decode_flexible,
    ensure_vapid_keypair,
    schedule_push_wakeups,
    validate_push_endpoint,
)
from campfire_server.ws_hub import AppWsHub

router = APIRouter(prefix="/api/v1", tags=["hearth"])

logger = logging.getLogger("campfire_server.routers.hearth")

CAMPFIRE_LIT_COOLDOWN_SECONDS: Final[float] = 900.0
CAMPFIRE_LIT_MIN_OCCUPANTS: Final[int] = 2
MAX_SPARK_NOTE_CIPHERTEXT_BYTES: Final[int] = 2048
MAX_PUSH_SUBSCRIPTIONS_PER_USER: Final[int] = 8
_LIT_CHANNEL_TYPES: Final[frozenset[str]] = frozenset({"campfire", "video"})


# ---------------------------------------------------------------------------
# Campfire Lit Tracker & Trigger Evaluation
# ---------------------------------------------------------------------------


@dataclass(slots=True)
class _LitChannelRecord:
    last_fired_monotonic: float | None = None
    last_occupant_count: int = 0


class CampfireLitTracker:
    """Tracks per-channel 'Campfire Lit' cooldown state (900s, reset when empty)."""

    def __init__(self, *, cooldown_seconds: float = CAMPFIRE_LIT_COOLDOWN_SECONDS) -> None:
        self._cooldown_seconds = cooldown_seconds
        self._channels: dict[UUID, _LitChannelRecord] = {}
        self._lock = asyncio.Lock()

    async def record_and_should_fire(
        self,
        channel_id: UUID,
        occupant_count: int,
        *,
        min_occupants: int = CAMPFIRE_LIT_MIN_OCCUPANTS,
        now_monotonic: float | None = None,
    ) -> bool:
        """Update occupancy and return ``True`` iff a ``campfire_lit`` event should fire."""
        now = time.monotonic() if now_monotonic is None else now_monotonic
        async with self._lock:
            if occupant_count <= 0:
                self._channels.pop(channel_id, None)
                return False

            rec = self._channels.get(channel_id)
            if rec is None:
                rec = _LitChannelRecord()
                self._channels[channel_id] = rec
            rec.last_occupant_count = occupant_count

            if occupant_count < min_occupants:
                return False

            if (
                rec.last_fired_monotonic is not None
                and (now - rec.last_fired_monotonic) < self._cooldown_seconds
            ):
                return False

            rec.last_fired_monotonic = now
            return True

    async def reset_channel(self, channel_id: UUID) -> None:
        """Reset cooldown state for ``channel_id`` when its room empties."""
        async with self._lock:
            self._channels.pop(channel_id, None)


def get_campfire_lit_tracker(app_state: Any) -> CampfireLitTracker:
    tracker = getattr(app_state, "campfire_lit_state", None)
    if tracker is None:
        tracker = CampfireLitTracker()
        app_state.campfire_lit_state = tracker
    return tracker


async def evaluate_campfire_lit_trigger(
    app_state: Any,
    db_session_factory: Any,
    *,
    channel_id: UUID,
    occupant_count: int,
    actor_user_id: UUID | None = None,
) -> bool:
    """Evaluate and emit ``campfire_lit`` WS + zero-metadata push wakeups when threshold hit."""
    tracker = get_campfire_lit_tracker(app_state)
    if occupant_count <= 0:
        await tracker.reset_channel(channel_id)
        return False

    if db_session_factory is None:
        return False

    member_ids: set[UUID] | None = None
    target_user_ids: list[UUID] = []
    async with db_session_factory() as db:
        channel = await db.get(Channel, channel_id)
        if channel is None or channel.type not in _LIT_CHANNEL_TYPES:
            return False

        should_fire = await tracker.record_and_should_fire(channel_id, occupant_count)
        if not should_fire:
            return False

        if channel.is_private:
            member_rows = (
                await db.execute(
                    select(ChannelMember.user_id).where(ChannelMember.channel_id == channel_id)
                )
            ).scalars().all()
            member_ids = set(member_rows)
            target_user_ids = list(member_ids)
        else:
            user_rows = (
                await db.execute(
                    select(User.id).where(
                        User.status == "active",
                        User.is_banned.is_(False),
                        User.is_bot.is_(False),
                        User.is_remote.is_(False),
                    )
                )
            ).scalars().all()
            target_user_ids = list(user_rows)

    now = datetime.now(UTC)
    ws_hub: AppWsHub | None = getattr(app_state, "ws_hub", None)
    if ws_hub is not None:
        ws_member_ids = (
            {str(uid).lower() for uid in member_ids} if member_ids is not None else None
        )
        await ws_hub.broadcast_channel(
            channel_id,
            ws_member_ids,
            "campfire_lit",
            {
                "channel_id": str(channel_id),
                "occupant_count": int(occupant_count),
                "ts": now.isoformat(),
            },
        )

    schedule_push_wakeups(
        app_state,
        db_session_factory,
        target_user_ids=target_user_ids,
        channel_id=channel_id,
        trigger_kind="campfire_lit",
        actor_user_id=actor_user_id,
        current_occupant_count=occupant_count,
        now_utc=now,
    )
    return True


# ---------------------------------------------------------------------------
# Pydantic Wire Schemas
# ---------------------------------------------------------------------------


class CreateSparkRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    id: UUID | None = None
    channel_id: UUID | None = None
    eta_minutes: int = Field(default=20, ge=0, le=120)
    ttl_minutes: int = Field(default=45, ge=5, le=180)
    epoch: int | None = Field(default=None, ge=1)
    sender_device_id: UUID | None = None
    note_nonce: str | None = None
    note_ciphertext: str | None = None
    sender_sig: str | None = None


class SparkPublic(BaseModel):
    id: UUID
    user_id: UUID
    channel_id: UUID | None = None
    eta_minutes: int
    epoch: int | None = None
    sender_device_id: UUID | None = None
    note_nonce: str | None = None
    note_ciphertext: str | None = None
    sender_sig: str | None = None
    created_at: datetime
    expires_at: datetime


class LitChannelPublic(BaseModel):
    channel_id: UUID
    occupant_count: int
    max_occupants: int
    ember_warmth: float = 0.0
    ember_tier: str = "cold"


class HearthStatusResponse(BaseModel):
    sparks: list[SparkPublic]
    lit_channels: list[LitChannelPublic]
    server_time: datetime


class VapidPublicKeyResponse(BaseModel):
    public_key_b64url: str


class NotificationPreferencesPublic(BaseModel):
    push_enabled: bool
    notify_sparks: bool
    notify_campfire_lit: bool
    notify_dm_messages: bool
    notify_dm_calls: bool
    campfire_lit_threshold: int
    quiet_hours_enabled: bool
    quiet_hours_start_min: int
    quiet_hours_end_min: int
    updated_at: datetime | None = None


class UpdateNotificationPreferencesRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    push_enabled: bool | None = None
    notify_sparks: bool | None = None
    notify_campfire_lit: bool | None = None
    notify_dm_messages: bool | None = None
    notify_dm_calls: bool | None = None
    campfire_lit_threshold: int | None = Field(default=None, ge=2, le=16)
    quiet_hours_enabled: bool | None = None
    quiet_hours_start_min: int | None = Field(default=None, ge=0, le=1439)
    quiet_hours_end_min: int | None = Field(default=None, ge=0, le=1439)


class CreatePushSubscriptionRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kind: Literal["webpush", "unifiedpush"]
    endpoint_url: str = Field(min_length=8, max_length=MAX_PUSH_ENDPOINT_LEN)
    device_id: UUID | None = None
    p256dh_b64: str | None = Field(default=None, max_length=160)
    auth_b64: str | None = Field(default=None, max_length=64)


class PushSubscriptionPublic(BaseModel):
    id: UUID
    device_id: UUID | None = None
    kind: Literal["webpush", "unifiedpush"]
    endpoint_origin: str
    has_encryption_keys: bool
    created_at: datetime
    last_used_at: datetime | None = None


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _b64_encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _decode_strict_b64(
    value: str,
    *,
    field_name: str,
    exact_len: int | None = None,
    min_len: int | None = None,
    max_len: int | None = None,
) -> bytes:
    try:
        raw = base64.b64decode(value, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid base64 encoding for {field_name}",
        ) from exc
    if exact_len is not None and len(raw) != exact_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must decode to exactly {exact_len} bytes",
        )
    if min_len is not None and len(raw) < min_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} must decode to at least {min_len} bytes",
        )
    if max_len is not None and len(raw) > max_len:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"{field_name} exceeds maximum length of {max_len} bytes",
        )
    return raw


def _spark_to_public(row: HearthSpark) -> SparkPublic:
    return SparkPublic(
        id=row.id,
        user_id=row.user_id,
        channel_id=row.channel_id,
        eta_minutes=int(row.eta_minutes),
        epoch=int(row.epoch) if row.epoch is not None else None,
        sender_device_id=row.sender_device_id,
        note_nonce=_b64_encode(row.note_nonce) if row.note_nonce is not None else None,
        note_ciphertext=(
            _b64_encode(row.note_ciphertext) if row.note_ciphertext is not None else None
        ),
        sender_sig=_b64_encode(row.sender_sig) if row.sender_sig is not None else None,
        created_at=row.created_at,
        expires_at=row.expires_at,
    )


def _spark_ws_payload(row: SparkPublic) -> dict[str, Any]:
    return {
        "id": str(row.id),
        "user_id": str(row.user_id),
        "channel_id": str(row.channel_id) if row.channel_id is not None else None,
        "eta_minutes": row.eta_minutes,
        "epoch": row.epoch,
        "sender_device_id": (
            str(row.sender_device_id) if row.sender_device_id is not None else None
        ),
        "note_nonce": row.note_nonce,
        "note_ciphertext": row.note_ciphertext,
        "sender_sig": row.sender_sig,
        "created_at": row.created_at.isoformat(),
        "expires_at": row.expires_at.isoformat(),
    }


def _prefs_to_public(row: UserNotificationPreferences | None) -> NotificationPreferencesPublic:
    if row is None:
        return NotificationPreferencesPublic(
            push_enabled=False,
            notify_sparks=True,
            notify_campfire_lit=True,
            notify_dm_messages=True,
            notify_dm_calls=True,
            campfire_lit_threshold=2,
            quiet_hours_enabled=False,
            quiet_hours_start_min=1380,
            quiet_hours_end_min=420,
            updated_at=None,
        )
    return NotificationPreferencesPublic(
        push_enabled=bool(row.push_enabled),
        notify_sparks=bool(row.notify_sparks),
        notify_campfire_lit=bool(row.notify_campfire_lit),
        notify_dm_messages=bool(row.notify_dm_messages),
        notify_dm_calls=bool(row.notify_dm_calls),
        campfire_lit_threshold=int(row.campfire_lit_threshold),
        quiet_hours_enabled=bool(row.quiet_hours_enabled),
        quiet_hours_start_min=int(row.quiet_hours_start_min),
        quiet_hours_end_min=int(row.quiet_hours_end_min),
        updated_at=row.updated_at,
    )


def _sub_to_public(row: PushSubscription) -> PushSubscriptionPublic:
    parsed = urlsplit(row.endpoint_url)
    origin = f"{parsed.scheme}://{parsed.netloc}" if parsed.scheme and parsed.netloc else ""
    return PushSubscriptionPublic(
        id=row.id,
        device_id=row.device_id,
        kind=row.kind,  # type: ignore[arg-type]
        endpoint_origin=origin,
        has_encryption_keys=bool(row.p256dh_b64 and row.auth_b64),
        created_at=row.created_at,
        last_used_at=row.last_used_at,
    )


async def _load_blocked_peer_ids(db: AsyncSession, user_id: UUID) -> set[UUID]:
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
    blocked: set[UUID] = set()
    for uid, pid in rows:
        other = pid if uid == user_id else uid
        if other is not None:
            blocked.add(other)
    return blocked


async def _resolve_spark_audience(
    db: AsyncSession,
    *,
    actor_user_id: UUID,
    channel_id: UUID | None,
    channel_is_private: bool,
) -> list[UUID]:
    if channel_id is not None and channel_is_private:
        candidates = set(
            (
                await db.execute(
                    select(ChannelMember.user_id).where(ChannelMember.channel_id == channel_id)
                )
            ).scalars().all()
        )
    else:
        candidates = set(
            (
                await db.execute(
                    select(User.id).where(
                        User.status == "active",
                        User.is_banned.is_(False),
                        User.is_bot.is_(False),
                        User.is_remote.is_(False),
                    )
                )
            ).scalars().all()
        )
    blocked = await _load_blocked_peer_ids(db, actor_user_id)
    candidates -= blocked
    candidates.add(actor_user_id)
    return list(candidates)


# ---------------------------------------------------------------------------
# Hearth Ritual Endpoints
# ---------------------------------------------------------------------------


@router.get("/hearth/status", response_model=HearthStatusResponse)
async def get_hearth_status(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> HearthStatusResponse:
    """Return active non-expired Sparks and lit channels visible to the caller."""
    now = datetime.now(UTC)
    is_guest = bool(auth.role == "guest" or auth.user.is_remote)
    is_bot = bool(auth.user.is_bot or auth.is_bot_token)

    blocked_ids = await _load_blocked_peer_ids(db, auth.user.id)

    if is_guest:
        allowed_ch_ids = set(
            (
                await db.execute(
                    select(FederatedGuestGrant.channel_id).where(
                        FederatedGuestGrant.user_id == auth.user.id,
                        FederatedGuestGrant.expires_at > now,
                    )
                )
            ).scalars().all()
        )
        accessible_channels = (
            (
                await db.execute(
                    select(Channel).where(
                        Channel.id.in_(allowed_ch_ids),
                        Channel.type != "dm",
                    )
                )
            ).scalars().all()
            if allowed_ch_ids
            else []
        )
    elif is_bot:
        granted_ch_ids = set(
            (
                await db.execute(
                    select(BotChannelGrant.channel_id).where(
                        BotChannelGrant.bot_user_id == auth.user.id
                    )
                )
            ).scalars().all()
        )
        accessible_channels = (
            (
                await db.execute(
                    select(Channel).where(
                        Channel.id.in_(granted_ch_ids),
                        Channel.type != "dm",
                    )
                )
            ).scalars().all()
            if granted_ch_ids
            else []
        )
    else:
        member_ch_ids_subq = select(ChannelMember.channel_id).where(
            ChannelMember.user_id == auth.user.id
        )
        accessible_channels = (
            await db.execute(
                select(Channel).where(
                    Channel.type != "dm",
                    (Channel.is_private.is_(False)) | (Channel.id.in_(member_ch_ids_subq)),
                )
            )
        ).scalars().all()

    accessible_ch_map = {ch.id: ch for ch in accessible_channels}
    accessible_ch_ids = set(accessible_ch_map.keys())

    spark_rows = (
        await db.execute(
            select(HearthSpark)
            .where(HearthSpark.expires_at > now)
            .order_by(HearthSpark.created_at.desc())
        )
    ).scalars().all()

    visible_sparks: list[SparkPublic] = []
    for spark in spark_rows:
        if spark.user_id in blocked_ids:
            continue
        if spark.channel_id is None:
            if is_guest or is_bot:
                continue
        elif spark.channel_id not in accessible_ch_ids:
            continue
        visible_sparks.append(_spark_to_public(spark))

    lit_channels: list[LitChannelPublic] = []
    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    if room_state is not None:
        from campfire_server.routers.traces import compute_decayed_ember_warmth

        for ch_id, ch in accessible_ch_map.items():
            if ch.type not in _LIT_CHANNEL_TYPES:
                continue
            occ = await room_state.aoccupancy_count(ch_id)
            if occ >= CAMPFIRE_LIT_MIN_OCCUPANTS:
                warmth, tier = compute_decayed_ember_warmth(
                    float(ch.ember_score or 0.0),
                    ch.ember_updated_at,
                    now,
                )
                lit_channels.append(
                    LitChannelPublic(
                        channel_id=ch_id,
                        occupant_count=occ,
                        max_occupants=int(ch.max_occupants),
                        ember_warmth=warmth,
                        ember_tier=tier,
                    )
                )

    return HearthStatusResponse(
        sparks=visible_sparks,
        lit_channels=lit_channels,
        server_time=now,
    )


@router.post("/sparks", response_model=SparkPublic, status_code=status.HTTP_201_CREATED)
async def create_spark(
    payload: CreateSparkRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> SparkPublic:
    """Light/replace the caller's ephemeral Spark with an optional E2EE note bundle."""
    ensure_not_bot(auth, "Bots cannot light Hearth Sparks")
    ensure_not_guest(auth, "Guests cannot light Hearth Sparks")
    await acheck_rate_limit(
        request,
        "hearth_spark_create",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    note_fields = (
        payload.epoch,
        payload.sender_device_id,
        payload.note_nonce,
        payload.note_ciphertext,
        payload.sender_sig,
    )
    has_any_note = any(val is not None for val in note_fields)
    has_all_note = all(val is not None for val in note_fields)
    if has_any_note and not has_all_note:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "All-or-nothing note bundle required: epoch, sender_device_id, "
                "note_nonce, note_ciphertext, and sender_sig must all be provided together"
            ),
        )

    channel_is_private = False
    channel: Channel | None = None
    if payload.channel_id is not None:
        channel = await db.get(Channel, payload.channel_id)
        if channel is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Channel not found",
            )
        if channel.type == "dm":
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Sparks cannot target DM channels",
            )
        if channel.is_archived:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="channel_archived",
            )
        channel_is_private = bool(channel.is_private)
        if channel_is_private:
            membership = await db.get(ChannelMember, (channel.id, auth.user.id))
            if membership is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="You are not a member of this private channel",
                )

    spark_id = payload.id or uuid4()
    nonce_bytes: bytes | None = None
    ct_bytes: bytes | None = None
    sig_bytes: bytes | None = None

    if has_all_note:
        if channel is None:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="channel_id is required when attaching an encrypted Spark note",
            )
        assert payload.epoch is not None
        assert payload.sender_device_id is not None
        assert payload.note_nonce is not None
        assert payload.note_ciphertext is not None
        assert payload.sender_sig is not None

        if payload.epoch > int(channel.current_key_epoch):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Spark note epoch exceeds channel current_key_epoch",
            )

        nonce_bytes = _decode_strict_b64(
            payload.note_nonce,
            field_name="note_nonce",
            exact_len=AES256GCM_NONCE_LEN,
        )
        ct_bytes = _decode_strict_b64(
            payload.note_ciphertext,
            field_name="note_ciphertext",
            min_len=AES256GCM_TAG_LEN,
            max_len=MAX_SPARK_NOTE_CIPHERTEXT_BYTES,
        )
        sig_bytes = _decode_strict_b64(
            payload.sender_sig,
            field_name="sender_sig",
            exact_len=HYBRID_SIG_LEN,
        )

        device_key = (
            await db.execute(
                select(UserIdentityKey).where(
                    UserIdentityKey.user_id == auth.user.id,
                    UserIdentityKey.device_id == payload.sender_device_id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if device_key is None:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="sender_device_id does not belong to an active device of the caller",
            )

        aad = build_spark_note_aad(
            str(channel.id).lower(),
            str(spark_id).lower(),
            str(auth.user.id).lower(),
            int(payload.epoch),
        )
        sig_input = aad + b"|" + nonce_bytes + ct_bytes
        if not await sig_verify_async(
            device_key.ik_sig_pub,
            sig_input,
            sig_bytes,
            domain_prefix=SPARK_SIG_DOMAIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Invalid hybrid signature on encrypted Spark note",
            )

    now = datetime.now(UTC)
    expires_at = now + timedelta(minutes=int(payload.ttl_minutes))

    # Replace caller's prior Spark (if any).
    await db.execute(delete(HearthSpark).where(HearthSpark.user_id == auth.user.id))
    await db.flush()

    spark = HearthSpark(
        id=spark_id,
        user_id=auth.user.id,
        channel_id=payload.channel_id,
        eta_minutes=int(payload.eta_minutes),
        epoch=int(payload.epoch) if payload.epoch is not None else None,
        sender_device_id=payload.sender_device_id,
        note_nonce=nonce_bytes,
        note_ciphertext=ct_bytes,
        sender_sig=sig_bytes,
        created_at=now,
        expires_at=expires_at,
    )
    db.add(spark)
    ember_res: tuple[float, str, bool] | None = None
    if payload.channel_id is not None:
        from campfire_server.routers.traces import EMBER_DELTA_SPARK, apply_channel_ember_bump

        ember_res = await apply_channel_ember_bump(
            db, payload.channel_id, EMBER_DELTA_SPARK, now=now
        )
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Spark ID already exists",
        ) from exc

    audience_ids = await _resolve_spark_audience(
        db,
        actor_user_id=auth.user.id,
        channel_id=payload.channel_id,
        channel_is_private=channel_is_private,
    )
    ember_member_ids: set[str] | None = None
    if channel is not None and ember_res is not None and ember_res[2]:
        from campfire_server.routers.rooms import get_channel_member_ids

        ember_member_ids = await get_channel_member_ids(db, channel)
    public = _spark_to_public(spark)
    actor_id = auth.user.id
    target_channel_id = payload.channel_id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and audience_ids:
        await ws_hub.send_to_users(
            audience_ids,
            "spark_lit",
            _spark_ws_payload(public),
        )
    if (
        ws_hub is not None
        and target_channel_id is not None
        and ember_res is not None
        and ember_res[2]
    ):
        from campfire_server.routers.traces import emit_ember_warmth_updated

        await emit_ember_warmth_updated(
            ws_hub,
            target_channel_id,
            ember_member_ids,
            ember_res[0],
            ember_res[1],
        )

    db_factory = getattr(request.app.state, "db_session_factory", None)
    if db_factory is not None:
        schedule_push_wakeups(
            request.app.state,
            db_factory,
            target_user_ids=audience_ids,
            channel_id=target_channel_id,
            trigger_kind="spark",
            actor_user_id=actor_id,
            now_utc=now,
        )

    return public


@router.delete("/sparks/me", status_code=status.HTTP_204_NO_CONTENT)
async def extinguish_my_spark(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Extinguish the caller's active Spark if present."""
    ensure_not_bot(auth, "Bots cannot manage Hearth Sparks")
    ensure_not_guest(auth, "Guests cannot manage Hearth Sparks")

    existing = (
        await db.execute(select(HearthSpark).where(HearthSpark.user_id == auth.user.id))
    ).scalar_one_or_none()
    if existing is None:
        return Response(status_code=status.HTTP_204_NO_CONTENT)

    spark_id = existing.id
    channel_id = existing.channel_id
    channel_is_private = False
    if channel_id is not None:
        ch = await db.get(Channel, channel_id)
        channel_is_private = bool(ch.is_private) if ch is not None else False

    audience_ids = await _resolve_spark_audience(
        db,
        actor_user_id=auth.user.id,
        channel_id=channel_id,
        channel_is_private=channel_is_private,
    )
    await db.delete(existing)
    await db.commit()
    actor_id = auth.user.id
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and audience_ids:
        await ws_hub.send_to_users(
            audience_ids,
            "spark_extinguished",
            {
                "spark_id": str(spark_id),
                "user_id": str(actor_id),
                "channel_id": str(channel_id) if channel_id is not None else None,
            },
        )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


# ---------------------------------------------------------------------------
# Push Wakeup Endpoints (VAPID, Preferences, Subscriptions)
# ---------------------------------------------------------------------------


@router.get("/push/vapid-public-key", response_model=VapidPublicKeyResponse)
async def get_vapid_public_key(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> VapidPublicKeyResponse:
    """Return the server's uncompressed P-256 VAPID public key (base64url)."""
    ensure_not_bot(auth, "Bots cannot register push notifications")
    ensure_not_guest(auth, "Guests cannot register push notifications")
    cfg: Settings = request.app.state.settings
    try:
        _, pub_b64url = await ensure_vapid_keypair(db, cfg)
    except WebPushError as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="VAPID keypair is unavailable",
        ) from exc
    return VapidPublicKeyResponse(public_key_b64url=pub_b64url)


@router.get("/push/preferences", response_model=NotificationPreferencesPublic)
async def get_push_preferences(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> NotificationPreferencesPublic:
    """Return the caller's opt-in push notification preferences."""
    ensure_not_bot(auth, "Bots cannot configure push notifications")
    ensure_not_guest(auth, "Guests cannot configure push notifications")
    row = await db.get(UserNotificationPreferences, auth.user.id)
    return _prefs_to_public(row)


@router.put("/push/preferences", response_model=NotificationPreferencesPublic)
async def update_push_preferences(
    payload: UpdateNotificationPreferencesRequest,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> NotificationPreferencesPublic:
    """Create or update the caller's opt-in push notification preferences."""
    ensure_not_bot(auth, "Bots cannot configure push notifications")
    ensure_not_guest(auth, "Guests cannot configure push notifications")
    now = datetime.now(UTC)
    row = await db.get(UserNotificationPreferences, auth.user.id)
    if row is None:
        row = UserNotificationPreferences(
            user_id=auth.user.id,
            push_enabled=bool(payload.push_enabled) if payload.push_enabled is not None else False,
            notify_sparks=True if payload.notify_sparks is None else bool(payload.notify_sparks),
            notify_campfire_lit=(
                True if payload.notify_campfire_lit is None else bool(payload.notify_campfire_lit)
            ),
            notify_dm_messages=(
                True if payload.notify_dm_messages is None else bool(payload.notify_dm_messages)
            ),
            notify_dm_calls=(
                True if payload.notify_dm_calls is None else bool(payload.notify_dm_calls)
            ),
            campfire_lit_threshold=(
                2 if payload.campfire_lit_threshold is None else int(payload.campfire_lit_threshold)
            ),
            quiet_hours_enabled=(
                False if payload.quiet_hours_enabled is None else bool(payload.quiet_hours_enabled)
            ),
            quiet_hours_start_min=(
                1380
                if payload.quiet_hours_start_min is None
                else int(payload.quiet_hours_start_min)
            ),
            quiet_hours_end_min=(
                420 if payload.quiet_hours_end_min is None else int(payload.quiet_hours_end_min)
            ),
            updated_at=now,
        )
        db.add(row)
    else:
        if payload.push_enabled is not None:
            row.push_enabled = bool(payload.push_enabled)
        if payload.notify_sparks is not None:
            row.notify_sparks = bool(payload.notify_sparks)
        if payload.notify_campfire_lit is not None:
            row.notify_campfire_lit = bool(payload.notify_campfire_lit)
        if payload.notify_dm_messages is not None:
            row.notify_dm_messages = bool(payload.notify_dm_messages)
        if payload.notify_dm_calls is not None:
            row.notify_dm_calls = bool(payload.notify_dm_calls)
        if payload.campfire_lit_threshold is not None:
            row.campfire_lit_threshold = int(payload.campfire_lit_threshold)
        if payload.quiet_hours_enabled is not None:
            row.quiet_hours_enabled = bool(payload.quiet_hours_enabled)
        if payload.quiet_hours_start_min is not None:
            row.quiet_hours_start_min = int(payload.quiet_hours_start_min)
        if payload.quiet_hours_end_min is not None:
            row.quiet_hours_end_min = int(payload.quiet_hours_end_min)
        row.updated_at = now
    await db.commit()
    await db.refresh(row)
    return _prefs_to_public(row)


@router.get("/push/subscriptions", response_model=list[PushSubscriptionPublic])
async def list_push_subscriptions(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> list[PushSubscriptionPublic]:
    """List caller's registered push endpoints (never returning raw encryption keys)."""
    ensure_not_bot(auth, "Bots cannot register push notifications")
    ensure_not_guest(auth, "Guests cannot register push notifications")
    rows = (
        await db.execute(
            select(PushSubscription)
            .where(PushSubscription.user_id == auth.user.id)
            .order_by(PushSubscription.created_at.asc())
        )
    ).scalars().all()
    return [_sub_to_public(row) for row in rows]


@router.post(
    "/push/subscriptions",
    response_model=PushSubscriptionPublic,
    status_code=status.HTTP_201_CREATED,
)
async def create_push_subscription(
    payload: CreatePushSubscriptionRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PushSubscriptionPublic:
    """Register or update an SSRF-validated WebPush/UnifiedPush endpoint (max 8/user)."""
    ensure_not_bot(auth, "Bots cannot register push notifications")
    ensure_not_guest(auth, "Guests cannot register push notifications")
    await acheck_rate_limit(
        request,
        "push_subscription_create",
        limit=20,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    try:
        normalized_url, _ = await asyncio.to_thread(
            validate_push_endpoint,
            payload.endpoint_url,
            allowlist=(),
            resolve_dns=True,
        )
    except SsrfValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=f"Invalid push endpoint URL: {exc}",
        ) from exc

    has_p256dh = payload.p256dh_b64 is not None and bool(payload.p256dh_b64.strip())
    has_auth = payload.auth_b64 is not None and bool(payload.auth_b64.strip())
    if payload.kind == "webpush" and not (has_p256dh and has_auth):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="WebPush subscriptions require both p256dh_b64 and auth_b64",
        )
    if has_p256dh != has_auth:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="p256dh_b64 and auth_b64 must both be provided together",
        )

    p256dh_clean: str | None = None
    auth_clean: str | None = None
    if has_p256dh and has_auth:
        from cryptography.hazmat.primitives.asymmetric import ec

        try:
            ua_pub = _b64_decode_flexible(payload.p256dh_b64 or "", "p256dh_b64")
            if len(ua_pub) != 65 or ua_pub[0] != 0x04:
                raise WebPushError("p256dh_b64 must be a 65-byte uncompressed P-256 point")
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub)
            auth_raw = _b64_decode_flexible(payload.auth_b64 or "", "auth_b64")
            if len(auth_raw) != 16:
                raise WebPushError("auth_b64 must decode to exactly 16 bytes")
        except (WebPushError, ValueError) as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        p256dh_clean = payload.p256dh_b64.strip()
        auth_clean = payload.auth_b64.strip()

    target_device_id = payload.device_id or auth.device_id
    if payload.device_id is not None:
        owned_key = (
            await db.execute(
                select(UserIdentityKey.id).where(
                    UserIdentityKey.user_id == auth.user.id,
                    UserIdentityKey.device_id == payload.device_id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalar_one_or_none()
        if owned_key is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Unknown or revoked device_id",
            )

    existing = (
        await db.execute(
            select(PushSubscription).where(
                PushSubscription.user_id == auth.user.id,
                PushSubscription.endpoint_url == normalized_url,
            )
        )
    ).scalar_one_or_none()

    if existing is not None:
        existing.kind = payload.kind
        existing.device_id = target_device_id
        existing.p256dh_b64 = p256dh_clean
        existing.auth_b64 = auth_clean
        await db.commit()
        await db.refresh(existing)
        return _sub_to_public(existing)

    current_count = int(
        (
            await db.execute(
                select(func.count(PushSubscription.id)).where(
                    PushSubscription.user_id == auth.user.id
                )
            )
        ).scalar_one()
        or 0
    )
    if current_count >= MAX_PUSH_SUBSCRIPTIONS_PER_USER:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail=f"Maximum of {MAX_PUSH_SUBSCRIPTIONS_PER_USER} push subscriptions reached",
        )

    sub = PushSubscription(
        id=uuid4(),
        user_id=auth.user.id,
        device_id=target_device_id,
        kind=payload.kind,
        endpoint_url=normalized_url,
        p256dh_b64=p256dh_clean,
        auth_b64=auth_clean,
        created_at=datetime.now(UTC),
    )
    db.add(sub)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Push subscription already registered",
        ) from exc
    await db.refresh(sub)
    return _sub_to_public(sub)


@router.delete("/push/subscriptions/{sub_id}", status_code=status.HTTP_204_NO_CONTENT)
async def delete_push_subscription(
    sub_id: UUID,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Delete a push subscription owned by the caller."""
    ensure_not_bot(auth, "Bots cannot register push notifications")
    ensure_not_guest(auth, "Guests cannot register push notifications")

    row = await db.get(PushSubscription, sub_id)
    if row is None or row.user_id != auth.user.id:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Push subscription not found",
        )
    await db.delete(row)
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)

"""Phase 14.5: PQ-Megolm ratchet prekey bundles, disappearing message TTL & reaper.

Provides:
- ``POST /api/v1/keys/prekeys`` — upload/rotate device SPK + batch of OPKs
- ``GET /api/v1/keys/prekeys/me/count`` — caller device's remaining OPK count
- ``GET /api/v1/keys/prekeys/{user_id}`` — claim prekey bundles (atomic OPK consume)
- ``GET /api/v1/federation/users/{handle}/prekeys`` — signed S2S prekey claim
- ``PUT /api/v1/channels/{channel_id}/retention`` — staff-managed channel TTL
- ``PUT /api/v1/dms/{dm_id}/retention`` — participant-managed DM TTL
- ``reap_expired_messages()`` — hard-delete expired rows, unlink ``.enc`` blobs & notify WS
"""

from __future__ import annotations

import asyncio
import logging
from collections import defaultdict
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Final
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.db.models import (
    Attachment,
    Channel,
    DmParticipant,
    DmThread,
    Friendship,
    Message,
    MessageReaction,
    Poll,
    User,
    UserIdentityKey,
    UserOneTimePrekey,
    UserPrekeyBundle,
)
from campfire_server.federation.crypto import verify_s2s_request
from campfire_server.federation.service import check_dm_domain_allowed
from campfire_server.pqc import (
    HYBRID_SIG_LEN,
    MLKEM768_PUB_LEN,
    PREKEY_SIG_DOMAIN,
    X25519_PUB_LEN,
    build_prekey_sig_payload,
    sig_verify_async,
)
from campfire_server.routers.attachments import safe_unlink_upload
from campfire_server.routers.channels import ensure_channel_access, require_active_device
from campfire_server.routers.friends import ensure_dm_not_blocked, is_pair_blocked
from campfire_server.routers.rooms import get_channel_member_ids
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_db,
)
from campfire_server.security.rate_limit import check_rate_limit
from campfire_server.security.tokens import b64_encode, decode_b64_bytes
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server.routers.ratchet_prekeys")

router = APIRouter(tags=["prekeys", "retention"])

MIN_DISAPPEARING_TTL_SECONDS: Final[int] = 300
MAX_DISAPPEARING_TTL_SECONDS: Final[int] = 2_592_000
MAX_OPKS_PER_UPLOAD: Final[int] = 100
MAX_OPKS_PER_DEVICE: Final[int] = 500
_MAX_INT32_KEY_ID: Final[int] = 2_147_483_647
_ZERO_X25519_PUB: Final[bytes] = b"\x00" * X25519_PUB_LEN
_REAPER_BATCH_SIZE: Final[int] = 500
_BLOCKED_DETAIL: Final[str] = "Action is not allowed for this user"


class OneTimePrekeyInput(BaseModel):
    """Single Hybrid X25519+ML-KEM-768 One-Time Prekey."""

    model_config = ConfigDict(extra="forbid")

    opk_id: Annotated[int, Field(ge=1, le=_MAX_INT32_KEY_ID)]
    opk_x25519_pub_b64: str
    opk_mlkem_pub_b64: str


class UploadPrekeysRequest(BaseModel):
    """Signed prekey bundle and optional batch of one-time prekeys for caller device."""

    model_config = ConfigDict(extra="forbid")

    device_id: UUID
    signed_prekey_id: Annotated[int, Field(ge=1, le=_MAX_INT32_KEY_ID)]
    spk_x25519_pub_b64: str
    spk_mlkem_pub_b64: str
    spk_sig_b64: str
    one_time_prekeys: Annotated[
        list[OneTimePrekeyInput],
        Field(max_length=MAX_OPKS_PER_UPLOAD),
    ] = Field(default_factory=list)


class UploadPrekeysResponse(BaseModel):
    """Summary after uploading/rotating prekeys."""

    device_id: str
    signed_prekey_id: int
    opk_added: int
    opk_remaining: int


class PrekeyCountResponse(BaseModel):
    """Caller device's remaining one-time prekey inventory."""

    device_id: str
    opk_remaining: int
    has_signed_prekey: bool


class ClaimedOneTimePrekey(BaseModel):
    """Single atomically consumed OPK returned with a device prekey bundle."""

    opk_id: int
    opk_x25519_pub_b64: str
    opk_mlkem_pub_b64: str


class DevicePrekeyBundlePublic(BaseModel):
    """Public prekey bundle for one active unrevoked device."""

    device_id: str
    ik_sig_pub_b64: str
    dk_kem_pub_b64: str
    signed_prekey_id: int
    spk_x25519_pub_b64: str
    spk_mlkem_pub_b64: str
    spk_sig_b64: str
    one_time_prekey: ClaimedOneTimePrekey | None = None


class PrekeyBundlesResponse(BaseModel):
    """Prekey bundles across a user's active unrevoked devices."""

    user_id: str
    bundles: list[DevicePrekeyBundlePublic]


class RetentionUpdateRequest(BaseModel):
    """Update disappearing message TTL (``None`` disables, or ``300..2592000`` seconds)."""

    model_config = ConfigDict(extra="forbid")

    disappearing_ttl_seconds: (
        Annotated[
            int,
            Field(ge=MIN_DISAPPEARING_TTL_SECONDS, le=MAX_DISAPPEARING_TTL_SECONDS),
        ]
        | None
    )


class RetentionUpdateResponse(BaseModel):
    """Updated disappearing message retention policy."""

    channel_id: str
    disappearing_ttl_seconds: int | None


def _get_dialect_name(db: AsyncSession) -> str:
    if hasattr(db, "get_bind"):
        bind = db.get_bind()
    else:
        raw_session = getattr(db, "_s", None)
        bind = raw_session.get_bind() if raw_session is not None else None
    return bind.dialect.name if bind is not None else "postgresql"


async def _consume_one_time_prekey(
    db: AsyncSession,
    device_id: UUID,
) -> ClaimedOneTimePrekey | None:
    """Atomically claim and delete at most one OPK for ``device_id`` (replay-safe)."""
    dialect = _get_dialect_name(db)
    if dialect == "postgresql":
        candidate_subq = (
            select(UserOneTimePrekey.id)
            .where(UserOneTimePrekey.device_id == device_id)
            .order_by(UserOneTimePrekey.created_at.asc(), UserOneTimePrekey.opk_id.asc())
            .limit(1)
            .with_for_update(skip_locked=True)
            .scalar_subquery()
        )
        row = (
            await db.execute(
                delete(UserOneTimePrekey)
                .where(UserOneTimePrekey.id == candidate_subq)
                .returning(
                    UserOneTimePrekey.opk_id,
                    UserOneTimePrekey.opk_x25519_pub,
                    UserOneTimePrekey.opk_mlkem_pub,
                )
            )
        ).first()
        if row is None:
            return None
        return ClaimedOneTimePrekey(
            opk_id=int(row[0]),
            opk_x25519_pub_b64=b64_encode(bytes(row[1])),
            opk_mlkem_pub_b64=b64_encode(bytes(row[2])),
        )

    # SQLite: single-writer database lock + conditional delete rowcount verification.
    for _ in range(8):
        candidate = (
            await db.execute(
                select(
                    UserOneTimePrekey.id,
                    UserOneTimePrekey.opk_id,
                    UserOneTimePrekey.opk_x25519_pub,
                    UserOneTimePrekey.opk_mlkem_pub,
                )
                .where(UserOneTimePrekey.device_id == device_id)
                .order_by(UserOneTimePrekey.created_at.asc(), UserOneTimePrekey.opk_id.asc())
                .limit(1)
            )
        ).first()
        if candidate is None:
            return None
        res = await db.execute(
            delete(UserOneTimePrekey).where(UserOneTimePrekey.id == candidate[0])
        )
        if res.rowcount and res.rowcount > 0:
            return ClaimedOneTimePrekey(
                opk_id=int(candidate[1]),
                opk_x25519_pub_b64=b64_encode(bytes(candidate[2])),
                opk_mlkem_pub_b64=b64_encode(bytes(candidate[3])),
            )
    return None


async def _claim_user_prekey_bundles(
    db: AsyncSession,
    target_user_id: UUID,
) -> list[DevicePrekeyBundlePublic]:
    """Fetch prekey bundles for active unrevoked devices, consuming 1 OPK per device."""
    rows = (
        await db.execute(
            select(UserIdentityKey, UserPrekeyBundle)
            .join(
                UserPrekeyBundle,
                UserPrekeyBundle.device_id == UserIdentityKey.device_id,
            )
            .where(
                UserIdentityKey.user_id == target_user_id,
                UserIdentityKey.revoked_at.is_(None),
            )
            .order_by(UserIdentityKey.created_at.asc())
        )
    ).all()

    bundles: list[DevicePrekeyBundlePublic] = []
    for dev_key, spk_row in rows:
        claimed_opk = await _consume_one_time_prekey(db, dev_key.device_id)
        bundles.append(
            DevicePrekeyBundlePublic(
                device_id=str(dev_key.device_id),
                ik_sig_pub_b64=b64_encode(dev_key.ik_sig_pub),
                dk_kem_pub_b64=b64_encode(dev_key.dk_kem_pub),
                signed_prekey_id=int(spk_row.signed_prekey_id),
                spk_x25519_pub_b64=b64_encode(spk_row.spk_x25519_pub),
                spk_mlkem_pub_b64=b64_encode(spk_row.spk_mlkem_pub),
                spk_sig_b64=b64_encode(spk_row.spk_sig),
                one_time_prekey=claimed_opk,
            )
        )
    return bundles


@router.post(
    "/api/v1/keys/prekeys",
    response_model=UploadPrekeysResponse,
    status_code=status.HTTP_200_OK,
)
async def upload_prekeys(
    payload: UploadPrekeysRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> UploadPrekeysResponse:
    """Upload or rotate caller device's PQ-hybrid SPK and add OPKs."""
    check_rate_limit(
        request,
        "prekeys_upload",
        limit=30,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    if payload.device_id != auth.device_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Cannot upload prekeys for another device",
        )
    device_key = await require_active_device(db, auth.user.id, payload.device_id)

    spk_x25519_pub = decode_b64_bytes(
        payload.spk_x25519_pub_b64,
        field_name="spk_x25519_pub_b64",
        exact_len=X25519_PUB_LEN,
    )
    if spk_x25519_pub == _ZERO_X25519_PUB:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="spk_x25519_pub_b64 must not be all-zero",
        )
    spk_mlkem_pub = decode_b64_bytes(
        payload.spk_mlkem_pub_b64,
        field_name="spk_mlkem_pub_b64",
        exact_len=MLKEM768_PUB_LEN,
    )
    spk_sig = decode_b64_bytes(
        payload.spk_sig_b64,
        field_name="spk_sig_b64",
        exact_len=HYBRID_SIG_LEN,
    )

    decoded_opks: list[tuple[int, bytes, bytes]] = []
    seen_opk_ids: set[int] = set()
    for item in payload.one_time_prekeys:
        opk_x25519 = decode_b64_bytes(
            item.opk_x25519_pub_b64,
            field_name="opk_x25519_pub_b64",
            exact_len=X25519_PUB_LEN,
        )
        if opk_x25519 == _ZERO_X25519_PUB:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="opk_x25519_pub_b64 must not be all-zero",
            )
        opk_mlkem = decode_b64_bytes(
            item.opk_mlkem_pub_b64,
            field_name="opk_mlkem_pub_b64",
            exact_len=MLKEM768_PUB_LEN,
        )
        if item.opk_id in seen_opk_ids:
            continue
        seen_opk_ids.add(item.opk_id)
        decoded_opks.append((item.opk_id, opk_x25519, opk_mlkem))

    sig_payload = build_prekey_sig_payload(
        payload.device_id,
        payload.signed_prekey_id,
        spk_x25519_pub,
        spk_mlkem_pub,
    )
    if not await sig_verify_async(
        device_key.ik_sig_pub,
        sig_payload,
        spk_sig,
        domain_prefix=PREKEY_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid spk_sig signature over signed prekey bundle",
        )

    now = datetime.now(UTC)
    existing_bundle = await db.get(UserPrekeyBundle, payload.device_id)
    if existing_bundle is None:
        db.add(
            UserPrekeyBundle(
                device_id=payload.device_id,
                user_id=auth.user.id,
                signed_prekey_id=payload.signed_prekey_id,
                spk_x25519_pub=spk_x25519_pub,
                spk_mlkem_pub=spk_mlkem_pub,
                spk_sig=spk_sig,
                updated_at=now,
            )
        )
    else:
        existing_bundle.signed_prekey_id = payload.signed_prekey_id
        existing_bundle.spk_x25519_pub = spk_x25519_pub
        existing_bundle.spk_mlkem_pub = spk_mlkem_pub
        existing_bundle.spk_sig = spk_sig
        existing_bundle.updated_at = now

    opk_added = 0
    if decoded_opks:
        existing_count = int(
            (
                await db.execute(
                    select(func.count())
                    .select_from(UserOneTimePrekey)
                    .where(UserOneTimePrekey.device_id == payload.device_id)
                )
            ).scalar_one()
            or 0
        )
        candidate_ids = [opk_id for opk_id, _x, _m in decoded_opks]
        existing_ids = set(
            (
                await db.execute(
                    select(UserOneTimePrekey.opk_id).where(
                        UserOneTimePrekey.device_id == payload.device_id,
                        UserOneTimePrekey.opk_id.in_(candidate_ids),
                    )
                )
            )
            .scalars()
            .all()
        )
        to_insert = [entry for entry in decoded_opks if entry[0] not in existing_ids]
        if existing_count + len(to_insert) > MAX_OPKS_PER_DEVICE:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"One-time prekey limit exceeded "
                    f"(max {MAX_OPKS_PER_DEVICE} stored per device)"
                ),
            )
        if to_insert:
            dialect = _get_dialect_name(db)
            if dialect == "sqlite":
                from sqlalchemy.dialects.sqlite import insert as dialect_insert
            else:
                from sqlalchemy.dialects.postgresql import insert as dialect_insert
            values = [
                {
                    "id": uuid4(),
                    "device_id": payload.device_id,
                    "user_id": auth.user.id,
                    "opk_id": opk_id,
                    "opk_x25519_pub": opk_x25519,
                    "opk_mlkem_pub": opk_mlkem,
                    "created_at": now,
                }
                for opk_id, opk_x25519, opk_mlkem in to_insert
            ]
            stmt = dialect_insert(UserOneTimePrekey).values(values).on_conflict_do_nothing(
                index_elements=[UserOneTimePrekey.device_id, UserOneTimePrekey.opk_id]
            )
            res = await db.execute(stmt)
            opk_added = int(res.rowcount or 0) if res.rowcount is not None else len(to_insert)

    await db.commit()
    opk_remaining = int(
        (
            await db.execute(
                select(func.count())
                .select_from(UserOneTimePrekey)
                .where(UserOneTimePrekey.device_id == payload.device_id)
            )
        ).scalar_one()
        or 0
    )
    return UploadPrekeysResponse(
        device_id=str(payload.device_id),
        signed_prekey_id=payload.signed_prekey_id,
        opk_added=opk_added,
        opk_remaining=opk_remaining,
    )


@router.get("/api/v1/keys/prekeys/me/count", response_model=PrekeyCountResponse)
async def get_my_prekey_count(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PrekeyCountResponse:
    """Return remaining OPK count and whether the caller device has an active SPK."""
    bundle = await db.get(UserPrekeyBundle, auth.device_id)
    has_spk = bundle is not None and bundle.user_id == auth.user.id
    opk_remaining = int(
        (
            await db.execute(
                select(func.count())
                .select_from(UserOneTimePrekey)
                .where(
                    UserOneTimePrekey.device_id == auth.device_id,
                    UserOneTimePrekey.user_id == auth.user.id,
                )
            )
        ).scalar_one()
        or 0
    )
    return PrekeyCountResponse(
        device_id=str(auth.device_id),
        opk_remaining=opk_remaining,
        has_signed_prekey=has_spk,
    )


@router.get("/api/v1/keys/prekeys/{user_id}", response_model=PrekeyBundlesResponse)
async def claim_user_prekeys(
    user_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PrekeyBundlesResponse:
    """Claim prekey bundles for ``user_id``'s active devices, consuming 1 OPK per device."""
    ensure_not_guest(auth)
    ensure_not_bot(auth)
    check_rate_limit(
        request,
        "prekeys_claim",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    target = await db.get(User, user_id)
    if target is None or target.status != "active" or target.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )
    if target.id != auth.user.id and await is_pair_blocked(db, auth.user.id, target.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_BLOCKED_DETAIL,
        )

    bundles = await _claim_user_prekey_bundles(db, target.id)
    await db.commit()
    return PrekeyBundlesResponse(user_id=str(target.id), bundles=bundles)


@router.get(
    "/api/v1/federation/users/{handle}/prekeys",
    response_model=PrekeyBundlesResponse,
)
async def s2s_claim_user_prekeys(
    handle: str,
    request: Request,
    requester: str | None = Query(default=None, max_length=320),
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> PrekeyBundlesResponse:
    """Signed S2S endpoint returning prekey bundles for a local active non-bot user."""
    verified = await verify_s2s_request(request, db, require_peered=False)
    check_rate_limit(
        request,
        "s2s_prekeys_claim_origin",
        limit=60,
        window_seconds=60,
        extra_key=verified.origin_domain,
    )
    allowed, deny_reason = await check_dm_domain_allowed(db, verified.origin_domain)
    if not allowed:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=deny_reason or "federation_denied",
        )

    if requester is None or not requester.strip():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="requester query parameter is required",
        )
    req_handle = requester.strip().lower()
    req_username, req_sep, req_domain = req_handle.partition("@")
    if (
        not req_sep
        or not req_username
        or "@" in req_domain
        or req_domain != verified.origin_domain
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Requester handle does not match origin domain",
        )

    local_domain = request.app.state.settings.home_domain.strip().lower()
    raw_handle = handle.strip().lower()
    if "@" in raw_handle:
        parts = raw_handle.split("@")
        if len(parts) != 2 or not parts[0] or parts[1] != local_domain:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="User not found",
            )
        uname = parts[0]
    else:
        uname = raw_handle

    target = (
        await db.execute(
            select(User).where(
                User.username == uname,
                User.is_remote.is_(False),
                User.is_bot.is_(False),
            )
        )
    ).scalar_one_or_none()
    if target is None or target.status != "active" or target.is_banned:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="User not found",
        )

    check_rate_limit(
        request,
        "s2s_prekeys_claim_target",
        limit=30,
        window_seconds=60,
        extra_key=str(target.id),
    )

    direct_block = (
        await db.execute(
            select(Friendship.id)
            .where(
                Friendship.user_id == target.id,
                Friendship.peer_handle == req_handle,
                Friendship.status == "blocked",
            )
            .limit(1)
        )
    ).scalar_one_or_none()
    if direct_block is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_BLOCKED_DETAIL,
        )
    shadow = (
        await db.execute(
            select(User).where(
                User.is_remote.is_(True),
                User.remote_username == req_username,
                User.home_domain == verified.origin_domain,
            )
        )
    ).scalar_one_or_none()
    if shadow is not None and await is_pair_blocked(db, target.id, shadow.id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=_BLOCKED_DETAIL,
        )

    bundles = await _claim_user_prekey_bundles(db, target.id)
    await db.commit()
    return PrekeyBundlesResponse(user_id=str(target.id), bundles=bundles)


@router.put(
    "/api/v1/channels/{channel_id}/retention",
    response_model=RetentionUpdateResponse,
)
async def update_channel_retention(
    channel_id: UUID,
    payload: RetentionUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RetentionUpdateResponse:
    """Set or disable disappearing message TTL for a non-DM channel (staff only)."""
    if auth.role not in STAFF_ROLES:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Only staff may update channel retention settings",
        )
    await ensure_staff_mfa_enrolled(db, auth)
    channel = await ensure_channel_access(
        db, channel_id, auth.user.id, scoped_channel_id=auth.scoped_channel_id
    )
    if channel.type == "dm":
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Use /api/v1/dms/{dm_id}/retention for direct messages",
        )

    channel.disappearing_ttl_seconds = payload.disappearing_ttl_seconds
    member_ids = await get_channel_member_ids(db, channel)
    await db.commit()
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            channel_id,
            member_ids,
            "retention_updated",
            {
                "channel_id": str(channel_id),
                "disappearing_ttl_seconds": payload.disappearing_ttl_seconds,
                "actor_user_id": str(auth.user.id),
            },
        )
    return RetentionUpdateResponse(
        channel_id=str(channel_id),
        disappearing_ttl_seconds=payload.disappearing_ttl_seconds,
    )


@router.put(
    "/api/v1/dms/{dm_id}/retention",
    response_model=RetentionUpdateResponse,
)
async def update_dm_retention(
    dm_id: UUID,
    payload: RetentionUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RetentionUpdateResponse:
    """Set or disable disappearing message TTL for a DM thread (active participant)."""
    ensure_not_guest(auth)
    ensure_not_bot(auth)
    dm_thread = await db.get(DmThread, dm_id)
    channel = await db.get(Channel, dm_id)
    if dm_thread is None or channel is None or channel.type != "dm":
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="DM thread not found",
        )
    participant = await db.get(DmParticipant, (dm_id, auth.user.id))
    if participant is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Not a participant in this DM thread",
        )
    await ensure_dm_not_blocked(db, channel, auth.user.id)

    dm_thread.disappearing_ttl_seconds = payload.disappearing_ttl_seconds
    channel.disappearing_ttl_seconds = payload.disappearing_ttl_seconds
    member_ids = set(
        (
            await db.execute(
                select(DmParticipant.user_id).where(DmParticipant.dm_thread_id == dm_id)
            )
        )
        .scalars()
        .all()
    )
    await db.commit()
    await db.close()

    ws_hub: AppWsHub | None = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.broadcast_channel(
            dm_id,
            member_ids,
            "retention_updated",
            {
                "channel_id": str(dm_id),
                "disappearing_ttl_seconds": payload.disappearing_ttl_seconds,
                "actor_user_id": str(auth.user.id),
            },
        )
    return RetentionUpdateResponse(
        channel_id=str(dm_id),
        disappearing_ttl_seconds=payload.disappearing_ttl_seconds,
    )


async def reap_expired_messages(
    app_state: Any,
    db_session_factory: Any,
    *,
    batch_size: int = _REAPER_BATCH_SIZE,
) -> dict[str, int]:
    """Hard-delete expired disappearing messages, unlink `.enc` blobs & notify WS."""
    if db_session_factory is None:
        return {"messages_expired": 0, "channels_affected": 0, "blobs_unlinked": 0}

    now = datetime.now(UTC)
    cfg = getattr(app_state, "settings", None)
    uploads_dir: Path | None = getattr(cfg, "uploads_dir", None)
    ws_hub: AppWsHub | None = getattr(app_state, "ws_hub", None)

    total_expired = 0
    total_blobs_unlinked = 0
    affected_channel_ids: set[UUID] = set()

    while True:
        paths_to_unlink: list[str] = []
        per_channel_msgs: dict[UUID, list[UUID]] = defaultdict(list)
        channel_members_map: dict[UUID, set[UUID] | None] = {}

        async with db_session_factory() as db:
            expired_rows = (
                await db.execute(
                    select(Message.id, Message.channel_id)
                    .where(
                        Message.expires_at.is_not(None),
                        Message.expires_at <= now,
                    )
                    .limit(batch_size)
                )
            ).all()
            if not expired_rows:
                break

            msg_ids = [row[0] for row in expired_rows]
            for mid, ch_id in expired_rows:
                per_channel_msgs[ch_id].append(mid)

            # Resolve channel member lists before commit/broadcast.
            if ws_hub is not None:
                for ch_id in per_channel_msgs:
                    ch_row = await db.get(Channel, ch_id)
                    if ch_row is not None:
                        channel_members_map[ch_id] = await get_channel_member_ids(db, ch_row)

            att_rows = (
                await db.execute(
                    select(
                        Attachment.id,
                        Attachment.storage_uuid_path,
                        Attachment.preview_uuid_path,
                    ).where(Attachment.message_id.in_(msg_ids))
                )
            ).all()
            for _att_id, storage_path, preview_path in att_rows:
                if storage_path:
                    paths_to_unlink.append(storage_path)
                if preview_path:
                    paths_to_unlink.append(preview_path)
            if att_rows:
                await db.execute(delete(Attachment).where(Attachment.message_id.in_(msg_ids)))

            await db.execute(delete(Poll).where(Poll.message_id.in_(msg_ids)))
            await db.execute(delete(MessageReaction).where(MessageReaction.message_id.in_(msg_ids)))
            await db.execute(delete(Message).where(Message.id.in_(msg_ids)))
            await db.commit()

        if uploads_dir is not None:
            for stored_path in paths_to_unlink:
                if await asyncio.to_thread(safe_unlink_upload, uploads_dir, stored_path):
                    total_blobs_unlinked += 1

        if ws_hub is not None:
            for ch_id, mids in per_channel_msgs.items():
                if ch_id not in channel_members_map:
                    continue
                await ws_hub.broadcast_channel(
                    ch_id,
                    channel_members_map[ch_id],
                    "messages_expired",
                    {
                        "channel_id": str(ch_id),
                        "message_ids": [str(mid) for mid in mids],
                    },
                )

        total_expired += len(msg_ids)
        affected_channel_ids.update(per_channel_msgs.keys())
        if len(expired_rows) < batch_size:
            break

    return {
        "messages_expired": total_expired,
        "channels_affected": len(affected_channel_ids),
        "blobs_unlinked": total_blobs_unlinked,
    }

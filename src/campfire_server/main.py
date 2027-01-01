"""FastAPI application factory for campfire-server (Phase 0 + Phase 1).

Core endpoints:
- ``GET /api/v1/info`` — pre-auth server discovery & Hybrid Ed25519+ML-DSA-65 identity key
- ``GET /healthz`` — service & LiveKit reachability probe (zero secret leakage)
- ``POST /api/v1/dev/livekit-token`` — Phase 0 dev-only 10-minute LiveKit JWT minter
  (registered ONLY when ``CAMPFIRE_DEV_MODE=true``)
- ``/api/v1/auth/*`` — registration, login-challenge, login, refresh rotation, recovery, admin-reset
- ``/api/v1/keys/*``, ``/api/v1/users/{id}/keys``, ``/api/v1/channels/{id}/keys`` — PQ key directory
- ``/api/v1/channels/*`` — channels, monotonic epochs, and PQ-wrapped CEK envelopes
- ``/api/v1/channels/{id}/messages`` — zero-plaintext ciphertext-only messages
- ``/api/v1/avatars/presets`` — strict allowlisted modular avatar recipes
- ``/api/v1/invites`` — owner/admin invite management
"""

from __future__ import annotations

import asyncio
import base64
import contextlib
import logging
import os
import re
import time
from contextlib import asynccontextmanager
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID

import httpx
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import JSONResponse
from livekit import api as livekit_api
from pydantic import BaseModel, Field
from sqlalchemy import delete, or_, select, text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.ext.asyncio import AsyncEngine

from campfire_server.config import Settings
from campfire_server.db.bootstrap import ensure_server_initialized
from campfire_server.db.models import (
    AccountClaimToken,
    Attachment,
    Channel,
    ChannelKeyEnvelope,
    CustomRoom,
    FederatedGuestGrant,
    FederationDirectoryCard,
    FederationDmOutbox,
    FederationReplayNonce,
    HearthSpark,
    HearthTrace,
    PasswordResetToken,
    RecoveryResetChallenge,
    ServerSettings,
    Session,
    UserIdentityKey,
)
from campfire_server.db.session import create_engine_and_sessionmaker
from campfire_server.federation.discovery import (
    checkin_to_nexus,
    sync_peer_directory_gossip,
)
from campfire_server.federation.service import (
    GuestEvictionPlan,
    execute_guest_eviction_post_commit,
    flush_federation_outbox,
)
from campfire_server.federation.transport import FederationClientProtocol, HttpFederationClient
from campfire_server.info_cache import InfoIconCache
from campfire_server.logging_config import configure_logging
from campfire_server.pqc import (
    HYBRID_SIG_PRIV_LEN,
    PQC_SUITE_VERSION,
    CryptoOverloadedError,
    HybridSigKeypair,
    decrypt_server_secret,
    encrypt_server_secret,
    get_pqc_backend,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_public_from_private,
)
from campfire_server.rooms import (
    DmCallManager,
    LiveKitService,
    LiveKitServiceProtocol,
    RoomManifestRegistry,
    RoomStateManager,
)
from campfire_server.rooms.manifests import manifest_from_custom_room
from campfire_server.routers import (
    admin,
    ai_agents,
    attachments,
    auth,
    avatars,
    bots,
    channels,
    custom_avatars,
    custom_rooms,
    discovery,
    dm_calls,
    dms,
    emojis,
    federation,
    friends,
    hearth,
    immortal,
    invites,
    jukebox,
    keys,
    messages,
    polls,
    portals_party,
    ratchet_prekeys,
    reactions,
    read_states,
    rooms,
    traces,
    users,
    webhooks,
    ws,
)
from campfire_server.security.deps import AuthSessionCache
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.smtp import is_smtp_configured
from campfire_server.ws_hub import AppWsHub

logger = logging.getLogger("campfire_server")

_SERVER_IDENTITY_PURPOSE = "server_sig_private_key"
_LIVEKIT_TOKEN_TTL_SECONDS = 600
_MAINTENANCE_INTERVAL_SECONDS = 900.0
_GUEST_REAPER_INTERVAL_SECONDS = 60.0
_MESSAGE_REAPER_INTERVAL_SECONDS = 60.0
_OUTBOX_TICK_INTERVAL_SECONDS = 15.0
_DISCOVERY_SYNC_INTERVAL_SECONDS = 1800.0
_DM_CALL_REAPER_INTERVAL_SECONDS = 5.0
_SCALE_CLEANUP_INTERVAL_SECONDS = 300.0
_WS_OVERFLOW_MAX_AGE_SECONDS = 3600.0
_HEALTHZ_CACHE_TTL_SECONDS = 3.0
_HEX_SHA384_RE = re.compile(r"^[0-9a-fA-F]{96}$")
_ROLE_TYPE = Literal["owner", "admin", "moderator", "member"]


class _VoucherCacheHeaderMiddleware:
    """Pure ASGI middleware emitting ``X-Campfire-Voucher-Cached`` on 2xx S2S responses."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict[str, Any], receive: Any, send: Any) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        async def _send_wrapper(message: dict[str, Any]) -> None:
            if message.get("type") == "http.response.start":
                status_code = int(message.get("status", 0))
                state = scope.get("state") or {}
                exp = state.get("voucher_cached_until")
                if 200 <= status_code < 300 and isinstance(exp, int) and exp > 0:
                    headers = list(message.get("headers") or [])
                    headers.append((b"x-campfire-voucher-cached", str(exp).encode("ascii")))
                    message = {**message, "headers": headers}
            await send(message)

        await self.app(scope, receive, _send_wrapper)


class SceneInfo(BaseModel):
    scene_id: str
    display_name: str
    renderer: Literal["3d", "2d"]
    theme_tag: str
    max_occupants: int
    tile_size: int | None = None
    mood_preset: str | None = None
    scene_source: str = "builtin"
    scene_sha384: str | None = None
    workshop_id: str | None = None


class ServerInfoResponse(BaseModel):
    server_version: str
    api_version: str
    min_client_version: str
    pqc_suite_version: str
    server_sig_public_key: str
    server_sig_fingerprint_sha384: str
    community_name: str
    home_domain: str = "campfire.local"
    federation_enabled: bool = True
    dm_federation_policy: Literal[
        "local_only", "peered_only", "constellation", "open"
    ] = "peered_only"
    allow_contact_card_dms: bool = False
    constellation_nexus_ids: list[str] = Field(default_factory=list)
    s2s_intro_pow_difficulty_bits: int = 0
    require_invite: bool
    max_stream_bitrate_kbps: int = 6000
    max_concurrent_streams: int = 4
    capabilities: list[str]
    scene_ids: list[str]
    scenes: list[SceneInfo] = Field(default_factory=list)
    default_campfire_scene_id: str = "retro_forest_camp_2d_v1"
    ai_agents_enabled: bool = False
    has_server_icon: bool = False
    icon_sha256: str | None = None
    community_id: str | None = None
    quorum_threshold: int | None = None
    quorum_seq: int = 0
    latest_migration_cert: dict[str, Any] | None = None


class HealthChecks(BaseModel):
    app: Literal["ok"]
    livekit: Literal["ok", "unreachable", "unconfigured"]


class HealthResponse(BaseModel):
    status: Literal["ok", "degraded"]
    checks: HealthChecks


class DevLiveKitTokenRequest(BaseModel):
    channel_id: UUID
    user_id: UUID
    device_id: UUID
    display_name: Annotated[str, Field(min_length=1, max_length=64)]
    ik_fingerprint: Annotated[str, Field(min_length=96, max_length=96)]
    role: _ROLE_TYPE = "member"
    current_key_epoch: Annotated[int, Field(ge=1)] = 1


class DevLiveKitTokenResponse(BaseModel):
    livekit_url: str
    token: str
    room_name: str
    expires_in_seconds: int
    current_key_epoch: int


def _load_or_create_server_identity(settings: Settings) -> HybridSigKeypair:
    """Load persistent encrypted Hybrid Ed25519+ML-DSA-65 server identity key, or generate one."""
    key_path: Path | None = settings.server_key_path
    if key_path is None:
        return sig_keygen()

    if key_path.exists():
        encrypted = key_path.read_bytes()
        priv_bytes = decrypt_server_secret(
            settings.secret_key_bytes,
            _SERVER_IDENTITY_PURPOSE,
            encrypted,
        )
        if len(priv_bytes) != HYBRID_SIG_PRIV_LEN:
            raise RuntimeError("Corrupted server identity key length")
        pub_bytes = sig_public_from_private(priv_bytes)
        return HybridSigKeypair(public_key=pub_bytes, private_key=priv_bytes)

    keypair = sig_keygen()
    encrypted = encrypt_server_secret(
        settings.secret_key_bytes,
        _SERVER_IDENTITY_PURPOSE,
        keypair.private_key,
    )
    key_path.parent.mkdir(parents=True, exist_ok=True)
    tmp_path = key_path.with_suffix(key_path.suffix + ".tmp")
    fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(encrypted)
    except Exception:
        if tmp_path.exists():
            tmp_path.unlink(missing_ok=True)
        raise
    os.replace(tmp_path, key_path)
    return keypair


async def _probe_livekit_health(
    client: httpx.AsyncClient,
    internal_url: str | None,
    timeout_s: float,
) -> Literal["ok", "unreachable", "unconfigured"]:
    if not internal_url:
        return "unconfigured"
    probe_url = internal_url.rstrip("/") + "/"
    try:
        resp = await client.get(probe_url, timeout=timeout_s)
        if resp.status_code < 500:
            return "ok"
        return "unreachable"
    except httpx.HTTPError:
        return "unreachable"


async def _batch_delete_by_pk(
    session_factory: Any,
    model: Any,
    predicate: Any,
    *,
    batch_size: int,
) -> int:
    total = 0
    while True:
        async with session_factory() as db:
            ids = (
                await db.execute(select(model.id).where(predicate).limit(batch_size))
            ).scalars().all()
            if not ids:
                break
            result = await db.execute(delete(model).where(model.id.in_(ids)))
            await db.commit()
            deleted = int(result.rowcount or len(ids))
            total += deleted
            if len(ids) < batch_size:
                break
    return total


async def run_maintenance_sweep(
    session_factory: Any,
    uploads_dir: Path,
    room_state: RoomStateManager | None,
    *,
    batch_size: int = 5000,
) -> dict[str, int]:
    """Purge expired sessions/tokens/orphan uploads and prune idle in-memory rooms."""
    now = datetime.now(UTC)
    revoked_cutoff = now - timedelta(days=7)
    token_used_cutoff = now - timedelta(days=1)
    orphan_cutoff = now - timedelta(hours=24)

    sessions_deleted = 0
    recovery_challenges_deleted = 0
    password_reset_tokens_deleted = 0
    account_claim_tokens_deleted = 0
    federation_nonces_deleted = 0
    federation_outbox_deleted = 0
    directory_cards_deleted = 0
    expired_sparks_deleted = 0
    expired_traces_deleted = 0
    orphan_attachments_deleted = 0
    outbox_delivered_cutoff = now - timedelta(days=7)
    outbox_failed_cutoff = now - timedelta(days=30)

    if session_factory is not None:
        sessions_deleted = await _batch_delete_by_pk(
            session_factory,
            Session,
            or_(Session.expires_at < now, Session.revoked_at < revoked_cutoff),
            batch_size=batch_size,
        )
        recovery_challenges_deleted = await _batch_delete_by_pk(
            session_factory,
            RecoveryResetChallenge,
            or_(
                RecoveryResetChallenge.expires_at < now,
                RecoveryResetChallenge.used_at < token_used_cutoff,
            ),
            batch_size=batch_size,
        )
        password_reset_tokens_deleted = await _batch_delete_by_pk(
            session_factory,
            PasswordResetToken,
            or_(
                PasswordResetToken.expires_at < now,
                PasswordResetToken.used_at < token_used_cutoff,
            ),
            batch_size=batch_size,
        )
        account_claim_tokens_deleted = await _batch_delete_by_pk(
            session_factory,
            AccountClaimToken,
            or_(
                AccountClaimToken.expires_at < now,
                AccountClaimToken.used_at < token_used_cutoff,
            ),
            batch_size=batch_size,
        )
        async with session_factory() as db:
            nonce_res = await db.execute(
                delete(FederationReplayNonce).where(
                    FederationReplayNonce.expires_at < now
                )
            )
            await db.commit()
            federation_nonces_deleted = int(nonce_res.rowcount or 0)
            dir_res = await db.execute(
                delete(FederationDirectoryCard).where(
                    FederationDirectoryCard.expires_at < now
                )
            )
            await db.commit()
            directory_cards_deleted = int(dir_res.rowcount or 0)
            spark_res = await db.execute(
                delete(HearthSpark).where(HearthSpark.expires_at <= now)
            )
            await db.commit()
            expired_sparks_deleted = int(spark_res.rowcount or 0)
        federation_outbox_deleted = await _batch_delete_by_pk(
            session_factory,
            FederationDmOutbox,
            or_(
                (FederationDmOutbox.status == "delivered")
                & (FederationDmOutbox.updated_at < outbox_delivered_cutoff),
                (FederationDmOutbox.status == "failed")
                & (FederationDmOutbox.updated_at < outbox_failed_cutoff),
            ),
            batch_size=batch_size,
        )

        while True:
            async with session_factory() as db:
                rows = (
                    await db.execute(
                        select(
                            Attachment.id,
                            Attachment.storage_uuid_path,
                            Attachment.preview_uuid_path,
                        )
                        .where(
                            Attachment.message_id.is_(None),
                            Attachment.created_at < orphan_cutoff,
                        )
                        .limit(batch_size)
                    )
                ).all()
                if not rows:
                    break
                ids = [row[0] for row in rows]
                paths_to_unlink: list[str] = []
                for _att_id, storage_path, preview_path in rows:
                    if storage_path:
                        paths_to_unlink.append(storage_path)
                    if preview_path:
                        paths_to_unlink.append(preview_path)
                result = await db.execute(delete(Attachment).where(Attachment.id.in_(ids)))
                await db.commit()
                orphan_attachments_deleted += int(result.rowcount or len(ids))

            for stored_path in paths_to_unlink:
                await asyncio.to_thread(
                    attachments.safe_unlink_upload,
                    uploads_dir,
                    stored_path,
                )
            if len(rows) < batch_size:
                break

        while True:
            async with session_factory() as db:
                trace_rows = (
                    await db.execute(
                        select(HearthTrace.id, HearthTrace.storage_uuid_path)
                        .where(HearthTrace.expires_at <= now)
                        .limit(batch_size)
                    )
                ).all()
                if not trace_rows:
                    break
                trace_ids = [row[0] for row in trace_rows]
                trace_paths_to_unlink = [row[1] for row in trace_rows if row[1]]
                trace_res = await db.execute(
                    delete(HearthTrace).where(HearthTrace.id.in_(trace_ids))
                )
                await db.commit()
                expired_traces_deleted += int(trace_res.rowcount or len(trace_ids))

            for stored_path in trace_paths_to_unlink:
                await asyncio.to_thread(
                    attachments.safe_unlink_upload,
                    uploads_dir,
                    stored_path,
                )
            if len(trace_rows) < batch_size:
                break

    rooms_pruned = await room_state.prune_idle_rooms() if room_state is not None else 0
    expired_dm_leases_deleted = 0
    from campfire_server.db.models import FederatedDmLease

    async with session_factory() as db:
        lease_res = await db.execute(
            delete(FederatedDmLease).where(
                FederatedDmLease.expires_at.is_not(None),
                FederatedDmLease.expires_at <= now,
            )
        )
        expired_dm_leases_deleted = int(lease_res.rowcount or 0)
        await db.commit()
    return {
        "sessions_deleted": sessions_deleted,
        "recovery_challenges_deleted": recovery_challenges_deleted,
        "password_reset_tokens_deleted": password_reset_tokens_deleted,
        "account_claim_tokens_deleted": account_claim_tokens_deleted,
        "federation_nonces_deleted": federation_nonces_deleted,
        "federation_outbox_deleted": federation_outbox_deleted,
        "directory_cards_deleted": directory_cards_deleted,
        "expired_sparks_deleted": expired_sparks_deleted,
        "expired_traces_deleted": expired_traces_deleted,
        "expired_dm_leases_deleted": expired_dm_leases_deleted,
        "orphan_attachments_deleted": orphan_attachments_deleted,
        "rooms_pruned": rooms_pruned,
    }


async def reap_expired_guest_grants(
    app_state: Any,
    session_factory: Any,
) -> dict[str, int]:
    """Expire stale ``FederatedGuestGrant`` rows, purge envelopes, evict LiveKit & rotate CEK."""
    from campfire_server.routers.federation import prune_expired_guest_channel_scopes

    prune_expired_guest_channel_scopes(app_state)
    if session_factory is None:
        return {"grants_expired": 0, "channels_affected": 0}
    now = datetime.now(UTC)
    plan = GuestEvictionPlan()
    per_ch_users: dict[UUID, set[UUID]] = {}
    users_with_remaining_grants: set[UUID] = set()
    expired_count = 0

    async with session_factory() as db:
        expired_grants = list(
            (
                await db.execute(
                    select(FederatedGuestGrant).where(FederatedGuestGrant.expires_at <= now)
                )
            ).scalars().all()
        )
        if not expired_grants:
            return {"grants_expired": 0, "channels_affected": 0}

        expired_count = len(expired_grants)
        affected_ch_ids: set[UUID] = set()
        expired_user_ids: set[UUID] = set()
        for grant in expired_grants:
            affected_ch_ids.add(grant.channel_id)
            expired_user_ids.add(grant.user_id)
            per_ch_users.setdefault(grant.channel_id, set()).add(grant.user_id)
            await db.delete(grant)

        if expired_user_ids:
            rem_rows = (
                await db.execute(
                    select(FederatedGuestGrant.user_id).where(
                        FederatedGuestGrant.user_id.in_(expired_user_ids),
                        FederatedGuestGrant.expires_at > now,
                    )
                )
            ).scalars().all()
            users_with_remaining_grants = set(rem_rows)

        for ch_id, uids in per_ch_users.items():
            guest_dev_ids = list(
                (
                    await db.execute(
                        select(UserIdentityKey.device_id).where(
                            UserIdentityKey.user_id.in_(uids)
                        )
                    )
                ).scalars().all()
            )
            if guest_dev_ids:
                await db.execute(
                    delete(ChannelKeyEnvelope).where(
                        ChannelKeyEnvelope.channel_id == ch_id,
                        ChannelKeyEnvelope.recipient_device_id.in_(guest_dev_ids),
                    )
                )

        if affected_ch_ids:
            ch_rows = list(
                (await db.execute(select(Channel).where(Channel.id.in_(affected_ch_ids))))
                .scalars()
                .all()
            )
            for ch in ch_rows:
                ch.cek_rotation_pending = True
                plan.affected_channels.append((ch.id, int(ch.current_key_epoch)))

        await db.commit()

    plan.per_channel_users = per_ch_users
    plan.revoked_user_ids = sorted(
        {uid for uids in per_ch_users.values() for uid in uids},
        key=str,
    )
    await execute_guest_eviction_post_commit(
        app_state,
        plan,
        reason="guest_grant_expired",
        disconnect_users=False,
    )
    ws_hub = getattr(app_state, "ws_hub", None)
    if ws_hub is not None:
        for uid in plan.revoked_user_ids:
            if uid not in users_with_remaining_grants:
                if hasattr(ws_hub, "aclear_guest_channels"):
                    await ws_hub.aclear_guest_channels(uid)
                else:
                    ws_hub.clear_guest_channels(uid)
    return {
        "grants_expired": expired_count,
        "channels_affected": len(plan.affected_channels),
    }


async def cleanup_postgres_scale_tables(
    session_factory: Any,
    *,
    overflow_max_age_seconds: float = _WS_OVERFLOW_MAX_AGE_SECONDS,
) -> dict[str, int]:
    """Reap expired ``distributed_rate_limits``, ``ws_pubsub_overflow``, and ``gscope:*`` rows."""
    if session_factory is None:
        return {"rate_limits_deleted": 0, "ws_overflow_deleted": 0, "gscopes_deleted": 0}
    from campfire_server.scale import PostgresRateLimiter, PostgresRoomBackend, PostgresWsFanout

    rl_deleted = await PostgresRateLimiter(session_factory).cleanup_expired()
    overflow_deleted = await PostgresWsFanout(session_factory).cleanup_overflow(
        max_age_seconds=overflow_max_age_seconds
    )
    gscopes_deleted = 0
    rb = PostgresRoomBackend(session_factory)
    now = datetime.now(UTC)
    for gkey in await rb.list_keys("gscope:"):
        raw = await rb.get_room(gkey)
        if not raw or "expires_at" not in raw:
            await rb.delete_room(gkey)
            gscopes_deleted += 1
            continue
        try:
            exp = datetime.fromisoformat(str(raw["expires_at"]))
            if exp.tzinfo is None:
                exp = exp.replace(tzinfo=UTC)
            if exp <= now:
                await rb.delete_room(gkey)
                gscopes_deleted += 1
        except ValueError:
            await rb.delete_room(gkey)
            gscopes_deleted += 1
    return {
        "rate_limits_deleted": rl_deleted,
        "ws_overflow_deleted": overflow_deleted,
        "gscopes_deleted": gscopes_deleted,
    }


reap_expired_messages = ratchet_prekeys.reap_expired_messages


def create_app(
    settings: Settings | None = None,
    *,
    session_factory: Any = None,
    livekit_service: LiveKitServiceProtocol | None = None,
    room_manifests: RoomManifestRegistry | None = None,
    room_state: RoomStateManager | None = None,
    ws_hub: AppWsHub | None = None,
    federation_client: FederationClientProtocol | None = None,
    dm_calls_manager: DmCallManager | None = None,
) -> FastAPI:
    """Construct the FastAPI application with optional injected services."""
    cfg = settings or Settings()
    configure_logging(cfg.log_level)

    # Eagerly verify OpenSSL 3.5+ PQC support at startup.
    backend = get_pqc_backend()
    server_identity = _load_or_create_server_identity(cfg)
    server_pub_b64 = base64.b64encode(server_identity.public_key).decode("ascii")
    server_fp_hex = sig_fingerprint_sha384(server_identity.public_key).hex()

    db_engine: AsyncEngine | None = None
    active_session_factory = session_factory
    if active_session_factory is None and "database_url" in cfg.model_fields_set:
        db_engine, active_session_factory = create_engine_and_sessionmaker(
            cfg.database_url,
            pool_size=cfg.db_pool_size,
            max_overflow=cfg.db_max_overflow,
        )

    @asynccontextmanager
    async def lifespan(app: FastAPI):
        app.state.started_at = time.monotonic()
        if active_session_factory is not None:
            try:
                async with active_session_factory() as db_session:
                    await ensure_server_initialized(
                        db_session,
                        cfg,
                        server_identity.public_key,
                        room_manifests=app.state.room_manifests,
                    )
            except (SQLAlchemyError, OSError) as exc:
                logger.warning(
                    "database bootstrap skipped at startup; run migrations if pending",
                    extra={"error": type(exc).__name__},
                )
            try:
                async with active_session_factory() as db_session:
                    custom_rows = (
                        await db_session.execute(
                            select(CustomRoom).order_by(CustomRoom.scene_id.asc())
                        )
                    ).scalars().all()
                    for custom_row in custom_rows:
                        try:
                            app.state.room_manifests.register_custom_manifest(
                                manifest_from_custom_room(custom_row)
                            )
                        except ValueError as exc:
                            logger.warning(
                                "skipping invalid custom room manifest at startup",
                                extra={
                                    "scene_id": custom_row.scene_id,
                                    "error": str(exc),
                                },
                            )
            except (SQLAlchemyError, OSError) as exc:
                logger.warning(
                    "custom room manifest load skipped at startup; run migrations if pending",
                    extra={"error": type(exc).__name__},
                )

        maintenance_task: asyncio.Task[None] | None = None
        guest_reaper_task: asyncio.Task[None] | None = None
        message_reaper_task: asyncio.Task[None] | None = None
        outbox_task: asyncio.Task[None] | None = None
        discovery_task: asyncio.Task[None] | None = None
        constellation_task: asyncio.Task[None] | None = None
        dm_call_reaper_task: asyncio.Task[None] | None = None
        scale_cleanup_task: asyncio.Task[None] | None = None

        async def _maintenance_loop() -> None:
            while True:
                await asyncio.sleep(_MAINTENANCE_INTERVAL_SECONDS)
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "maintenance", ttl_seconds=max(60.0, _MAINTENANCE_INTERVAL_SECONDS * 2)
                    ):
                        continue
                    summary = await run_maintenance_sweep(
                        app.state.db_session_factory,
                        cfg.uploads_dir,
                        app.state.room_state,
                    )
                    outbox_summary = await flush_federation_outbox(
                        app.state,
                        app.state.db_session_factory,
                    )
                    summary.update({f"outbox_{k}": v for k, v in outbox_summary.items()})
                    logger.info("maintenance sweep completed", extra=summary)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "maintenance sweep failed",
                        extra={"error": type(exc).__name__},
                    )

        async def _guest_reaper_loop() -> None:
            while True:
                await asyncio.sleep(_GUEST_REAPER_INTERVAL_SECONDS)
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "guest_reaper", ttl_seconds=max(60.0, _GUEST_REAPER_INTERVAL_SECONDS * 2)
                    ):
                        continue
                    reap_summary = await reap_expired_guest_grants(
                        app.state,
                        app.state.db_session_factory,
                    )
                    if reap_summary["grants_expired"] > 0:
                        logger.info("expired guest grants reaped", extra=reap_summary)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "guest expiry reaper failed",
                        extra={"error": type(exc).__name__},
                    )

        async def _message_reaper_loop() -> None:
            while True:
                await asyncio.sleep(_MESSAGE_REAPER_INTERVAL_SECONDS)
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "message_reaper",
                        ttl_seconds=max(60.0, _MESSAGE_REAPER_INTERVAL_SECONDS * 2),
                    ):
                        continue
                    reap_summary = await reap_expired_messages(
                        app.state,
                        app.state.db_session_factory,
                    )
                    if (
                        reap_summary["messages_expired"] > 0
                        or reap_summary.get("queue_messages_purged", 0) > 0
                    ):
                        logger.info("expired disappearing messages reaped", extra=reap_summary)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "message expiry reaper failed",
                        extra={"error": type(exc).__name__},
                    )

        async def _outbox_tick_loop() -> None:
            while True:
                await asyncio.sleep(_OUTBOX_TICK_INTERVAL_SECONDS)
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "outbox_tick", ttl_seconds=max(30.0, _OUTBOX_TICK_INTERVAL_SECONDS * 2)
                    ):
                        continue
                    db_factory = app.state.db_session_factory
                    if db_factory is None:
                        continue
                    now = datetime.now(UTC)
                    async with db_factory() as db_session:
                        due_id = (
                            await db_session.execute(
                                select(FederationDmOutbox.id)
                                .where(
                                    FederationDmOutbox.status == "pending",
                                    FederationDmOutbox.next_attempt_at <= now,
                                )
                                .limit(1)
                            )
                        ).scalar_one_or_none()
                    if due_id is not None:
                        await flush_federation_outbox(app.state, db_factory)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "federation outbox tick failed",
                        extra={"error": type(exc).__name__},
                    )

        async def _discovery_loop() -> None:
            while True:
                await asyncio.sleep(_DISCOVERY_SYNC_INTERVAL_SECONDS)
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "discovery_sync",
                        ttl_seconds=max(120.0, _DISCOVERY_SYNC_INTERVAL_SECONDS * 2),
                    ):
                        continue
                    db_factory = app.state.db_session_factory
                    if db_factory is None:
                        continue
                    async with db_factory() as db_session:
                        s_cfg = await db_session.get(ServerSettings, 1)
                        hub_urls: set[str] = set()
                        if s_cfg is not None and s_cfg.nexus_url:
                            from campfire_server.db.models import FederationConstellation

                            rows = (
                                await db_session.execute(select(FederationConstellation.nexus_url))
                            ).scalars().all()
                            hub_urls = {str(u).strip().rstrip("/").lower() for u in rows if u}
                    if s_cfg is None:
                        continue
                    if s_cfg.federation_enabled and s_cfg.discovery_gossip_enabled:
                        await sync_peer_directory_gossip(app.state, db_factory)
                    legacy_url = (s_cfg.nexus_url or "").strip().rstrip("/").lower()
                    if (
                        legacy_url
                        and legacy_url not in hub_urls
                        and (
                            (s_cfg.federation_enabled and s_cfg.nexus_list_publicly)
                            or s_cfg.telemetry_opt_in
                        )
                    ):
                        await checkin_to_nexus(app.state, db_factory)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "discovery periodic task failed",
                        extra={"error": type(exc).__name__},
                    )

        async def _constellation_sync_loop() -> None:
            from campfire_server.federation.constellation import sync_constellation_hubs

            first_tick = True
            while True:
                if not first_tick:
                    await asyncio.sleep(300)
                first_tick = False
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "constellation_sync", ttl_seconds=600.0
                    ):
                        continue
                    db_factory = app.state.db_session_factory
                    if db_factory is None:
                        continue
                    await sync_constellation_hubs(app.state, db_factory)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "constellation sync task failed",
                        extra={"error": type(exc).__name__},
                    )

        async def _dm_call_reaper_loop() -> None:
            from campfire_server.db.models import DmParticipant, User, effective_username
            from campfire_server.routers.dm_calls import cleanup_ended_dm_call

            while True:
                await asyncio.sleep(_DM_CALL_REAPER_INTERVAL_SECONDS)
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "dm_call_reaper",
                        ttl_seconds=max(30.0, _DM_CALL_REAPER_INTERVAL_SECONDS * 2),
                    ):
                        continue
                    expired_calls = await app.state.dm_calls.expire_stale_rings()
                    if not expired_calls:
                        continue
                    db_factory = app.state.db_session_factory
                    for call in expired_calls:
                        local_user_ids = list(call.accepted_user_ids | call.ringing_user_ids)
                        remote_info: tuple[str, str, str] | None = None
                        if db_factory is not None:
                            async with db_factory() as db_session:
                                members = (
                                    await db_session.execute(
                                        select(User)
                                        .join(DmParticipant, DmParticipant.user_id == User.id)
                                        .where(DmParticipant.dm_thread_id == call.dm_id)
                                    )
                                ).scalars().all()
                                local_user_ids = [m.id for m in members if not m.is_remote]
                                remote_peer = next((m for m in members if m.is_remote), None)
                                if remote_peer is not None:
                                    remote_info = (
                                        remote_peer.home_domain.strip().lower(),
                                        call.initiator_handle,
                                        effective_username(remote_peer).lower(),
                                    )
                        is_ring_timeout = call.status == "ringing"
                        await cleanup_ended_dm_call(
                            app.state,
                            db_factory,
                            call,
                            local_user_ids=local_user_ids,
                            remote_peer_info=remote_info,
                            extra_event_types=["dm_call_timeout"] if is_ring_timeout else None,
                            reason="timeout" if is_ring_timeout else "lease_expired",
                            s2s_action="timeout" if is_ring_timeout else "end",
                            notify_remote=call.is_federated and remote_info is not None,
                        )
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "dm call ring reaper failed",
                        extra={"error": type(exc).__name__},
                    )

        async def _scale_cleanup_loop() -> None:
            while True:
                await asyncio.sleep(_SCALE_CLEANUP_INTERVAL_SECONDS)
                try:
                    if not await app.state.leader_election.try_acquire_or_renew(
                        "scale_cleanup",
                        ttl_seconds=max(120.0, _SCALE_CLEANUP_INTERVAL_SECONDS * 2),
                    ):
                        continue
                    cleanup_summary = await cleanup_postgres_scale_tables(
                        app.state.db_session_factory
                    )
                    if (
                        cleanup_summary["rate_limits_deleted"] > 0
                        or cleanup_summary["ws_overflow_deleted"] > 0
                    ):
                        logger.info("postgres scale tables cleaned", extra=cleanup_summary)
                except asyncio.CancelledError:
                    raise
                except Exception as exc:
                    logger.warning(
                        "postgres scale cleanup failed",
                        extra={"error": type(exc).__name__},
                    )

        async with httpx.AsyncClient() as http_client:
            app.state.http_client = http_client
            start_fanout = getattr(app.state.ws_hub, "start_fanout", None)
            if callable(start_fanout):
                await start_fanout()
            dm_call_reaper_task = asyncio.create_task(
                _dm_call_reaper_loop(),
                name="campfire-dm-call-reaper",
            )
            if active_session_factory is not None:
                maintenance_task = asyncio.create_task(
                    _maintenance_loop(),
                    name="campfire-maintenance-reaper",
                )
                guest_reaper_task = asyncio.create_task(
                    _guest_reaper_loop(),
                    name="campfire-guest-expiry-reaper",
                )
                message_reaper_task = asyncio.create_task(
                    _message_reaper_loop(),
                    name="campfire-message-expiry-reaper",
                )
                outbox_task = asyncio.create_task(
                    _outbox_tick_loop(),
                    name="campfire-federation-outbox",
                )
                discovery_task = asyncio.create_task(
                    _discovery_loop(),
                    name="campfire-discovery-sync",
                )
                constellation_task = asyncio.create_task(
                    _constellation_sync_loop(),
                    name="campfire-constellation-sync",
                )
                if cfg.scale_backend == "postgres":
                    scale_cleanup_task = asyncio.create_task(
                        _scale_cleanup_loop(),
                        name="campfire-scale-cleanup",
                    )
            logger.info(
                "campfire-server started",
                extra={
                    "server_version": cfg.server_version,
                    "pqc_suite_version": PQC_SUITE_VERSION,
                    "openssl_version": backend.version,
                    "server_sig_fingerprint_sha384": server_fp_hex,
                    "dev_mode": cfg.dev_mode,
                    "db_configured": active_session_factory is not None,
                },
            )
            try:
                yield
            finally:
                for bg_task in (
                    maintenance_task,
                    guest_reaper_task,
                    message_reaper_task,
                    outbox_task,
                    discovery_task,
                    constellation_task,
                    dm_call_reaper_task,
                    scale_cleanup_task,
                ):
                    if bg_task is not None:
                        bg_task.cancel()
                        with contextlib.suppress(asyncio.CancelledError):
                            await bg_task

                stop_fanout = getattr(app.state.ws_hub, "stop_fanout", None)
                if callable(stop_fanout):
                    await stop_fanout()

        for resource_attr in ("leader_election", "distributed_rate_limiter", "room_backend"):
            resource = getattr(app.state, resource_attr, None)
            aclose = getattr(resource, "aclose", None)
            if callable(aclose):
                await aclose()

        fed_aclose = getattr(app.state.federation_client, "aclose", None)
        if callable(fed_aclose):
            await fed_aclose()

        lk_aclose = getattr(app.state.livekit_service, "aclose", None)
        if callable(lk_aclose):
            await lk_aclose()

        if db_engine is not None:
            await db_engine.dispose()

    app = FastAPI(
        title="Campfire Server",
        version=cfg.server_version,
        docs_url="/api/docs" if cfg.dev_mode else None,
        redoc_url=None,
        openapi_url="/api/openapi.json" if cfg.dev_mode else None,
        lifespan=lifespan,
    )
    app.state.settings = cfg
    app.state.started_at = time.monotonic()
    app.state.server_identity = server_identity
    app.state.server_sig_public_key_b64 = server_pub_b64
    app.state.server_sig_fingerprint_sha384 = server_fp_hex
    app.state.db_engine = db_engine
    app.state.db_session_factory = active_session_factory
    from campfire_server.scale import InMemoryLeaderElection

    dist_rate_limiter: Any | None = None
    room_backend: Any | None = None
    ws_fanout_backend: Any | None = None
    leader_election: Any = InMemoryLeaderElection()
    if cfg.scale_backend == "redis":
        redis_url_val = cfg.redis_url.get_secret_value().strip() if cfg.redis_url else ""
        if not redis_url_val:
            raise ValueError("CAMPFIRE_REDIS_URL is required when CAMPFIRE_SCALE_BACKEND=redis")

    if cfg.scale_backend == "postgres" and active_session_factory is not None:
        from campfire_server.scale import (
            PostgresLeaderElection,
            PostgresRateLimiter,
            PostgresRoomBackend,
            PostgresWsFanout,
        )

        dist_rate_limiter = PostgresRateLimiter(active_session_factory)
        room_backend = PostgresRoomBackend(active_session_factory)
        leader_election = PostgresLeaderElection(
            active_session_factory,
            worker_id=cfg.worker_id,
            room_backend=room_backend,
        )
        ws_fanout_backend = PostgresWsFanout(
            active_session_factory,
            worker_id=cfg.worker_id,
        )
    elif cfg.scale_backend == "redis":
        from campfire_server.scale import (
            RedisLeaderElection,
            RedisRateLimiter,
            RedisRoomBackend,
            RedisWsFanout,
        )

        redis_url_val = cfg.redis_url.get_secret_value().strip() if cfg.redis_url else ""
        dist_rate_limiter = RedisRateLimiter(redis_url_val)
        room_backend = RedisRoomBackend(redis_url_val)
        leader_election = RedisLeaderElection(redis_url_val, worker_id=cfg.worker_id)
        ws_fanout_backend = RedisWsFanout(
            redis_url_val,
            worker_id=cfg.worker_id,
        )

    app.state.rate_limiter = SlidingWindowRateLimiter()
    app.state.distributed_rate_limiter = dist_rate_limiter
    app.state.room_backend = room_backend
    app.state.leader_election = leader_election
    app.state.auth_cache = AuthSessionCache()
    from campfire_server.federation.constellation import (
        ConstellationVoucherSessionCache,
        OutboundVoucherSessionCache,
    )

    app.state.inbound_voucher_sessions = ConstellationVoucherSessionCache()
    app.state.outbound_voucher_sessions = OutboundVoucherSessionCache()
    app.add_middleware(_VoucherCacheHeaderMiddleware)
    app.state.info_icon_cache = InfoIconCache()
    app.state.healthz_cache = None
    app.state.healthz_lock_by_loop = {}
    app.state.room_manifests = room_manifests or RoomManifestRegistry(cfg.room_manifests_dir)
    app.state.room_state = room_state or RoomStateManager(backend=room_backend)
    app.state.dm_calls = dm_calls_manager or DmCallManager(backend=room_backend)
    app.state.campfire_lit_state = hearth.CampfireLitTracker()
    app.state.ws_hub = ws_hub or AppWsHub(fanout_backend=ws_fanout_backend)
    if hasattr(app.state.ws_hub, "set_auth_cache"):
        app.state.ws_hub.set_auth_cache(app.state.auth_cache)
    if active_session_factory is not None and hasattr(app.state.ws_hub, "set_member_resolver"):

        async def _resolve_channel_members(channel_id_str: str) -> set[str] | None:
            from campfire_server.db.models import ChannelMember

            try:
                cid = UUID(channel_id_str)
            except ValueError:
                return None
            async with active_session_factory() as db_session:
                rows = (
                    await db_session.execute(
                        select(ChannelMember.user_id).where(ChannelMember.channel_id == cid)
                    )
                ).scalars().all()
                return {str(uid).lower() for uid in rows}

        app.state.ws_hub.set_member_resolver(_resolve_channel_members)
    if hasattr(app.state.ws_hub, "set_activity_cleared_callback"):

        async def _on_disconnect_activity_cleared(
            user_id_str: str,
            prev_audience: set[str],
        ) -> None:
            try:
                uid = UUID(user_id_str)
            except ValueError:
                return
            await ws._broadcast_activity_cleared(
                app,
                app.state.ws_hub,
                uid,
                prev_audience=prev_audience,
            )

        app.state.ws_hub.set_activity_cleared_callback(_on_disconnect_activity_cleared)
    app.state.livekit_service = livekit_service or LiveKitService(cfg)
    app.state.federation_client = federation_client or HttpFederationClient()

    @app.exception_handler(CryptoOverloadedError)
    async def _crypto_overloaded_handler(
        _request: Request,
        _exc: CryptoOverloadedError,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            content={"detail": "Server cryptographic workers busy; please retry shortly"},
            headers={"Retry-After": "2"},
        )

    @app.get("/api/v1/info", response_model=ServerInfoResponse, tags=["discovery"])
    async def get_server_info(request: Request) -> ServerInfoResponse:
        from campfire_server.security.rate_limit import acheck_rate_limit

        await acheck_rate_limit(request, "public_info", limit=180, window_seconds=60)
        info_cache: InfoIconCache | None = getattr(app.state, "info_icon_cache", None)
        if info_cache is not None:
            cached_info = info_cache.get_info()
            if cached_info is not None:
                return cached_info
        server_cfg: ServerSettings | None = None
        adv_nexus_ids: list[str] = []
        db_factory = getattr(app.state, "db_session_factory", None)
        if db_factory is not None:
            try:
                async with db_factory() as db_session:
                    server_cfg = await db_session.get(ServerSettings, 1)
                    from campfire_server.federation.constellation import (
                        get_advertised_constellation_nexus_ids,
                        is_contact_card_intro_allowed,
                    )

                    adv_nexus_ids = await get_advertised_constellation_nexus_ids(db_session)
            except (SQLAlchemyError, OSError):
                server_cfg = None
                adv_nexus_ids = []
        else:
            from campfire_server.federation.constellation import is_contact_card_intro_allowed

        caps = list(cfg.capabilities)
        for cap in (
            "mfa_totp",
            "user_avatars",
            "friends_local",
            "dm_e2ee",
            "bots_e2ee",
            "slash_commands",
            "web_lite",
            "custom_rooms_cfroom",
            "workshop_rooms",
            "jukebox_e2ee",
            "custom_avatars",
            "group_dms_e2ee",
            "room_toys",
            "ai_agents_opt_in",
            "hearth_rituals",
            "webpush_wakeup",
            "hearth_traces",
            "archive_import",
            "sidecar_bridges",
            "crypto_booths",
            "presence_postures",
            "bard_mode",
            "cowatch_sync",
            "ephemeral_activity",
            "tabletop_wasm",
            "diegetic_portals",
            "party_travel",
            "open_reachability",
            "cek_visit",
            "pq_megolm_ratchet",
            "pqxdh_spqr_dm",
            "disappearing_messages",
            "immortal_quorum_v1",
            "hearth_keeper_v1",
            "cf_pad_v1",
            "dm_delete_on_delivery",
        ):
            if cap not in caps:
                caps.append(cap)
        if cfg.enable_treekem_v2:
            if "treekem_v2" not in caps:
                caps.append("treekem_v2")
        else:
            caps = [c for c in caps if c != "treekem_v2"]
        if cfg.enable_deniable_dm_v1:
            if "deniable_dm_v1" not in caps:
                caps.append("deniable_dm_v1")
        else:
            caps = [c for c in caps if c != "deniable_dm_v1"]
        if is_smtp_configured(cfg, server_cfg) and "smtp_reset" not in caps:
            caps.append("smtp_reset")

        manifests = app.state.room_manifests.list_manifests()
        scene_ids = [m.scene_id for m in manifests]
        seen_scene_ids = set(scene_ids)
        for sid in cfg.scene_ids:
            if sid not in seen_scene_ids:
                seen_scene_ids.add(sid)
                scene_ids.append(sid)
        scenes = [
            SceneInfo(
                scene_id=m.scene_id,
                display_name=m.display_name,
                renderer=m.renderer,  # type: ignore[arg-type]
                theme_tag=m.theme_tag,
                max_occupants=m.max_occupants,
                tile_size=m.tile_size,
                mood_preset=m.mood_preset,
                scene_source=m.scene_source,
                scene_sha384=m.scene_sha384,
                workshop_id=m.workshop_id,
            )
            for m in manifests
        ]
        default_scene_id = (
            server_cfg.default_campfire_scene_id
            if server_cfg is not None
            else cfg.default_campfire_scene_id
        )

        from campfire_server.federation.pow import effective_intro_pow_bits

        has_icon = bool(server_cfg and server_cfg.icon_sha256)
        info_payload = ServerInfoResponse(
            server_version=cfg.server_version,
            api_version=cfg.api_version,
            min_client_version=cfg.min_client_version,
            pqc_suite_version=PQC_SUITE_VERSION,
            server_sig_public_key=server_pub_b64,
            server_sig_fingerprint_sha384=server_fp_hex,
            community_name=server_cfg.community_name if server_cfg else cfg.community_name,
            home_domain=cfg.home_domain.strip().lower(),
            federation_enabled=(
                bool(server_cfg.federation_enabled) if server_cfg is not None else True
            ),
            dm_federation_policy=(
                server_cfg.dm_federation_policy if server_cfg is not None else "peered_only"
            ),  # type: ignore[arg-type]
            allow_contact_card_dms=(
                is_contact_card_intro_allowed(server_cfg) if server_cfg is not None else False
            ),
            constellation_nexus_ids=adv_nexus_ids,
            s2s_intro_pow_difficulty_bits=effective_intro_pow_bits(app.state, server_cfg),
            require_invite=server_cfg.require_invite if server_cfg else cfg.require_invite,
            max_stream_bitrate_kbps=server_cfg.max_stream_bitrate_kbps if server_cfg else 6000,
            max_concurrent_streams=server_cfg.max_concurrent_streams if server_cfg else 4,
            capabilities=caps,
            scene_ids=scene_ids,
            scenes=scenes,
            default_campfire_scene_id=default_scene_id,
            ai_agents_enabled=(
                bool(server_cfg.ai_agents_enabled) if server_cfg is not None else False
            ),
            has_server_icon=has_icon,
            icon_sha256=server_cfg.icon_sha256 if (server_cfg and has_icon) else None,
            community_id=server_cfg.community_id if server_cfg is not None else None,
            quorum_threshold=server_cfg.quorum_threshold if server_cfg is not None else None,
            quorum_seq=int(server_cfg.quorum_seq or 0) if server_cfg is not None else 0,
            latest_migration_cert=(
                server_cfg.latest_migration_cert_json if server_cfg is not None else None
            ),
        )
        if info_cache is not None and db_factory is not None:
            info_cache.set_info(info_payload)
        return info_payload

    @app.get("/api/v1/server-icon", tags=["discovery"])
    async def get_server_icon(request: Request) -> Response:
        from campfire_server.security.rate_limit import acheck_rate_limit

        await acheck_rate_limit(request, "public_server_icon", limit=180, window_seconds=60)
        info_cache: InfoIconCache | None = getattr(app.state, "info_icon_cache", None)
        icon_sha256: str | None = None
        icon_mime: str | None = None
        icon_bytes: bytes | None = None
        cache_hit = False
        if info_cache is not None:
            cache_hit, icon_sha256, icon_mime, icon_bytes = info_cache.get_icon()

        if not cache_hit:
            db_factory = getattr(app.state, "db_session_factory", None)
            if db_factory is not None:
                try:
                    async with db_factory() as db_session:
                        icon_row = (
                            await db_session.execute(
                                select(
                                    ServerSettings.icon_sha256,
                                    ServerSettings.icon_mime,
                                    ServerSettings.icon_bytes,
                                ).where(ServerSettings.id == 1)
                            )
                        ).first()
                        if icon_row is not None:
                            icon_sha256, icon_mime, icon_bytes = icon_row
                except (SQLAlchemyError, OSError):
                    icon_sha256 = None
                    icon_mime = None
                    icon_bytes = None
            if info_cache is not None:
                info_cache.set_icon(icon_sha256, icon_mime, icon_bytes)

        if not icon_sha256 or not icon_bytes:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="No server icon configured",
            )
        etag = f'"{icon_sha256}"'
        headers = {
            "ETag": etag,
            "Cache-Control": "public, max-age=300",
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
        }
        if request.headers.get("if-none-match", "").strip() == etag:
            return Response(status_code=status.HTTP_304_NOT_MODIFIED, headers=headers)
        return Response(
            content=icon_bytes,
            media_type=icon_mime or "image/png",
            headers=headers,
        )

    @app.get("/healthz", response_model=HealthResponse, tags=["health"])
    async def get_healthz(response: Response) -> HealthResponse:
        now = time.monotonic()
        cached: tuple[float, HealthResponse] | None = getattr(app.state, "healthz_cache", None)
        if cached is not None and (now - cached[0]) < _HEALTHZ_CACHE_TTL_SECONDS:
            cached_resp = cached[1]
            if cached_resp.status != "ok":
                response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return cached_resp

        loop = asyncio.get_running_loop()
        locks: dict[int, asyncio.Lock] = app.state.healthz_lock_by_loop
        lock_key = id(loop)
        lock = locks.get(lock_key)
        if lock is None:
            lock = asyncio.Lock()
            locks[lock_key] = lock

        async with lock:
            now = time.monotonic()
            cached = getattr(app.state, "healthz_cache", None)
            if cached is not None and (now - cached[0]) < _HEALTHZ_CACHE_TTL_SECONDS:
                cached_resp = cached[1]
                if cached_resp.status != "ok":
                    response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
                return cached_resp

            http_client: httpx.AsyncClient | None = getattr(app.state, "http_client", None)
            if http_client is None:
                async with httpx.AsyncClient() as ephemeral_client:
                    lk_status = await _probe_livekit_health(
                        ephemeral_client,
                        cfg.livekit_internal_url,
                        cfg.livekit_health_timeout_s,
                    )
            else:
                lk_status = await _probe_livekit_health(
                    http_client,
                    cfg.livekit_internal_url,
                    cfg.livekit_health_timeout_s,
                )

            db_ok = True
            db_factory = getattr(app.state, "db_session_factory", None)
            if db_factory is not None:
                try:
                    async with db_factory() as db_session:
                        await db_session.execute(text("SELECT 1"))
                except (SQLAlchemyError, OSError) as exc:
                    db_ok = False
                    logger.warning(
                        "database health probe failed",
                        extra={"error": type(exc).__name__},
                    )

            overall: Literal["ok", "degraded"] = (
                "ok" if (db_ok and lk_status in ("ok", "unconfigured")) else "degraded"
            )
            payload = HealthResponse(
                status=overall,
                checks=HealthChecks(app="ok", livekit=lk_status),
            )
            app.state.healthz_cache = (time.monotonic(), payload)
            if overall != "ok":
                response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
            return payload

    # Register Phase 1 REST & WebSocket routers.
    app.include_router(auth.router)
    app.include_router(users.router)
    app.include_router(friends.router)
    app.include_router(dms.router)
    app.include_router(dm_calls.router)
    app.include_router(ratchet_prekeys.router)
    app.include_router(keys.router)
    app.include_router(channels.router)
    app.include_router(messages.router)
    app.include_router(attachments.router)
    app.include_router(reactions.router)
    app.include_router(polls.router)
    app.include_router(emojis.router)
    app.include_router(read_states.router)
    app.include_router(rooms.router)
    app.include_router(webhooks.router)
    app.include_router(ws.router)
    app.include_router(avatars.router)
    app.include_router(custom_avatars.router)
    app.include_router(custom_rooms.router)
    app.include_router(jukebox.router)
    app.include_router(invites.router)
    app.include_router(bots.router)
    app.include_router(ai_agents.router)
    app.include_router(admin.router)
    app.include_router(federation.router)
    app.include_router(discovery.router)
    app.include_router(hearth.router)
    app.include_router(traces.router)
    app.include_router(portals_party.router)
    app.include_router(immortal.router)

    if cfg.dev_mode:

        @app.post(
            "/api/v1/dev/livekit-token",
            response_model=DevLiveKitTokenResponse,
            tags=["dev"],
        )
        async def mint_dev_livekit_token(
            payload: DevLiveKitTokenRequest,
        ) -> DevLiveKitTokenResponse:
            if not _HEX_SHA384_RE.fullmatch(payload.ik_fingerprint):
                raise HTTPException(
                    status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                    detail="ik_fingerprint must be a 96-character hex SHA-384 digest",
                )
            api_secret = cfg.livekit_api_secret.get_secret_value()
            if not cfg.livekit_api_key or not api_secret:
                raise HTTPException(
                    status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
                    detail="LiveKit credentials are not configured",
                )

            room_name = f"channel:{payload.channel_id}"
            # Compact Participant Attributes only — never embed multi-KB PQ keys in JWTs.
            attributes = {
                "user_id": str(payload.user_id),
                "device_id": str(payload.device_id),
                "ik_fingerprint": payload.ik_fingerprint.lower(),
                "display_name": payload.display_name,
                "role": payload.role,
                "seat_id": "",
                "toast_active": "false",
            }
            grants = livekit_api.VideoGrants(
                room_join=True,
                room=room_name,
                can_publish=True,
                can_subscribe=True,
                can_publish_data=True,
                can_update_own_metadata=False,
            )
            token = (
                livekit_api.AccessToken(cfg.livekit_api_key, api_secret)
                .with_identity(str(payload.user_id))
                .with_name(payload.display_name)
                .with_ttl(timedelta(seconds=_LIVEKIT_TOKEN_TTL_SECONDS))
                .with_attributes(attributes)
                .with_grants(grants)
                .to_jwt()
            )
            return DevLiveKitTokenResponse(
                livekit_url=cfg.livekit_public_url,
                token=token,
                room_name=room_name,
                expires_in_seconds=_LIVEKIT_TOKEN_TTL_SECONDS,
                current_key_epoch=payload.current_key_epoch,
            )

    return app


app = create_app()

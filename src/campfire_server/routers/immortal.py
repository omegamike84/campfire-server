"""Phase 15: Immortal Communities M-of-N quorum & Hearth Keeper backup log router.

ZERO-PLAINTEXT INVARIANT:
- ``replication_log_entries`` contains strictly opaque ciphertexts, public keys,
  signed epochs/envelopes, blob manifests (no filenames, no MIME types, no disk
  paths), and deletion tombstones.
- Hearth Keepers never receive plaintext messages, poll contents, private channel
  names, or decryption keys.
- All blob downloads stream raw ``.enc`` ciphertext strictly inside ``uploads_dir``
  with ``X-Campfire-Blob-Sha384``, ``nosniff``, and ``default-src 'none'`` headers.
"""

from __future__ import annotations

import asyncio
import base64
import hashlib
import hmac
import logging
import os
import re
import weakref
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, Any, Literal
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import StreamingResponse
from pydantic import BaseModel, Field, ValidationError
from sqlalchemy import delete, func, or_, select, text, update
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Attachment,
    Channel,
    ChannelFederationPeer,
    ChannelKeyEnvelope,
    ChannelKeyEpoch,
    ChannelMember,
    CommunityMigrationCert,
    DmThread,
    FederatedGuestGrant,
    FederatedPeer,
    FederationDmOutbox,
    Friendship,
    HearthKeeper,
    HearthTrace,
    Message,
    ModerationLog,
    Poll,
    PollOption,
    PortalBinding,
    ReplicationLogEntry,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.federation.crypto import _read_bounded_s2s_body
from campfire_server.federation.discovery import (
    has_url_query,
    invalidate_local_server_card_cache,
)
from campfire_server.pqc import (
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    REPLICATION_ENTRY_TYPES,
    REPLICATION_GENESIS_PREV_HASH,
    _get_sig_verify_semaphore,
    build_quorum_update_payload,
    canonical_json_bytes,
    compute_community_id,
    compute_replication_entry_hash,
    sig_fingerprint_sha384,
    sign_replication_entry,
    verify_migration_cert,
    verify_quorum_update,
    verify_replication_entry,
)
from campfire_server.routers.attachments import resolve_safe_upload_path
from campfire_server.security.deps import (
    AuthContext,
    ensure_not_bot,
    ensure_not_guest,
    ensure_staff_mfa_enrolled,
    get_current_auth,
    get_db,
    require_role,
)
from campfire_server.security.rate_limit import acheck_rate_limit
from campfire_server.security.server_secrets import encrypt_mod_log_note
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import b64_encode, decode_b64_bytes, ensure_utc

logger = logging.getLogger("campfire_server.routers.immortal")

router = APIRouter(prefix="/api/v1", tags=["immortal"])

MIN_KEEPER_QUOTA_BYTES = 1_073_741_824  # 1 GiB
MAX_KEEPER_QUOTA_BYTES = 53_687_091_200  # 50 GiB
MIGRATION_NOTIFY_MAX_BYTES = 128 * 1024  # 128 KiB pre-auth cap
BLOB_STREAM_CHUNK_BYTES = 64 * 1024  # 64 KiB
REPITCH_MAX_ENTRIES = 100_000
REPITCH_MAX_TOTAL_BLOB_BYTES = 512 * 1024 * 1024  # 512 MiB aggregate decoded blob cap

_HEX_SHA384_LOWER_RE = re.compile(r"^[0-9a-f]{96}$")
_DOMAIN_RE = re.compile(
    r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)*"
    r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"
)
_REP_LOG_LOCKS: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] = (
    weakref.WeakKeyDictionary()
)


def _get_rep_log_lock(app_state: Any) -> asyncio.Lock:
    loop = asyncio.get_running_loop()
    locks: weakref.WeakKeyDictionary[asyncio.AbstractEventLoop, asyncio.Lock] | None = getattr(
        app_state, "_rep_log_locks", None
    )
    if locks is None:
        locks = weakref.WeakKeyDictionary()
        app_state._rep_log_locks = locks
    lock = locks.get(loop)
    if lock is None:
        lock = asyncio.Lock()
        locks[loop] = lock
    return lock


def _get_dialect_name(db: AsyncSession) -> str:
    if hasattr(db, "get_bind"):
        bind = db.get_bind()
    else:
        raw_session = getattr(db, "_s", None)
        bind = raw_session.get_bind() if raw_session is not None else None
    return bind.dialect.name if bind is not None else "postgresql"


def _normalize_host(raw: str) -> str:
    cleaned = raw.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def _parse_iso_dt(raw: str | None) -> datetime | None:
    if not raw or not isinstance(raw, str):
        return None
    text = raw.strip()
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    parsed = datetime.fromisoformat(text)
    if parsed.tzinfo is None:
        parsed = parsed.replace(tzinfo=UTC)
    return parsed.astimezone(UTC)


def _iso_or_none(dt: datetime | None) -> str | None:
    if dt is None:
        return None
    return ensure_utc(dt).isoformat().replace("+00:00", "Z")


def _file_sha384_hex(path: Path) -> str:
    digest = hashlib.sha384()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(BLOB_STREAM_CHUNK_BYTES)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _validate_migration_target_url(
    raw_url: str,
    target_domain: str,
    *,
    allowlist: tuple[str, ...],
) -> str:
    try:
        normalized_url, _ = validate_and_resolve_federation_url(
            raw_url,
            allowlist=allowlist,
            resolve_dns=False,
        )
    except SsrfValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Invalid new_api_base_url: {exc}",
        ) from exc
    if has_url_query(raw_url, normalized_url):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="new_api_base_url must not contain a query string",
        )
    dom_norm = target_domain.strip().lower()
    if not _DOMAIN_RE.fullmatch(dom_norm):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid new_domain syntax",
        )
    host = _normalize_host(urlsplit(normalized_url).hostname or "")
    if host != dom_norm and not host.endswith(f".{dom_norm}"):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"new_api_base_url host '{host}' does not match new_domain '{dom_norm}'",
        )
    return normalized_url.rstrip("/")


def _validate_steward_list(stewards: list[StewardInput]) -> list[dict[str, str]]:
    if not (1 <= len(stewards) <= 16):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="stewards must contain between 1 and 16 entries",
        )
    normalized: list[dict[str, str]] = []
    seen_fps: set[str] = set()
    for item in stewards:
        fp_norm = item.steward_sig_fp.strip().lower()
        if not _HEX_SHA384_LOWER_RE.fullmatch(fp_norm):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="steward_sig_fp must be 96 lowercase hex chars",
            )
        if fp_norm in seen_fps:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Duplicate steward_sig_fp in stewards list",
            )
        pub_bytes = decode_b64_bytes(
            item.steward_sig_pub,
            field_name="steward_sig_pub",
            exact_len=HYBRID_SIG_PUB_LEN,
        )
        actual_fp = sig_fingerprint_sha384(pub_bytes).hex().lower()
        if not hmac.compare_digest(actual_fp, fp_norm):
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="steward_sig_fp does not match steward_sig_pub",
            )
        seen_fps.add(fp_norm)
        normalized.append(
            {
                "label": item.label.strip()[:64],
                "steward_sig_fp": fp_norm,
                "steward_sig_pub": item.steward_sig_pub.strip(),
            }
        )
    return sorted(normalized, key=lambda entry: entry["steward_sig_fp"])


# ---------------------------------------------------------------------------
# Pydantic Schemas
# ---------------------------------------------------------------------------


class StewardInput(BaseModel):
    label: Annotated[str, Field(min_length=0, max_length=64)] = ""
    steward_sig_fp: Annotated[str, Field(min_length=96, max_length=96)]
    steward_sig_pub: Annotated[str, Field(min_length=1, max_length=4096)]


class QuorumSigInput(BaseModel):
    steward_fp: Annotated[str, Field(min_length=96, max_length=96)]
    signature: Annotated[str, Field(min_length=1, max_length=6000)]


class CommunityRootResponse(BaseModel):
    community_id: str | None
    quorum_threshold: int | None
    quorum_seq: int
    stewards: list[dict[str, Any]]
    latest_migration_cert: dict[str, Any] | None


class QuorumConfigureRequest(BaseModel):
    threshold: Annotated[int, Field(ge=1, le=16)]
    stewards: Annotated[list[StewardInput], Field(min_length=1, max_length=16)]
    quorum_seq: Annotated[int | None, Field(ge=1)] = None
    issued_at: int | str | None = None
    quorum_sigs: list[QuorumSigInput] | None = None


class MigrationCertAnnounceRequest(BaseModel):
    cert: dict[str, Any]


class MigrationCertAnnounceResponse(BaseModel):
    community_id: str
    monotonic_seq: int
    old_domain: str
    new_domain: str
    new_api_base_url: str
    new_server_sig_fp: str
    cert: dict[str, Any]


class MigrationNotifyResponse(BaseModel):
    ok: bool
    community_id: str
    old_domain: str
    new_domain: str
    new_api_base_url: str
    migration_seq: int


class KeeperRegisterRequest(BaseModel):
    quota_bytes: Annotated[int, Field(ge=MIN_KEEPER_QUOTA_BYTES, le=MAX_KEEPER_QUOTA_BYTES)]


class KeeperStatusResponse(BaseModel):
    registered: bool
    id: UUID | None = None
    user_id: UUID | None = None
    device_id: UUID | None = None
    quota_bytes: int | None = None
    last_synced_seq: int = 0
    enabled: bool = False
    head_seq: int = 0
    updated_at: datetime | None = None


class SnapshotResponse(BaseModel):
    appended: int
    head_seq: int
    head_entry_hash: str


class ReplicationLogEntryPublic(BaseModel):
    seq: int
    prev_entry_hash: str
    entry_hash: str
    entry_type: str
    entity_id: str
    payload_json: dict[str, Any]
    server_sig: str
    created_at: datetime


class ReplicationLogPageResponse(BaseModel):
    entries: list[ReplicationLogEntryPublic]
    head_seq: int
    next_since_seq: int
    has_more: bool


class RepitchEntryInput(BaseModel):
    seq: Annotated[int, Field(ge=1)]
    prev_entry_hash: Annotated[str, Field(min_length=96, max_length=96)]
    entry_hash: Annotated[str, Field(min_length=96, max_length=96)]
    entry_type: Literal[
        "channel_state",
        "identity_key",
        "cek_envelope",
        "message_ciphertext",
        "message_tombstone",
        "blob_manifest",
        "poll_ciphertext",
        "trace_ciphertext",
    ]
    entity_id: Annotated[str, Field(min_length=1, max_length=128)]
    payload_json: dict[str, Any]
    server_sig: Annotated[str, Field(min_length=1, max_length=6000)]


class RepitchRequest(BaseModel):
    source_server_sig_pub: Annotated[str, Field(min_length=1, max_length=4096)]
    entries: list[RepitchEntryInput]
    migration_cert: dict[str, Any] | None = None
    stewards: list[StewardInput] | None = None
    threshold: Annotated[int | None, Field(ge=1, le=16)] = None
    blobs: dict[str, str] | None = None


class RepitchResponse(BaseModel):
    ok: bool
    community_id: str | None
    entries_restored: int
    channels_restored: int
    identity_keys_restored: int
    cek_envelopes_restored: int
    messages_restored: int
    messages_skipped_tombstoned: int
    polls_restored: int
    traces_restored: int
    blobs_restored: int
    head_seq: int


# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _payload_digest(payload: dict[str, Any]) -> str:
    return hashlib.sha384(canonical_json_bytes(payload)).hexdigest()


async def _require_registered_keeper(
    db: AsyncSession,
    auth: AuthContext,
) -> HearthKeeper:
    ensure_not_guest(auth)
    ensure_not_bot(auth)
    keeper = (
        await db.execute(
            select(HearthKeeper).where(
                HearthKeeper.user_id == auth.user.id,
                HearthKeeper.enabled.is_(True),
            )
        )
    ).scalar_one_or_none()
    if keeper is None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Active Hearth Keeper registration required",
        )
    return keeper


async def _get_log_head(db: AsyncSession) -> tuple[int, str]:
    row = (
        await db.execute(
            select(ReplicationLogEntry.seq, ReplicationLogEntry.entry_hash)
            .order_by(ReplicationLogEntry.seq.desc())
            .limit(1)
        )
    ).first()
    if row is None:
        return 0, REPLICATION_GENESIS_PREV_HASH
    return int(row[0]), str(row[1])


async def _ensure_restored_stub_user(
    db: AsyncSession,
    user_id: UUID,
    home_domain: str,
) -> None:
    if await db.get(User, user_id) is not None:
        return
    db.add(
        User(
            id=user_id,
            username=f"restored_{user_id.hex[:24]}",
            home_domain=home_domain,
            auth_salt=b"\x00" * 16,
            password_hash=None,
            recovery_salt=None,
            recovery_auth_hash=None,
            display_name="Restored Member",
            role="member",
            status="pending_claim",
            is_bot=False,
            is_remote=False,
        )
    )
    await db.flush()


async def _apply_peer_migration(
    db: AsyncSession,
    *,
    peer: FederatedPeer,
    cert: dict[str, Any],
    normalized_base_url: str,
    new_server_pub: bytes,
    now: datetime,
) -> tuple[str, str]:
    old_domain = peer.domain.strip().lower()
    new_domain = str(cert["new_domain"]).strip().lower()
    new_fp = str(cert["new_server_sig_fp"]).strip().lower()
    new_seq = int(cert["monotonic_seq"])

    if new_domain == old_domain:
        peer.base_url = normalized_base_url
        peer.server_sig_public_key = new_server_pub
        peer.fingerprint_sha384 = new_fp
        peer.migration_seq = new_seq
        peer.verified_at = now
    else:
        existing_new = await db.get(FederatedPeer, new_domain)
        if existing_new is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=f"Target domain '{new_domain}' already exists as a federated peer",
            )
        new_peer = FederatedPeer(
            domain=new_domain,
            base_url=normalized_base_url,
            community_name=peer.community_name,
            server_sig_public_key=new_server_pub,
            fingerprint_sha384=new_fp,
            status=peer.status,
            allow_campfires=peer.allow_campfires,
            allow_text_channels=peer.allow_text_channels,
            allow_stream_broadcast=peer.allow_stream_broadcast,
            max_concurrent_guests=peer.max_concurrent_guests,
            community_id=peer.community_id,
            migration_seq=new_seq,
            created_by=peer.created_by,
            verified_at=now,
        )
        db.add(new_peer)
        await db.flush()

        # Re-point channel allowlist FKs BEFORE deleting old_domain to avoid ON DELETE CASCADE.
        old_links = (
            await db.execute(
                select(ChannelFederationPeer).where(
                    ChannelFederationPeer.peer_domain == old_domain
                )
            )
        ).scalars().all()
        for link in old_links:
            already = await db.get(ChannelFederationPeer, (link.channel_id, new_domain))
            if already is None:
                db.add(
                    ChannelFederationPeer(
                        channel_id=link.channel_id,
                        peer_domain=new_domain,
                    )
                )
        await db.execute(
            delete(ChannelFederationPeer).where(ChannelFederationPeer.peer_domain == old_domain)
        )

        # Update portal bindings, guest grants, outbox targets, and shadow user home domains.
        await db.execute(
            update(PortalBinding)
            .where(func.lower(PortalBinding.target_domain) == old_domain)
            .values(target_domain=new_domain)
        )
        await db.execute(
            update(FederatedGuestGrant)
            .where(func.lower(FederatedGuestGrant.peer_domain) == old_domain)
            .values(peer_domain=new_domain)
        )
        await db.execute(
            update(FederationDmOutbox)
            .where(func.lower(FederationDmOutbox.target_domain) == old_domain)
            .values(target_domain=new_domain)
        )
        shadow_users = (
            await db.execute(
                select(User).where(
                    User.is_remote.is_(True),
                    func.lower(User.home_domain) == old_domain,
                )
            )
        ).scalars().all()
        for shadow in shadow_users:
            if shadow.remote_username is not None:
                collision = (
                    await db.execute(
                        select(User.id).where(
                            User.is_remote.is_(True),
                            User.remote_username == shadow.remote_username,
                            func.lower(User.home_domain) == new_domain,
                            User.id != shadow.id,
                        )
                        .limit(1)
                    )
                ).first()
                if collision is not None:
                    raise HTTPException(
                        status_code=status.HTTP_409_CONFLICT,
                        detail=(
                            f"Remote shadow identity collision for "
                            f"'{shadow.remote_username}@{new_domain}'"
                        ),
                    )
            shadow.home_domain = new_domain

        # Update friendship peer_handle and peer_domain entries referencing old_domain.
        old_suffix = f"@{old_domain}"
        friend_rows = (
            await db.execute(
                select(Friendship).where(
                    or_(
                        func.lower(Friendship.peer_handle).like(f"%@{old_domain}"),
                        func.lower(Friendship.peer_domain) == old_domain,
                    )
                )
            )
        ).scalars().all()
        for fr in friend_rows:
            if fr.peer_handle.lower().endswith(old_suffix):
                prefix = fr.peer_handle[: -len(old_suffix)]
                candidate_handle = f"{prefix}@{new_domain}"
                conflict = (
                    await db.execute(
                        select(Friendship.id)
                        .where(
                            Friendship.user_id == fr.user_id,
                            func.lower(Friendship.peer_handle) == candidate_handle.lower(),
                            Friendship.id != fr.id,
                        )
                        .limit(1)
                    )
                ).first()
                if conflict is None:
                    fr.peer_handle = candidate_handle
                    fr.peer_domain = new_domain
            elif fr.peer_domain.lower() == old_domain:
                fr.peer_domain = new_domain

        await db.delete(peer)

    # Record verified certificate row if not already stored.
    existing_cert = (
        await db.execute(
            select(CommunityMigrationCert.id).where(
                CommunityMigrationCert.community_id == str(cert["community_id"]).lower(),
                CommunityMigrationCert.monotonic_seq == new_seq,
            )
        )
    ).scalar_one_or_none()
    if existing_cert is None:
        db.add(
            CommunityMigrationCert(
                community_id=str(cert["community_id"]).lower(),
                monotonic_seq=new_seq,
                old_domain=old_domain,
                new_domain=new_domain,
                new_api_base_url=normalized_base_url,
                new_server_sig_fp=new_fp,
                cert_json=cert,
            )
        )
    return old_domain, new_domain


# ---------------------------------------------------------------------------
# Public & Admin Community Root / Quorum Endpoints
# ---------------------------------------------------------------------------


@router.get("/community/root", response_model=CommunityRootResponse)
async def get_community_root(db: AsyncSession = Depends(get_db)) -> CommunityRootResponse:  # noqa: B008
    """Public pre-auth endpoint exposing immutable community root & steward quorum."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server not initialized",
        )
    stewards = (
        server_cfg.quorum_stewards_json
        if isinstance(server_cfg.quorum_stewards_json, list)
        else []
    )
    return CommunityRootResponse(
        community_id=server_cfg.community_id,
        quorum_threshold=server_cfg.quorum_threshold,
        quorum_seq=int(server_cfg.quorum_seq or 0),
        stewards=stewards,
        latest_migration_cert=server_cfg.latest_migration_cert_json,
    )


@router.put("/admin/community/quorum", response_model=CommunityRootResponse)
async def configure_community_quorum(
    body: QuorumConfigureRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> CommunityRootResponse:
    """Initialize immutable M-of-N community root or apply a quorum-signed update."""
    await ensure_staff_mfa_enrolled(db, auth)
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server not initialized",
        )
    sorted_stewards = _validate_steward_list(body.stewards)
    if body.threshold > len(sorted_stewards):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="threshold cannot exceed number of stewards",
        )

    cfg: Settings = request.app.state.settings
    if server_cfg.community_id is None:
        # First-time immutable root initialization (quorum_seq = 1).
        fps = [entry["steward_sig_fp"] for entry in sorted_stewards]
        try:
            community_id = compute_community_id(body.threshold, fps)
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        server_cfg.community_id = community_id
        server_cfg.quorum_threshold = body.threshold
        server_cfg.quorum_seq = 1
        server_cfg.quorum_stewards_json = sorted_stewards
        db.add(
            ModerationLog(
                action="community_quorum_initialized",
                actor_id=auth.user.id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    f"community_id={community_id} "
                    f"threshold={body.threshold}/{len(sorted_stewards)}",
                ),
            )
        )
    else:
        # Subsequent updates require >= old_threshold steward signatures and increasing seq.
        if (
            body.quorum_seq is None
            or body.issued_at is None
            or body.issued_at == ""
            or body.quorum_sigs is None
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="quorum_seq, issued_at, and quorum_sigs are required for quorum updates",
            )
        if body.quorum_seq <= int(server_cfg.quorum_seq or 0):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="quorum_seq must be strictly greater than current quorum_seq",
            )
        try:
            update_payload = build_quorum_update_payload(
                community_id=server_cfg.community_id,
                issued_at=body.issued_at,
                new_stewards=sorted_stewards,
                new_threshold=body.threshold,
                quorum_seq=body.quorum_seq,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc

        async with _get_sig_verify_semaphore():
            ok, reason = await asyncio.to_thread(
                verify_quorum_update,
                update_payload,
                [sig.model_dump() for sig in body.quorum_sigs],
                list(server_cfg.quorum_stewards_json or []),
                required_threshold=int(server_cfg.quorum_threshold or 1),
                expected_community_id=server_cfg.community_id,
                last_quorum_seq=int(server_cfg.quorum_seq or 0),
            )
        if not ok:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Quorum update rejected: {reason}",
            )
        server_cfg.quorum_threshold = body.threshold
        server_cfg.quorum_seq = body.quorum_seq
        server_cfg.quorum_stewards_json = update_payload["new_stewards"]
        db.add(
            ModerationLog(
                action="community_quorum_updated",
                actor_id=auth.user.id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    f"quorum_seq={body.quorum_seq} "
                    f"threshold={body.threshold}/{len(sorted_stewards)}",
                ),
            )
        )

    await db.commit()
    await db.refresh(server_cfg)
    invalidate_local_server_card_cache(request.app.state)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    return CommunityRootResponse(
        community_id=server_cfg.community_id,
        quorum_threshold=server_cfg.quorum_threshold,
        quorum_seq=int(server_cfg.quorum_seq or 0),
        stewards=list(server_cfg.quorum_stewards_json or []),
        latest_migration_cert=server_cfg.latest_migration_cert_json,
    )


@router.post(
    "/admin/community/migration-cert",
    response_model=MigrationCertAnnounceResponse,
)
async def announce_migration_cert(
    body: MigrationCertAnnounceRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner", "admin")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MigrationCertAnnounceResponse:
    """Verify and store an M-of-N ``DomainMigrationCertificate`` and broadcast via WS."""
    await ensure_staff_mfa_enrolled(db, auth)
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.community_id or not server_cfg.quorum_threshold:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Community quorum root must be initialized before announcing migrations",
        )

    last_seq = int(
        (
            await db.execute(
                select(func.coalesce(func.max(CommunityMigrationCert.monotonic_seq), 0)).where(
                    CommunityMigrationCert.community_id == server_cfg.community_id
                )
            )
        ).scalar_one()
        or 0
    )
    async with _get_sig_verify_semaphore():
        ok, reason = await asyncio.to_thread(
            verify_migration_cert,
            body.cert,
            list(server_cfg.quorum_stewards_json or []),
            required_threshold=int(server_cfg.quorum_threshold),
            expected_community_id=server_cfg.community_id,
            last_seq=last_seq,
        )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Migration certificate rejected: {reason}",
        )

    cfg: Settings = request.app.state.settings
    normalized_url = _validate_migration_target_url(
        str(body.cert["new_api_base_url"]),
        str(body.cert["new_domain"]),
        allowlist=cfg.federation_allowlist_hosts,
    )
    monotonic_seq = int(body.cert["monotonic_seq"])
    old_domain = str(body.cert["old_domain"]).strip().lower()
    if old_domain != cfg.home_domain.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Migration certificate old_domain must match local home domain",
        )
    new_domain = str(body.cert["new_domain"]).strip().lower()
    new_fp = str(body.cert["new_server_sig_fp"]).strip().lower()

    db.add(
        CommunityMigrationCert(
            community_id=server_cfg.community_id,
            monotonic_seq=monotonic_seq,
            old_domain=old_domain,
            new_domain=new_domain,
            new_api_base_url=normalized_url,
            new_server_sig_fp=new_fp,
            cert_json=body.cert,
        )
    )
    server_cfg.latest_migration_cert_json = body.cert
    db.add(
        ModerationLog(
            action="community_migration_announced",
            actor_id=auth.user.id,
            notes_encrypted=encrypt_mod_log_note(
                cfg.secret_key_bytes,
                f"seq={monotonic_seq} {old_domain}->{new_domain}",
            ),
        )
    )
    await db.commit()
    invalidate_local_server_card_cache(request.app.state)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)

    ws_hub = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None and hasattr(ws_hub, "broadcast_all"):
        await ws_hub.broadcast_all(
            "community_migration_announced",
            {
                "community_id": server_cfg.community_id,
                "monotonic_seq": monotonic_seq,
                "old_domain": old_domain,
                "new_domain": new_domain,
                "new_api_base_url": normalized_url,
                "new_server_sig_fp": new_fp,
                "cert": body.cert,
            },
        )

    return MigrationCertAnnounceResponse(
        community_id=server_cfg.community_id,
        monotonic_seq=monotonic_seq,
        old_domain=old_domain,
        new_domain=new_domain,
        new_api_base_url=normalized_url,
        new_server_sig_fp=new_fp,
        cert=body.cert,
    )


@router.post("/federation/migration-notify", response_model=MigrationNotifyResponse)
async def federation_migration_notify(
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MigrationNotifyResponse:
    """Public S2S endpoint allowing peers to auto-follow a verified migration certificate."""
    import json

    await acheck_rate_limit(
        request,
        "federation_migration_notify",
        limit=30,
        window_seconds=60,
    )
    raw_body = await _read_bounded_s2s_body(request, MIGRATION_NOTIFY_MAX_BYTES)
    try:
        envelope = json.loads(raw_body.decode("utf-8"))
    except (ValueError, UnicodeDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed JSON payload",
        ) from exc
    if not isinstance(envelope, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Payload must be a JSON object",
        )

    cert = envelope.get("cert")
    stewards_raw = envelope.get("stewards")
    threshold_raw = envelope.get("threshold")
    if not isinstance(cert, dict):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Missing 'cert' object",
        )
    cid_raw = cert.get("community_id")
    if not isinstance(cid_raw, str) or not _HEX_SHA384_LOWER_RE.fullmatch(cid_raw):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid cert.community_id",
        )

    cert_old_raw = cert.get("old_domain")
    cert_old_norm = cert_old_raw.strip().lower() if isinstance(cert_old_raw, str) else ""
    peer_rows = (
        await db.execute(
            select(FederatedPeer)
            .where(FederatedPeer.community_id == cid_raw)
            .order_by(FederatedPeer.migration_seq.desc(), FederatedPeer.domain.asc())
            .limit(2)
        )
    ).scalars().all()
    if not peer_rows:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="No pinned federated peer matches community_id",
        )
    if len(peer_rows) > 1:
        matched = [p for p in peer_rows if p.domain.strip().lower() == cert_old_norm]
        if len(matched) == 1:
            peer = matched[0]
        else:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Multiple federated peers match community_id",
            )
    else:
        peer = peer_rows[0]

    if not isinstance(stewards_raw, list) or not isinstance(threshold_raw, int) or isinstance(
        threshold_raw, bool
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="stewards list and integer threshold are required",
        )
    try:
        steward_models = [StewardInput.model_validate(item) for item in stewards_raw]
    except ValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Malformed steward entry in stewards list",
        ) from exc
    sorted_stewards = _validate_steward_list(steward_models)
    try:
        derived_cid = compute_community_id(
            threshold_raw,
            [entry["steward_sig_fp"] for entry in sorted_stewards],
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc
    if not hmac.compare_digest(derived_cid, peer.community_id):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Supplied stewards/threshold do not commit to pinned community_id",
        )

    async with _get_sig_verify_semaphore():
        ok, reason = await asyncio.to_thread(
            verify_migration_cert,
            cert,
            sorted_stewards,
            required_threshold=threshold_raw,
            expected_community_id=peer.community_id,
            last_seq=int(peer.migration_seq or 0),
        )
    if not ok:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail=f"Migration certificate rejected: {reason}",
        )
    if str(cert["old_domain"]).strip().lower() != peer.domain.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Migration certificate old_domain does not match pinned peer domain",
        )

    cfg: Settings = request.app.state.settings
    new_domain_norm = str(cert["new_domain"]).strip().lower()
    if new_domain_norm == cfg.home_domain.strip().lower():
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Migration target domain cannot equal local home domain",
        )
    from campfire_server.db.models import FederatedDomainRule

    block_rule = await db.get(FederatedDomainRule, new_domain_norm)
    if block_rule is not None and block_rule.rule == "block":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Migration target domain is blocked by server policy",
        )
    normalized_url = _validate_migration_target_url(
        str(cert["new_api_base_url"]),
        new_domain_norm,
        allowlist=cfg.federation_allowlist_hosts,
    )
    new_server_pub = decode_b64_bytes(
        str(cert["new_server_sig_pub"]),
        field_name="new_server_sig_pub",
        exact_len=HYBRID_SIG_PUB_LEN,
    )
    now = datetime.now(UTC)
    old_domain, new_domain = await _apply_peer_migration(
        db,
        peer=peer,
        cert=cert,
        normalized_base_url=normalized_url,
        new_server_pub=new_server_pub,
        now=now,
    )
    await db.commit()
    invalidate_local_server_card_cache(request.app.state)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)

    return MigrationNotifyResponse(
        ok=True,
        community_id=cid_raw,
        old_domain=old_domain,
        new_domain=new_domain,
        new_api_base_url=normalized_url,
        migration_seq=int(cert["monotonic_seq"]),
    )


# ---------------------------------------------------------------------------
# Hearth Keeper Registration, Snapshot, Log & Encrypted Blob Endpoints
# ---------------------------------------------------------------------------


@router.post("/keeper/register", response_model=KeeperStatusResponse)
async def register_hearth_keeper(
    body: KeeperRegisterRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> KeeperStatusResponse:
    """Register or update the authenticated member as a Hearth Keeper."""
    ensure_not_guest(auth)
    ensure_not_bot(auth)
    await acheck_rate_limit(
        request,
        "keeper_register",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    existing = (
        await db.execute(select(HearthKeeper).where(HearthKeeper.user_id == auth.user.id))
    ).scalar_one_or_none()
    if existing is None:
        keeper = HearthKeeper(
            user_id=auth.user.id,
            device_id=auth.device_id,
            quota_bytes=body.quota_bytes,
            last_synced_seq=0,
            enabled=True,
        )
        db.add(keeper)
    else:
        existing.device_id = auth.device_id
        existing.quota_bytes = body.quota_bytes
        existing.enabled = True
        keeper = existing
    await db.commit()
    await db.refresh(keeper)
    head_seq, _ = await _get_log_head(db)
    return KeeperStatusResponse(
        registered=True,
        id=keeper.id,
        user_id=keeper.user_id,
        device_id=keeper.device_id,
        quota_bytes=int(keeper.quota_bytes),
        last_synced_seq=int(keeper.last_synced_seq),
        enabled=bool(keeper.enabled),
        head_seq=head_seq,
        updated_at=keeper.updated_at,
    )


@router.get("/keeper/status", response_model=KeeperStatusResponse)
async def get_hearth_keeper_status(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> KeeperStatusResponse:
    """Return the caller's Hearth Keeper registration status and replication head seq."""
    ensure_not_guest(auth)
    ensure_not_bot(auth)
    await acheck_rate_limit(
        request,
        "keeper_status",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    keeper = (
        await db.execute(select(HearthKeeper).where(HearthKeeper.user_id == auth.user.id))
    ).scalar_one_or_none()
    head_seq, _ = await _get_log_head(db)
    if keeper is None:
        return KeeperStatusResponse(registered=False, head_seq=head_seq)
    return KeeperStatusResponse(
        registered=True,
        id=keeper.id,
        user_id=keeper.user_id,
        device_id=keeper.device_id,
        quota_bytes=int(keeper.quota_bytes),
        last_synced_seq=int(keeper.last_synced_seq),
        enabled=bool(keeper.enabled),
        head_seq=head_seq,
        updated_at=keeper.updated_at,
    )


@router.delete("/keeper/register", status_code=status.HTTP_204_NO_CONTENT)
async def unregister_hearth_keeper(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    """Unregister the authenticated user as a Hearth Keeper."""
    ensure_not_guest(auth)
    ensure_not_bot(auth)
    await acheck_rate_limit(
        request,
        "keeper_unregister",
        limit=10,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    await db.execute(delete(HearthKeeper).where(HearthKeeper.user_id == auth.user.id))
    await db.commit()
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/keeper/snapshot", response_model=SnapshotResponse)
async def create_keeper_snapshot(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> SnapshotResponse:
    """Append hash-chained zero-plaintext state entries for changed entities."""
    ensure_not_guest(auth)
    ensure_not_bot(auth)
    if auth.role not in ("owner", "admin"):
        await _require_registered_keeper(db, auth)
    await acheck_rate_limit(
        request,
        "keeper_snapshot",
        limit=2,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )

    cfg: Settings = request.app.state.settings
    server_priv: bytes = request.app.state.server_identity.private_key
    now = datetime.now(UTC)

    async with _get_rep_log_lock(request.app.state):
        # Phase A: Read latest digests and build candidates + hash only NEW/changed blobs
        # BEFORE taking the PostgreSQL FOR UPDATE row lock on ServerSettings(id=1).
        latest_seq_subq = (
            select(func.max(ReplicationLogEntry.seq).label("max_seq"))
            .group_by(ReplicationLogEntry.entry_type, ReplicationLogEntry.entity_id)
            .subquery()
        )
        existing_rows = (
            await db.execute(
                select(
                    ReplicationLogEntry.entry_type,
                    ReplicationLogEntry.entity_id,
                    ReplicationLogEntry.payload_json,
                ).join(latest_seq_subq, ReplicationLogEntry.seq == latest_seq_subq.c.max_seq)
            )
        ).all()
        latest_digests: dict[tuple[str, str], str] = {}
        existing_blob_sha384: dict[str, str | None] = {}
        for etype, eid, pjson in existing_rows:
            if isinstance(pjson, dict):
                etype_s = str(etype)
                eid_s = str(eid)
                latest_digests[(etype_s, eid_s)] = _payload_digest(pjson)
                if etype_s == "blob_manifest":
                    raw_sha = pjson.get("sha384")
                    existing_blob_sha384[eid_s] = (
                        raw_sha if isinstance(raw_sha, str) else None
                    )

        candidates: list[tuple[str, str, dict[str, Any]]] = []
        _batch_size = 500

        # 1. Channels (ALWAYS redact private/DM plaintext names to opaque labels).
        dm_threads_by_id = {
            d.id: d for d in (await db.execute(select(DmThread))).scalars().all()
        }
        dod_dm_ids = {
            cid
            for cid, d in dm_threads_by_id.items()
            if d.retention_mode == "delete_on_delivery"
        }
        channels = (
            await db.execute(select(Channel).order_by(Channel.created_at.asc(), Channel.id.asc()))
        ).scalars().all()
        for ch in channels:
            safe_name = (
                f"private-{str(ch.id)[:8]}"
                if ch.is_private or ch.type == "dm"
                else ch.name
            )
            ch_payload: dict[str, Any] = {
                "id": str(ch.id),
                "name": safe_name,
                "name_ciphertext": b64_encode(ch.name_ciphertext)
                if ch.name_ciphertext is not None
                else None,
                "type": ch.type,
                "position": int(ch.position),
                "is_private": bool(ch.is_private),
                "is_archived": bool(ch.is_archived),
                "is_listed": bool(ch.is_listed),
                "federation_access": ch.federation_access,
                "current_key_epoch": int(ch.current_key_epoch),
                "theme_tag": ch.theme_tag,
                "scene_id": ch.scene_id,
                "scene_source": ch.scene_source,
                "scene_sha384": ch.scene_sha384,
                "max_occupants": int(ch.max_occupants),
                "disappearing_ttl_seconds": ch.disappearing_ttl_seconds,
            }
            if ch.type == "dm" and ch.id in dm_threads_by_id:
                ch_payload["is_group"] = bool(dm_threads_by_id[ch.id].is_group)
            candidates.append(("channel_state", str(ch.id), ch_payload))

        # 2. Active identity keys (public PQ keys + ciphertext device labels only).
        id_keys = (
            await db.execute(
                select(UserIdentityKey)
                .where(UserIdentityKey.revoked_at.is_(None))
                .order_by(UserIdentityKey.created_at.asc(), UserIdentityKey.device_id.asc())
            )
        ).scalars().all()
        for ik in id_keys:
            candidates.append(
                (
                    "identity_key",
                    str(ik.device_id),
                    {
                        "id": str(ik.id),
                        "user_id": str(ik.user_id),
                        "device_id": str(ik.device_id),
                        "device_label_ciphertext": b64_encode(ik.device_label_ciphertext),
                        "ik_sig_pub": b64_encode(ik.ik_sig_pub),
                        "dk_kem_pub": b64_encode(ik.dk_kem_pub),
                        "device_self_sig": b64_encode(ik.device_self_sig),
                        "fingerprint_sha384": ik.fingerprint_sha384.lower(),
                    },
                )
            )

        # 3. CEK epochs & opaque KEM-wrapped envelopes (batched, zero plaintext CEK).
        epochs_map: dict[tuple[UUID, int], ChannelKeyEpoch] = {
            (ep.channel_id, int(ep.epoch)): ep
            for ep in (await db.execute(select(ChannelKeyEpoch))).scalars().all()
        }
        env_offset = 0
        while True:
            envelopes = (
                await db.execute(
                    select(ChannelKeyEnvelope)
                    .order_by(
                        ChannelKeyEnvelope.channel_id.asc(),
                        ChannelKeyEnvelope.epoch.asc(),
                        ChannelKeyEnvelope.recipient_device_id.asc(),
                    )
                    .limit(_batch_size)
                    .offset(env_offset)
                )
            ).scalars().all()
            if not envelopes:
                break
            for env in envelopes:
                ep = epochs_map.get((env.channel_id, int(env.epoch)))
                entity_id = f"{env.channel_id}:{env.epoch}:{env.recipient_device_id}"
                candidates.append(
                    (
                        "cek_envelope",
                        entity_id,
                        {
                            "channel_id": str(env.channel_id),
                            "epoch": int(env.epoch),
                            "recipient_device_id": str(env.recipient_device_id),
                            "sender_device_id": str(env.sender_device_id),
                            "kem_ciphertext": b64_encode(env.kem_ciphertext),
                            "wrapped_cek": b64_encode(env.wrapped_cek),
                            "sender_sig": b64_encode(env.sender_sig),
                            "epoch_created_by_device_id": str(ep.created_by_device_id)
                            if ep is not None
                            else str(env.sender_device_id),
                            "rotation_reason": ep.rotation_reason if ep is not None else "snapshot",
                        },
                    )
                )
            if len(envelopes) < _batch_size:
                break
            env_offset += _batch_size

        # 4. Messages: ciphertext-only for active rows, tombstones for deleted/expired rows.
        # Strictly exclude delete_on_delivery / queued messages from Hearth Keeper snapshots.
        excluded_msg_ids: set[UUID] = set()
        msg_offset = 0
        while True:
            messages = (
                await db.execute(
                    select(Message)
                    .order_by(Message.created_at.asc(), Message.id.asc())
                    .limit(_batch_size)
                    .offset(msg_offset)
                )
            ).scalars().all()
            if not messages:
                break
            for msg in messages:
                if msg.channel_id in dod_dm_ids or msg.queue_expires_at is not None:
                    excluded_msg_ids.add(msg.id)
                    continue
                is_expired = msg.expires_at is not None and ensure_utc(msg.expires_at) <= now
                if msg.deleted_at is not None or is_expired:
                    candidates.append(
                        (
                            "message_tombstone",
                            str(msg.id),
                            {
                                "message_id": str(msg.id),
                                "channel_id": str(msg.channel_id),
                                "reason": "deleted" if msg.deleted_at is not None else "expired",
                                "deleted_at": _iso_or_none(msg.deleted_at or msg.expires_at),
                            },
                        )
                    )
                else:
                    candidates.append(
                        (
                            "message_ciphertext",
                            str(msg.id),
                            {
                                "message_id": str(msg.id),
                                "channel_id": str(msg.channel_id),
                                "author_id": str(msg.author_id),
                                "sender_device_id": str(msg.sender_device_id),
                                "epoch": int(msg.epoch),
                                "reply_to_id": str(msg.reply_to_id)
                                if msg.reply_to_id is not None
                                else None,
                                "message_type": msg.message_type,
                                "nonce": b64_encode(msg.nonce),
                                "ciphertext": b64_encode(msg.ciphertext),
                                "sender_sig": b64_encode(msg.sender_sig)
                                if msg.sender_sig is not None
                                else None,
                                "chain_index": msg.chain_index,
                                "ratchet_header_json": msg.ratchet_header_json,
                                "expires_at": _iso_or_none(msg.expires_at),
                                "edited_at": _iso_or_none(msg.edited_at),
                                "created_at": _iso_or_none(msg.created_at),
                            },
                        )
                    )
            if len(messages) < _batch_size:
                break
            msg_offset += _batch_size

        # 5. Encrypted attachment blob manifests (ZERO filenames, MIME types, or disk paths).
        # Skip re-hashing unchanged immutable .enc blobs already recorded in latest_digests.
        att_offset = 0
        while True:
            attachments = (
                await db.execute(
                    select(Attachment)
                    .order_by(Attachment.created_at.asc(), Attachment.id.asc())
                    .limit(_batch_size)
                    .offset(att_offset)
                )
            ).scalars().all()
            if not attachments:
                break
            for att in attachments:
                if att.channel_id in dod_dm_ids or (
                    att.message_id is not None and att.message_id in excluded_msg_ids
                ):
                    continue
                att_id_s = str(att.id)
                safe_path = resolve_safe_upload_path(cfg.uploads_dir, att.storage_uuid_path)
                file_exists = safe_path is not None and safe_path.is_file()
                if (
                    att_id_s in existing_blob_sha384
                    and existing_blob_sha384[att_id_s] is not None
                    and file_exists
                ):
                    blob_sha384: str | None = existing_blob_sha384[att_id_s]
                elif file_exists and safe_path is not None:
                    blob_sha384 = await asyncio.to_thread(_file_sha384_hex, safe_path)
                else:
                    blob_sha384 = None
                candidates.append(
                    (
                        "blob_manifest",
                        att_id_s,
                        {
                            "blob_id": att_id_s,
                            "message_id": str(att.message_id)
                            if att.message_id is not None
                            else None,
                            "channel_id": str(att.channel_id),
                            "uploader_id": str(att.uploader_id),
                            "ciphertext_byte_size": int(att.ciphertext_byte_size),
                            "sha384": blob_sha384,
                            "created_at": _iso_or_none(att.created_at),
                        },
                    )
                )
            if len(attachments) < _batch_size:
                break
            att_offset += _batch_size

        # 6. Encrypted polls (question & option label ciphertexts only).
        polls = (
            await db.execute(select(Poll).order_by(Poll.created_at.asc(), Poll.id.asc()))
        ).scalars().all()
        options_by_poll: dict[UUID, list[PollOption]] = {}
        for opt in (
            await db.execute(select(PollOption).order_by(PollOption.position.asc()))
        ).scalars().all():
            options_by_poll.setdefault(opt.poll_id, []).append(opt)
        for poll in polls:
            if poll.channel_id in dod_dm_ids or poll.message_id in excluded_msg_ids:
                continue
            opts_payload = [
                {
                    "id": str(opt.id),
                    "label_ciphertext": b64_encode(opt.label_ciphertext),
                    "label_nonce": b64_encode(opt.label_nonce),
                    "position": int(opt.position),
                }
                for opt in options_by_poll.get(poll.id, [])
            ]
            candidates.append(
                (
                    "poll_ciphertext",
                    str(poll.id),
                    {
                        "poll_id": str(poll.id),
                        "message_id": str(poll.message_id),
                        "channel_id": str(poll.channel_id),
                        "epoch": int(poll.epoch),
                        "question_ciphertext": b64_encode(poll.question_ciphertext),
                        "question_nonce": b64_encode(poll.question_nonce),
                        "sender_device_id": str(poll.sender_device_id),
                        "sender_sig": b64_encode(poll.sender_sig),
                        "allows_multi_select": bool(poll.allows_multi_select),
                        "closes_at": _iso_or_none(poll.closes_at),
                        "closed_at": _iso_or_none(poll.closed_at),
                        "options": opts_payload,
                    },
                )
            )

        # 7. Non-expired encrypted Hearth Traces (batched).
        trace_offset = 0
        while True:
            traces = (
                await db.execute(
                    select(HearthTrace)
                    .where(HearthTrace.expires_at > now)
                    .order_by(HearthTrace.created_at.asc(), HearthTrace.id.asc())
                    .limit(_batch_size)
                    .offset(trace_offset)
                )
            ).scalars().all()
            if not traces:
                break
            for tr in traces:
                candidates.append(
                    (
                        "trace_ciphertext",
                        str(tr.id),
                        {
                            "trace_id": str(tr.id),
                            "channel_id": str(tr.channel_id),
                            "author_id": str(tr.author_id),
                            "sender_device_id": str(tr.sender_device_id),
                            "surface_id": tr.surface_id,
                            "trace_kind": tr.trace_kind,
                            "epoch": int(tr.epoch),
                            "meta_nonce": b64_encode(tr.meta_nonce),
                            "meta_ciphertext": b64_encode(tr.meta_ciphertext),
                            "sender_sig": b64_encode(tr.sender_sig),
                            "ciphertext_byte_size": int(tr.ciphertext_byte_size),
                            "blob_uploaded": bool(tr.blob_uploaded),
                            "expires_at": _iso_or_none(tr.expires_at),
                            "created_at": _iso_or_none(tr.created_at),
                        },
                    )
                )
            if len(traces) < _batch_size:
                break
            trace_offset += _batch_size

        # Phase B: Only hold FOR UPDATE row lock during fast log-head read + append + commit.
        await db.execute(select(ServerSettings.id).where(ServerSettings.id == 1).with_for_update())
        head_seq, prev_hash = await _get_log_head(db)

        appended = 0
        for entry_type, entity_id, payload in candidates:
            digest = _payload_digest(payload)
            if latest_digests.get((entry_type, entity_id)) == digest:
                continue
            head_seq += 1
            entry_hash = compute_replication_entry_hash(
                prev_hash,
                head_seq,
                entry_type,
                entity_id,
                payload,
            )
            server_sig = await asyncio.to_thread(
                sign_replication_entry,
                server_priv,
                entry_hash,
            )
            db.add(
                ReplicationLogEntry(
                    seq=head_seq,
                    prev_entry_hash=prev_hash,
                    entry_hash=entry_hash,
                    entry_type=entry_type,
                    entity_id=entity_id,
                    payload_json=payload,
                    server_sig=server_sig,
                )
            )
            prev_hash = entry_hash
            latest_digests[(entry_type, entity_id)] = digest
            appended += 1

        if appended > 0:
            await db.commit()

    return SnapshotResponse(appended=appended, head_seq=head_seq, head_entry_hash=prev_hash)


@router.get("/keeper/log", response_model=ReplicationLogPageResponse)
async def get_keeper_replication_log(
    request: Request,
    since_seq: Annotated[int, Query(ge=0)] = 0,
    limit: Annotated[int, Query(ge=1, le=500)] = 500,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> ReplicationLogPageResponse:
    """Return hash-chained zero-plaintext replication log entries for a registered keeper."""
    keeper = await _require_registered_keeper(db, auth)
    await acheck_rate_limit(
        request,
        "keeper_log",
        limit=60,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    rows = (
        await db.execute(
            select(ReplicationLogEntry)
            .where(ReplicationLogEntry.seq > since_seq)
            .order_by(ReplicationLogEntry.seq.asc())
            .limit(limit + 1)
        )
    ).scalars().all()
    has_more = len(rows) > limit
    page = rows[:limit]
    head_seq, _ = await _get_log_head(db)
    next_since = int(page[-1].seq) if page else since_seq

    if page and next_since > int(keeper.last_synced_seq or 0):
        keeper.last_synced_seq = next_since
        await db.commit()

    return ReplicationLogPageResponse(
        entries=[
            ReplicationLogEntryPublic(
                seq=int(row.seq),
                prev_entry_hash=row.prev_entry_hash,
                entry_hash=row.entry_hash,
                entry_type=row.entry_type,
                entity_id=row.entity_id,
                payload_json=row.payload_json,
                server_sig=b64_encode(row.server_sig),
                created_at=row.created_at,
            )
            for row in page
        ],
        head_seq=head_seq,
        next_since_seq=next_since,
        has_more=has_more,
    )


@router.get("/keeper/blobs/{blob_id}")
async def download_keeper_blob(
    blob_id: UUID,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> StreamingResponse:
    """Stream raw encrypted ``.enc`` blob strictly for registered Hearth Keepers."""
    await _require_registered_keeper(db, auth)
    await acheck_rate_limit(
        request,
        "keeper_blobs",
        limit=120,
        window_seconds=60,
        extra_key=str(auth.user.id),
    )
    att = await db.get(Attachment, blob_id)
    if att is None:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted blob not found",
        )
    if auth.user.role not in ("owner", "admin"):
        channel = await db.get(Channel, att.channel_id)
        if channel is None:
            raise HTTPException(
                status_code=status.HTTP_404_NOT_FOUND,
                detail="Encrypted blob channel not found",
            )
        if channel.is_private or channel.type == "dm":
            membership = await db.get(ChannelMember, (channel.id, auth.user.id))
            if membership is None:
                raise HTTPException(
                    status_code=status.HTTP_403_FORBIDDEN,
                    detail="Not authorized to mirror encrypted blobs from this private channel",
                )
    cfg: Settings = request.app.state.settings
    safe_path = resolve_safe_upload_path(cfg.uploads_dir, att.storage_uuid_path)
    if safe_path is None or not safe_path.is_file():
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Encrypted blob file missing on disk",
        )
    sha384_hex = await asyncio.to_thread(_file_sha384_hex, safe_path)
    await db.close()
    from fastapi.responses import FileResponse

    return FileResponse(
        safe_path,
        media_type="application/octet-stream",
        headers={
            "Content-Disposition": f'attachment; filename="{blob_id}.enc"',
            "X-Campfire-Blob-Sha384": sha384_hex,
            "X-Content-Type-Options": "nosniff",
            "Content-Security-Policy": "default-src 'none'",
            "Cache-Control": "private, no-store",
        },
    )


# ---------------------------------------------------------------------------
# Owner-only Re-Pitch Resurrection Endpoint
# ---------------------------------------------------------------------------


@router.post("/admin/community/repitch", response_model=RepitchResponse)
async def repitch_community(
    body: RepitchRequest,
    request: Request,
    auth: AuthContext = Depends(require_role("owner")),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RepitchResponse:
    """Verify hash-chained replication log (+ optional migration cert) and resurrect community."""
    await ensure_staff_mfa_enrolled(db, auth)
    cfg: Settings = request.app.state.settings
    source_pub = decode_b64_bytes(
        body.source_server_sig_pub,
        field_name="source_server_sig_pub",
        exact_len=HYBRID_SIG_PUB_LEN,
    )

    # 1. Verify optional DomainMigrationCertificate strictly BEFORE mutating state.
    verified_cert_cid: str | None = None
    verified_stewards: list[dict[str, str]] | None = None
    verified_threshold: int | None = None
    verified_norm_url: str | None = None
    if body.migration_cert is not None:
        if body.stewards is None or body.threshold is None:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="stewards and threshold are required when migration_cert is provided",
            )
        verified_stewards = _validate_steward_list(body.stewards)
        verified_threshold = body.threshold
        try:
            derived_cid = compute_community_id(
                verified_threshold,
                [s["steward_sig_fp"] for s in verified_stewards],
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail=str(exc),
            ) from exc
        async with _get_sig_verify_semaphore():
            ok, reason = await asyncio.to_thread(
                verify_migration_cert,
                body.migration_cert,
                verified_stewards,
                required_threshold=verified_threshold,
                expected_community_id=derived_cid,
            )
        if not ok:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Migration certificate rejected: {reason}",
            )
        local_fp = str(request.app.state.server_sig_fingerprint_sha384).lower()
        if not hmac.compare_digest(
            str(body.migration_cert["new_server_sig_fp"]).lower(), local_fp
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Migration certificate new_server_sig_fp does not match this server",
            )
        verified_norm_url = _validate_migration_target_url(
            str(body.migration_cert["new_api_base_url"]),
            str(body.migration_cert["new_domain"]),
            allowlist=cfg.federation_allowlist_hosts,
        )
        verified_cert_cid = derived_cid

    # 2. Verify entire replication log hash chain & source server PQ signatures.
    if len(body.entries) > REPITCH_MAX_ENTRIES:
        raise HTTPException(
            status_code=status.HTTP_413_CONTENT_TOO_LARGE,
            detail=f"Replication log exceeds maximum entry count ({REPITCH_MAX_ENTRIES})",
        )
    expected_prev = REPLICATION_GENESIS_PREV_HASH
    expected_seq = 1
    manifest_sha384_by_blob: dict[str, str] = {}
    tombstoned_msg_ids: set[UUID] = set()

    for entry in body.entries:
        if entry.entry_type not in REPLICATION_ENTRY_TYPES:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Unsupported entry_type: {entry.entry_type}",
            )
        if entry.seq != expected_seq:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=(
                    f"Replication log sequence gap/mismatch: "
                    f"got {entry.seq}, expected {expected_seq}"
                ),
            )
        if not hmac.compare_digest(entry.prev_entry_hash, expected_prev):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Replication log hash chain broken at seq {entry.seq}",
            )
        try:
            computed_hash = compute_replication_entry_hash(
                entry.prev_entry_hash,
                entry.seq,
                entry.entry_type,
                entry.entity_id,
                entry.payload_json,
            )
        except ValueError as exc:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid replication entry at seq {entry.seq}: {exc}",
            ) from exc
        if not hmac.compare_digest(computed_hash, entry.entry_hash):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Entry hash mismatch at seq {entry.seq}",
            )
        sig_bytes = decode_b64_bytes(
            entry.server_sig,
            field_name="server_sig",
            exact_len=HYBRID_SIG_LEN,
        )
        async with _get_sig_verify_semaphore():
            sig_ok = await asyncio.to_thread(
                verify_replication_entry,
                source_pub,
                entry.entry_hash,
                sig_bytes,
            )
        if not sig_ok:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail=f"Invalid source server signature at seq {entry.seq}",
            )
        if entry.entry_type == "message_tombstone":
            tombstoned_msg_ids.add(UUID(str(entry.payload_json["message_id"])))
        elif entry.entry_type == "blob_manifest":
            sha = entry.payload_json.get("sha384")
            bid = str(entry.payload_json.get("blob_id") or "")
            if not bid:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"blob_manifest missing blob_id at seq {entry.seq}",
                )
            if not isinstance(sha, str) or not _HEX_SHA384_LOWER_RE.fullmatch(sha):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"blob_manifest missing or invalid sha384 at seq {entry.seq}",
                )
            manifest_sha384_by_blob[bid] = sha

        expected_prev = entry.entry_hash
        expected_seq += 1

    # 3. Validate supplied encrypted blobs BEFORE mutating DB or disk.
    decoded_blobs: dict[UUID, bytes] = {}
    total_blob_bytes = 0
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Server not initialized",
        )
    max_upload = int(server_cfg.max_upload_bytes)
    if body.blobs:
        def _decode_and_hash_blob(b64_str: str) -> tuple[bytes, str]:
            decoded = base64.b64decode(b64_str, validate=True)
            return decoded, hashlib.sha384(decoded).hexdigest()

        for raw_bid, raw_b64 in body.blobs.items():
            try:
                bid = UUID(raw_bid)
            except ValueError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid blob UUID: {raw_bid}",
                ) from exc
            try:
                blob_bytes, actual_sha = await asyncio.to_thread(_decode_and_hash_blob, raw_b64)
            except Exception as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Invalid base64 for blob {bid}",
                ) from exc
            if len(blob_bytes) > max_upload:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=f"Blob {bid} exceeds max_upload_bytes",
                )
            total_blob_bytes += len(blob_bytes)
            if total_blob_bytes > REPITCH_MAX_TOTAL_BLOB_BYTES:
                raise HTTPException(
                    status_code=status.HTTP_413_CONTENT_TOO_LARGE,
                    detail=(
                        f"Aggregate decoded blobs exceed limit "
                        f"({REPITCH_MAX_TOTAL_BLOB_BYTES} bytes)"
                    ),
                )
            expected_sha = manifest_sha384_by_blob.get(str(bid))
            if expected_sha is None:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Blob {bid} has no verified blob_manifest sha384 entry",
                )
            if not hmac.compare_digest(actual_sha, expected_sha):
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Blob {bid} SHA-384 integrity check failed",
                )
            decoded_blobs[bid] = blob_bytes

    # 4. Apply verified state inside a lock.
    now = datetime.now(UTC)
    channels_restored = 0
    identity_keys_restored = 0
    cek_envelopes_restored = 0
    messages_restored = 0
    messages_skipped_tombstoned = 0
    polls_restored = 0
    traces_restored = 0
    blobs_restored = 0

    async with _get_rep_log_lock(request.app.state):
        if verified_cert_cid is not None and body.migration_cert is not None:
            server_cfg.community_id = verified_cert_cid
            server_cfg.quorum_threshold = verified_threshold
            server_cfg.quorum_seq = max(int(server_cfg.quorum_seq or 0), 1)
            server_cfg.quorum_stewards_json = verified_stewards or []
            server_cfg.latest_migration_cert_json = body.migration_cert
            mseq = int(body.migration_cert["monotonic_seq"])
            existing_cert = (
                await db.execute(
                    select(CommunityMigrationCert.id).where(
                        CommunityMigrationCert.community_id == verified_cert_cid,
                        CommunityMigrationCert.monotonic_seq == mseq,
                    )
                )
            ).scalar_one_or_none()
            if existing_cert is None:
                db.add(
                    CommunityMigrationCert(
                        community_id=verified_cert_cid,
                        monotonic_seq=mseq,
                        old_domain=str(body.migration_cert["old_domain"]).strip().lower(),
                        new_domain=str(body.migration_cert["new_domain"]).strip().lower(),
                        new_api_base_url=verified_norm_url or "",
                        new_server_sig_fp=str(
                            body.migration_cert["new_server_sig_fp"]
                        ).strip().lower(),
                        cert_json=body.migration_cert,
                    )
                )

        # Group latest entry per (entry_type, entity_id) for clean replay.
        latest_by_type: dict[str, dict[str, dict[str, Any]]] = {}
        for entry in body.entries:
            latest_by_type.setdefault(entry.entry_type, {})[entry.entity_id] = entry.payload_json

        # Channels first.
        restored_channel_is_group: dict[UUID, bool] = {}
        for pjson in latest_by_type.get("channel_state", {}).values():
            cid = UUID(str(pjson["id"]))
            if isinstance(pjson.get("is_group"), bool):
                restored_channel_is_group[cid] = pjson["is_group"]
            if await db.get(Channel, cid) is not None:
                continue
            name_ct_raw = pjson.get("name_ciphertext")
            db.add(
                Channel(
                    id=cid,
                    name=str(pjson["name"])[:100],
                    name_ciphertext=base64.b64decode(name_ct_raw, validate=True)
                    if isinstance(name_ct_raw, str)
                    else None,
                    type=str(pjson["type"]),
                    position=int(pjson.get("position", 0)),
                    is_private=bool(pjson.get("is_private", False)),
                    is_archived=bool(pjson.get("is_archived", False)),
                    is_listed=bool(pjson.get("is_listed", False)),
                    federation_access=str(pjson.get("federation_access", "local_only")),
                    current_key_epoch=max(1, int(pjson.get("current_key_epoch", 1))),
                    theme_tag=pjson.get("theme_tag"),
                    scene_id=pjson.get("scene_id"),
                    scene_source=str(pjson.get("scene_source", "builtin")),
                    scene_sha384=pjson.get("scene_sha384"),
                    max_occupants=max(2, min(16, int(pjson.get("max_occupants", 16)))),
                    disappearing_ttl_seconds=pjson.get("disappearing_ttl_seconds"),
                )
            )
            channels_restored += 1
        await db.flush()

        # Active identity keys.
        home_domain = cfg.home_domain.strip().lower()
        for pjson in latest_by_type.get("identity_key", {}).values():
            ik_pk = UUID(str(pjson["id"]))
            dev_id = UUID(str(pjson["device_id"]))
            existing_dev = (
                await db.execute(
                    select(UserIdentityKey.id)
                    .where(
                        or_(
                            UserIdentityKey.device_id == dev_id,
                            UserIdentityKey.id == ik_pk,
                        )
                    )
                    .limit(1)
                )
            ).first()
            if existing_dev is not None:
                continue
            uid = UUID(str(pjson["user_id"]))
            await _ensure_restored_stub_user(db, uid, home_domain)
            db.add(
                UserIdentityKey(
                    id=ik_pk,
                    user_id=uid,
                    device_id=dev_id,
                    device_label_ciphertext=base64.b64decode(
                        pjson["device_label_ciphertext"], validate=True
                    ),
                    ik_sig_pub=base64.b64decode(pjson["ik_sig_pub"], validate=True),
                    dk_kem_pub=base64.b64decode(pjson["dk_kem_pub"], validate=True),
                    device_self_sig=base64.b64decode(pjson["device_self_sig"], validate=True),
                    fingerprint_sha384=str(pjson["fingerprint_sha384"]).lower(),
                )
            )
            identity_keys_restored += 1
        await db.flush()

        # CEK epochs & envelopes.
        for pjson in latest_by_type.get("cek_envelope", {}).values():
            ch_id = UUID(str(pjson["channel_id"]))
            epoch = int(pjson["epoch"])
            rec_dev_id = UUID(str(pjson["recipient_device_id"]))
            if await db.get(Channel, ch_id) is None:
                continue
            if await db.get(ChannelKeyEpoch, (ch_id, epoch)) is None:
                db.add(
                    ChannelKeyEpoch(
                        channel_id=ch_id,
                        epoch=epoch,
                        created_by_device_id=UUID(
                            str(pjson.get("epoch_created_by_device_id", pjson["sender_device_id"]))
                        ),
                        rotation_reason=str(pjson.get("rotation_reason", "repitch"))[:64],
                    )
                )
                await db.flush()
            if await db.get(ChannelKeyEnvelope, (ch_id, epoch, rec_dev_id)) is not None:
                continue
            db.add(
                ChannelKeyEnvelope(
                    channel_id=ch_id,
                    epoch=epoch,
                    recipient_device_id=rec_dev_id,
                    sender_device_id=UUID(str(pjson["sender_device_id"])),
                    kem_ciphertext=base64.b64decode(pjson["kem_ciphertext"], validate=True),
                    wrapped_cek=base64.b64decode(pjson["wrapped_cek"], validate=True),
                    sender_sig=base64.b64decode(pjson["sender_sig"], validate=True),
                )
            )
            cek_envelopes_restored += 1
        await db.flush()

        # Messages (skip tombstoned and expired).
        for pjson in latest_by_type.get("message_ciphertext", {}).values():
            mid = UUID(str(pjson["message_id"]))
            if mid in tombstoned_msg_ids:
                messages_skipped_tombstoned += 1
                continue
            exp_dt = _parse_iso_dt(pjson.get("expires_at"))
            if exp_dt is not None and exp_dt <= now:
                messages_skipped_tombstoned += 1
                continue
            if await db.get(Message, mid) is not None:
                continue
            ch_id = UUID(str(pjson["channel_id"]))
            ch_row = await db.get(Channel, ch_id)
            if ch_row is None:
                continue
            msg_type = str(pjson.get("message_type", "default"))
            raw_sig = pjson.get("sender_sig")
            if raw_sig is None:
                dm_row = await db.get(DmThread, ch_id)
                is_one_to_one_dm = (
                    ch_row.type == "dm"
                    and msg_type == "default"
                    and (
                        (dm_row is not None and dm_row.is_group is False)
                        or (
                            dm_row is None
                            and restored_channel_is_group.get(ch_id) is False
                        )
                    )
                )
                if not is_one_to_one_dm:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="sender_sig is required outside 1:1 direct messages",
                    )
                if getattr(cfg, "require_ratchet_for_deniable_dm", True):
                    raw_rh = pjson.get("ratchet_header_json") or pjson.get("ratchet_header")
                    if not raw_rh or str(raw_rh).strip() in ("", "{}", "null"):
                        raise HTTPException(
                            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                            detail="ratchet_header required for restored unsigned 1:1 DM",
                        )
                restored_sig: bytes | None = None
            else:
                if not isinstance(raw_sig, str) or not raw_sig.strip():
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="sender_sig must be a valid non-empty base64 hybrid signature",
                    )
                try:
                    restored_sig = base64.b64decode(raw_sig, validate=True)
                except ValueError as exc:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail="Invalid base64 encoding for sender_sig",
                    ) from exc
                if len(restored_sig) != HYBRID_SIG_LEN:
                    raise HTTPException(
                        status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                        detail=f"sender_sig must decode to exactly {HYBRID_SIG_LEN} bytes",
                    )
            author_id = UUID(str(pjson["author_id"]))
            await _ensure_restored_stub_user(db, author_id, home_domain)
            reply_raw = pjson.get("reply_to_id")
            db.add(
                Message(
                    id=mid,
                    channel_id=ch_id,
                    author_id=author_id,
                    sender_device_id=UUID(str(pjson["sender_device_id"])),
                    epoch=int(pjson["epoch"]),
                    reply_to_id=UUID(str(reply_raw)) if reply_raw else None,
                    message_type=msg_type,
                    nonce=base64.b64decode(pjson["nonce"], validate=True),
                    ciphertext=base64.b64decode(pjson["ciphertext"], validate=True),
                    sender_sig=restored_sig,
                    chain_index=pjson.get("chain_index"),
                    ratchet_header_json=pjson.get("ratchet_header_json"),
                    expires_at=exp_dt,
                    edited_at=_parse_iso_dt(pjson.get("edited_at")),
                    created_at=_parse_iso_dt(pjson.get("created_at")) or now,
                )
            )
            messages_restored += 1
        await db.flush()

        # Polls.
        for pjson in latest_by_type.get("poll_ciphertext", {}).values():
            pid = UUID(str(pjson["poll_id"]))
            mid = UUID(str(pjson["message_id"]))
            if mid in tombstoned_msg_ids or await db.get(Message, mid) is None:
                continue
            if await db.get(Poll, pid) is not None:
                continue
            db.add(
                Poll(
                    id=pid,
                    message_id=mid,
                    channel_id=UUID(str(pjson["channel_id"])),
                    epoch=int(pjson["epoch"]),
                    question_ciphertext=base64.b64decode(
                        pjson["question_ciphertext"], validate=True
                    ),
                    question_nonce=base64.b64decode(pjson["question_nonce"], validate=True),
                    sender_device_id=UUID(str(pjson["sender_device_id"])),
                    sender_sig=base64.b64decode(pjson["sender_sig"], validate=True),
                    allows_multi_select=bool(pjson.get("allows_multi_select", False)),
                    closes_at=_parse_iso_dt(pjson.get("closes_at")),
                    closed_at=_parse_iso_dt(pjson.get("closed_at")),
                )
            )
            await db.flush()
            for opt in pjson.get("options", []):
                oid = UUID(str(opt["id"]))
                if await db.get(PollOption, oid) is not None:
                    continue
                db.add(
                    PollOption(
                        id=oid,
                        poll_id=pid,
                        label_ciphertext=base64.b64decode(
                            opt["label_ciphertext"], validate=True
                        ),
                        label_nonce=base64.b64decode(opt["label_nonce"], validate=True),
                        position=int(opt["position"]),
                    )
                )
            polls_restored += 1

        # Traces (non-expired only).
        for pjson in latest_by_type.get("trace_ciphertext", {}).values():
            tid = UUID(str(pjson["trace_id"]))
            exp_dt = _parse_iso_dt(pjson.get("expires_at"))
            if exp_dt is None or exp_dt <= now:
                continue
            if await db.get(HearthTrace, tid) is not None:
                continue
            ch_id = UUID(str(pjson["channel_id"]))
            if await db.get(Channel, ch_id) is None:
                continue
            author_id = UUID(str(pjson["author_id"]))
            await _ensure_restored_stub_user(db, author_id, home_domain)
            db.add(
                HearthTrace(
                    id=tid,
                    channel_id=ch_id,
                    author_id=author_id,
                    sender_device_id=UUID(str(pjson["sender_device_id"])),
                    surface_id=str(pjson["surface_id"])[:64],
                    trace_kind=str(pjson["trace_kind"]),
                    epoch=int(pjson["epoch"]),
                    meta_nonce=base64.b64decode(pjson["meta_nonce"], validate=True),
                    meta_ciphertext=base64.b64decode(pjson["meta_ciphertext"], validate=True),
                    sender_sig=base64.b64decode(pjson["sender_sig"], validate=True),
                    ciphertext_byte_size=int(pjson.get("ciphertext_byte_size", 0)),
                    blob_uploaded=bool(pjson.get("blob_uploaded", False)),
                    expires_at=exp_dt,
                    created_at=_parse_iso_dt(pjson.get("created_at")) or now,
                )
            )
            traces_restored += 1

        # Collect verified encrypted blobs to stage AFTER DB validation flushes cleanly.
        staged_plan: list[tuple[Path, Path, bytes]] = []
        created_temps: list[Path] = []
        placed_targets: list[Path] = []
        cfg.uploads_dir.mkdir(parents=True, exist_ok=True)
        for pjson in latest_by_type.get("blob_manifest", {}).values():
            bid = UUID(str(pjson["blob_id"]))
            ch_id = UUID(str(pjson["channel_id"]))
            if await db.get(Channel, ch_id) is None:
                continue
            uploader_id = UUID(str(pjson["uploader_id"]))
            await _ensure_restored_stub_user(db, uploader_id, home_domain)
            mid_raw = pjson.get("message_id")
            safe_mid: UUID | None = None
            if mid_raw:
                cand_mid = UUID(str(mid_raw))
                if (
                    cand_mid not in tombstoned_msg_ids
                    and await db.get(Message, cand_mid) is not None
                ):
                    safe_mid = cand_mid
            filename = f"{bid}.enc"
            blob_bytes = decoded_blobs.get(bid)
            existing_att = await db.get(Attachment, bid)
            if blob_bytes is not None:
                target_path = resolve_safe_upload_path(cfg.uploads_dir, filename)
                if target_path is None:
                    raise HTTPException(
                        status_code=status.HTTP_400_BAD_REQUEST,
                        detail="Refusing unsafe blob target path",
                    )
                if existing_att is not None:
                    if not os.path.lexists(target_path):
                        staged_path = cfg.uploads_dir / f".repitch-{bid}-{uuid4().hex}.tmp"
                        staged_plan.append((staged_path, target_path, blob_bytes))
                else:
                    if os.path.lexists(target_path):
                        raise HTTPException(
                            status_code=status.HTTP_409_CONFLICT,
                            detail=f"Refusing to overwrite existing blob file for {bid}",
                        )
                    staged_path = cfg.uploads_dir / f".repitch-{bid}-{uuid4().hex}.tmp"
                    staged_plan.append((staged_path, target_path, blob_bytes))
            if existing_att is None:
                db.add(
                    Attachment(
                        id=bid,
                        message_id=safe_mid,
                        channel_id=ch_id,
                        uploader_id=uploader_id,
                        storage_uuid_path=filename,
                        ciphertext_byte_size=len(blob_bytes)
                        if blob_bytes is not None
                        else int(pjson.get("ciphertext_byte_size", 0)),
                        created_at=_parse_iso_dt(pjson.get("created_at")) or now,
                    )
                )

        # Persist verified replication log entries (replace only if empty).
        current_head, _ = await _get_log_head(db)
        entries_restored = 0
        if current_head == 0 and body.entries:
            for entry in body.entries:
                db.add(
                    ReplicationLogEntry(
                        seq=entry.seq,
                        prev_entry_hash=entry.prev_entry_hash,
                        entry_hash=entry.entry_hash,
                        entry_type=entry.entry_type,
                        entity_id=entry.entity_id,
                        payload_json=entry.payload_json,
                        server_sig=decode_b64_bytes(
                            entry.server_sig,
                            field_name="server_sig",
                            exact_len=HYBRID_SIG_LEN,
                        ),
                    )
                )
                entries_restored += 1

        db.add(
            ModerationLog(
                action="community_repitch",
                actor_id=auth.user.id,
                notes_encrypted=encrypt_mod_log_note(
                    cfg.secret_key_bytes,
                    f"entries={entries_restored} "
                    f"messages={messages_restored} blobs={len(staged_plan)}",
                ),
            )
        )

        # Flush DB transaction first so constraint errors fail before touching disk.
        try:
            await db.flush()
            if entries_restored > 0 and _get_dialect_name(db) == "postgresql":
                await db.execute(
                    text(
                        "SELECT setval("
                        "pg_get_serial_sequence('replication_log_entries', 'seq'), "
                        "(SELECT COALESCE(MAX(seq), 1) FROM replication_log_entries), "
                        "true)"
                    )
                )
            for staged_path, _target_path, blob_bytes in staged_plan:
                fd = os.open(
                    staged_path,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                )
                created_temps.append(staged_path)
                with os.fdopen(fd, "wb") as handle:
                    handle.write(blob_bytes)
                    handle.flush()
            for staged_path, target_path, _blob_bytes in staged_plan:
                os.replace(staged_path, target_path)
                created_temps.remove(staged_path)
                placed_targets.append(target_path)
                blobs_restored += 1
            await db.commit()
        except BaseException:
            for tmp_path in created_temps:
                try:
                    tmp_path.unlink(missing_ok=True)
                except OSError:
                    logger.warning(
                        "failed to remove staged repitch temp file",
                        extra={"path": str(tmp_path)},
                    )
            for dst_path in placed_targets:
                try:
                    dst_path.unlink(missing_ok=True)
                except OSError:
                    logger.warning(
                        "failed to rollback placed repitch blob file",
                        extra={"path": str(dst_path)},
                    )
            raise
        head_seq, _ = await _get_log_head(db)

    invalidate_local_server_card_cache(request.app.state)
    from campfire_server.info_cache import invalidate_info_cache

    invalidate_info_cache(request)
    if verified_cert_cid is not None and body.migration_cert is not None:
        ws_hub = getattr(request.app.state, "ws_hub", None)
        if ws_hub is not None and hasattr(ws_hub, "broadcast_all"):
            await ws_hub.broadcast_all(
                "community_migration_announced",
                {
                    "community_id": verified_cert_cid,
                    "monotonic_seq": int(body.migration_cert["monotonic_seq"]),
                    "old_domain": str(body.migration_cert["old_domain"]).strip().lower(),
                    "new_domain": str(body.migration_cert["new_domain"]).strip().lower(),
                    "new_api_base_url": verified_norm_url,
                    "new_server_sig_fp": str(
                        body.migration_cert["new_server_sig_fp"]
                    ).strip().lower(),
                    "cert": body.migration_cert,
                },
            )

    return RepitchResponse(
        ok=True,
        community_id=server_cfg.community_id,
        entries_restored=entries_restored,
        channels_restored=channels_restored,
        identity_keys_restored=identity_keys_restored,
        cek_envelopes_restored=cek_envelopes_restored,
        messages_restored=messages_restored,
        messages_skipped_tombstoned=messages_skipped_tombstoned,
        polls_restored=polls_restored,
        traces_restored=traces_restored,
        blobs_restored=blobs_restored,
        head_seq=head_seq,
    )

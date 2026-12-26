"""Federation business logic: discovery, shadow users, default-deny ACLs, outbox."""

from __future__ import annotations

import hmac
import json
import logging
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Final
from urllib.parse import urlsplit
from uuid import UUID, uuid4

from fastapi import HTTPException, Request, status
from sqlalchemy import delete, func, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Channel,
    ChannelFederationPeer,
    ChannelKeyEnvelope,
    FederatedDomainRule,
    FederatedGuestGrant,
    FederatedPeer,
    FederationDmOutbox,
    Message,
    ServerSettings,
    User,
    UserIdentityKey,
)
from campfire_server.federation.crypto import (
    make_shadow_username,
    sign_s2s_request,
)
from campfire_server.federation.transport import (
    FederationClientProtocol,
    FederationTransportError,
    HttpFederationClient,
)
from campfire_server.pqc import (
    HYBRID_KEM_PUB_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    PQC_SUITE_VERSION,
    sig_fingerprint_sha384,
    sig_verify_async,
)
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)
from campfire_server.security.tokens import (
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    decode_b64_bytes,
    ensure_utc,
)

logger = logging.getLogger("campfire_server.federation.service")

GUEST_GRANT_TTL_SECONDS: Final[int] = 3600  # 1 hour max per grant / guest session
OUTBOX_BASE_BACKOFF_SECONDS: Final[int] = 15
OUTBOX_MAX_BACKOFF_SECONDS: Final[int] = 3600


@dataclass(frozen=True, slots=True)
class DiscoveredPeerInfo:
    domain: str
    base_url: str
    community_name: str
    server_sig_public_key: bytes
    fingerprint_sha384: str
    pqc_suite_version: str


def get_federation_client(app_state: Any) -> FederationClientProtocol:
    client = getattr(app_state, "federation_client", None)
    if client is None:
        client = HttpFederationClient()
        app_state.federation_client = client
    return client


def normalize_base_url(raw_url: str) -> str:
    return raw_url.strip().rstrip("/")


async def discover_and_verify_peer(
    request: Request,
    *,
    domain: str,
    base_url: str | None = None,
) -> DiscoveredPeerInfo:
    """Discover ``/.well-known/campfire-server`` -> ``/api/v1/info`` and verify PQ key."""
    cfg: Settings = request.app.state.settings
    allowlist = cfg.federation_allowlist_hosts
    client = get_federation_client(request.app.state)

    norm_domain = domain.strip().lower().rstrip(".")
    if not norm_domain:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid peer domain",
        )

    candidate_base: str
    if base_url is not None and base_url.strip():
        candidate_base = normalize_base_url(base_url)
    else:
        scheme = "http" if norm_domain in allowlist else "https"
        candidate_base = f"{scheme}://{norm_domain}"

    try:
        candidate_base, _ = validate_and_resolve_federation_url(
            candidate_base,
            allowlist=allowlist,
            resolve_dns=False,
        )
    except SsrfValidationError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Peer URL rejected by SSRF guard: {exc}",
        ) from exc

    well_known_url = f"{candidate_base.rstrip('/')}/.well-known/campfire-server"
    try:
        wk_resp = await client.request("GET", well_known_url, allowlist=allowlist)
    except FederationTransportError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed contacting peer discovery endpoint: {exc}",
        ) from exc

    api_base_url = candidate_base.rstrip("/")
    wk_fp: str | None = None
    if wk_resp.status_code == 200:
        try:
            wk_data = json.loads(wk_resp.content.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Peer .well-known response was not valid JSON",
            ) from exc
        if not isinstance(wk_data, dict):
            raise HTTPException(
                status_code=status.HTTP_502_BAD_GATEWAY,
                detail="Peer .well-known response must be a JSON object",
            )
        if wk_data.get("federation_enabled") is False:
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Remote peer has federation disabled",
            )
        wk_domain = str(wk_data.get("domain") or "").strip().lower().rstrip(".")
        if wk_domain and wk_domain != norm_domain:
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail="Peer .well-known domain mismatch",
            )
        wk_api_base = wk_data.get("api_base_url")
        if isinstance(wk_api_base, str) and wk_api_base.strip():
            api_base_url = normalize_base_url(wk_api_base)
            try:
                api_base_url, _ = validate_and_resolve_federation_url(
                    api_base_url,
                    allowlist=allowlist,
                    resolve_dns=False,
                )
            except SsrfValidationError as exc:
                raise HTTPException(
                    status_code=status.HTTP_400_BAD_REQUEST,
                    detail=f"Peer api_base_url rejected by SSRF guard: {exc}",
                ) from exc
        raw_wk_fp = wk_data.get("server_sig_fingerprint_sha384")
        if isinstance(raw_wk_fp, str) and raw_wk_fp.strip():
            wk_fp = raw_wk_fp.strip().lower()
    elif wk_resp.status_code != 404:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Peer .well-known returned HTTP {wk_resp.status_code}",
        )

    info_url = f"{api_base_url.rstrip('/')}/api/v1/info"
    try:
        info_resp = await client.request("GET", info_url, allowlist=allowlist)
    except FederationTransportError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed fetching peer /api/v1/info: {exc}",
        ) from exc
    if info_resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Peer /api/v1/info returned HTTP {info_resp.status_code}",
        )
    try:
        info = json.loads(info_resp.content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Peer /api/v1/info response was not valid JSON",
        ) from exc
    if not isinstance(info, dict):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Peer /api/v1/info must be a JSON object",
        )

    pqc_suite = str(info.get("pqc_suite_version") or "")
    if pqc_suite != PQC_SUITE_VERSION:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=f"Incompatible peer PQC suite: {pqc_suite}",
        )
    sig_pub = decode_b64_bytes(
        str(info.get("server_sig_public_key") or ""),
        field_name="server_sig_public_key",
        exact_len=HYBRID_SIG_PUB_LEN,
    )
    computed_fp = sig_fingerprint_sha384(sig_pub).hex().lower()
    advertised_fp = str(info.get("server_sig_fingerprint_sha384") or "").strip().lower()
    if not hmac.compare_digest(computed_fp, advertised_fp):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Peer server_sig_fingerprint_sha384 mismatch",
        )
    if wk_fp is not None and not hmac.compare_digest(wk_fp, computed_fp):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Peer .well-known fingerprint does not match /api/v1/info key",
        )

    community_name = str(info.get("community_name") or norm_domain).strip()[:120] or norm_domain
    return DiscoveredPeerInfo(
        domain=norm_domain,
        base_url=api_base_url.rstrip("/"),
        community_name=community_name,
        server_sig_public_key=sig_pub,
        fingerprint_sha384=computed_fp,
        pqc_suite_version=pqc_suite,
    )


async def check_dm_domain_allowed(
    db: AsyncSession,
    domain: str,
) -> tuple[bool, str | None]:
    """Check ``federation_enabled``, domain block/allow rules, peer status & DM policy."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        return False, "federation_disabled"

    norm_domain = domain.strip().lower()
    rule = await db.get(FederatedDomainRule, norm_domain)
    if rule is not None and rule.rule == "block":
        return False, "domain_blocked"

    peer = await db.get(FederatedPeer, norm_domain)
    if peer is not None and peer.status == "suspended":
        return False, "peer_suspended"

    policy = server_cfg.dm_federation_policy
    if policy == "local_only":
        return False, "federated_dms_disabled"
    if policy == "peered_only":
        is_peered = peer is not None and peer.status == "peered"
        is_allow_rule = rule is not None and rule.rule == "allow"
        if not is_peered and not is_allow_rule:
            return False, "peer_not_trusted"
    # 'open' allows any non-blocked, non-suspended domain
    return True, None


async def resolve_peer_base_url(
    db: AsyncSession,
    cfg: Settings,
    domain: str,
) -> str:
    norm_domain = domain.strip().lower().rstrip(".")
    peer = await db.get(FederatedPeer, norm_domain)
    if peer is not None and peer.base_url:
        return normalize_base_url(peer.base_url)
    scheme = "http" if norm_domain in cfg.federation_allowlist_hosts else "https"
    return f"{scheme}://{norm_domain}"


async def signed_s2s_call(
    request_or_state: Any,
    db: AsyncSession,
    *,
    target_domain: str,
    method: str,
    endpoint_path: str,
    body_bytes: bytes = b"",
    base_url_override: str | None = None,
) -> Any:
    """Issue a signed S2S HTTP call to ``target_domain``."""
    state = getattr(request_or_state, "app", None)
    app_state = state.state if state is not None else request_or_state
    cfg: Settings = app_state.settings
    server_identity = app_state.server_identity
    server_fp = app_state.server_sig_fingerprint_sha384
    client = get_federation_client(app_state)

    norm_target = target_domain.strip().lower()
    base_url = (
        normalize_base_url(base_url_override)
        if base_url_override
        else await resolve_peer_base_url(db, cfg, norm_target)
    )
    path_with_query = endpoint_path if endpoint_path.startswith("/") else f"/{endpoint_path}"
    full_url = f"{base_url}{path_with_query}"
    sig_headers = await sign_s2s_request(
        server_sig_priv=server_identity.private_key,
        server_sig_fp_hex=server_fp,
        method=method,
        path_with_query=path_with_query,
        origin_domain=cfg.home_domain,
        target_domain=norm_target,
        raw_body=body_bytes,
    )
    headers = {**sig_headers}
    if body_bytes:
        headers["Content-Type"] = "application/json"

    parsed_path = urlsplit(full_url)
    _ = parsed_path  # clarity
    return await client.request(
        method,
        full_url,
        headers=headers,
        content=body_bytes if body_bytes else None,
        allowlist=cfg.federation_allowlist_hosts,
    )


async def upsert_shadow_user_and_keys(
    db: AsyncSession,
    *,
    remote_user_id: UUID,
    remote_username: str,
    remote_domain: str,
    display_name: str,
    devices: list[dict[str, Any]],
    avatar_sha256: str | None = None,
) -> User:
    """Create or update a remote shadow user & verify ``device_self_sig`` on every key."""
    norm_user = remote_username.strip().lower()
    norm_domain = remote_domain.strip().lower()
    canonical_handle = f"{norm_user}@{norm_domain}"
    shadow_username = make_shadow_username(canonical_handle)

    existing_by_id = await db.get(User, remote_user_id)
    if existing_by_id is not None:
        if not existing_by_id.is_remote:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Remote user UUID collides with an existing local user",
            )
        if existing_by_id.home_domain.lower() != norm_domain or (
            (existing_by_id.remote_username or "").lower() != norm_user
        ):
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Remote user UUID is already bound to a different handle",
            )
        user = existing_by_id
        user.display_name = (display_name.strip() or norm_user)[:64]
        if avatar_sha256 is not None:
            user.avatar_sha256 = avatar_sha256
    else:
        existing_by_identity = (
            await db.execute(
                select(User).where(
                    User.is_remote.is_(True),
                    User.remote_username == norm_user,
                    User.home_domain == norm_domain,
                )
            )
        ).scalar_one_or_none()
        if existing_by_identity is not None:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Remote identity already mapped to a different user UUID",
            )
        user = User(
            id=remote_user_id,
            username=shadow_username,
            remote_username=norm_user,
            home_domain=norm_domain,
            auth_salt=b"\x00" * 16,
            password_hash=None,
            recovery_salt=None,
            recovery_auth_hash=None,
            display_name=(display_name.strip() or norm_user)[:64],
            role="guest",
            status="active",
            is_bot=False,
            is_remote=True,
            is_banned=False,
            avatar_sha256=avatar_sha256,
        )
        db.add(user)
        await db.flush()

    # Verify EVERY remote device key's Hybrid Ed25519+ML-DSA-65 device_self_sig.
    for dev in devices:
        dev_id = UUID(str(dev["device_id"]))
        ik_sig_pub = decode_b64_bytes(
            str(dev["ik_sig_pub"]),
            field_name="ik_sig_pub",
            exact_len=HYBRID_SIG_PUB_LEN,
        )
        dk_kem_pub = decode_b64_bytes(
            str(dev["dk_kem_pub"]),
            field_name="dk_kem_pub",
            exact_len=HYBRID_KEM_PUB_LEN,
        )
        device_self_sig = decode_b64_bytes(
            str(dev["device_self_sig"]),
            field_name="device_self_sig",
            exact_len=HYBRID_SIG_LEN,
        )
        signed_msg = build_device_self_sig_message(dev_id, ik_sig_pub, dk_kem_pub)
        if not await sig_verify_async(
            ik_sig_pub,
            signed_msg,
            device_self_sig,
            domain_prefix=DEVICE_SELF_SIG_DOMAIN,
        ):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Invalid remote device_self_sig for device {dev_id}",
            )
        fp_hex = sig_fingerprint_sha384(ik_sig_pub).hex().lower()
        advertised_fp = dev.get("fingerprint_sha384")
        if advertised_fp and not hmac.compare_digest(str(advertised_fp).lower(), fp_hex):
            raise HTTPException(
                status_code=status.HTTP_400_BAD_REQUEST,
                detail=f"Remote device fingerprint mismatch for device {dev_id}",
            )
        existing_key = (
            await db.execute(
                select(UserIdentityKey).where(UserIdentityKey.device_id == dev_id)
            )
        ).scalar_one_or_none()
        if existing_key is not None:
            if existing_key.user_id != user.id:
                raise HTTPException(
                    status_code=status.HTTP_409_CONFLICT,
                    detail=f"Device ID {dev_id} is already registered to another account",
                )
            existing_key.ik_sig_pub = ik_sig_pub
            existing_key.dk_kem_pub = dk_kem_pub
            existing_key.device_self_sig = device_self_sig
            existing_key.fingerprint_sha384 = fp_hex
            if dev.get("revoked_at"):
                existing_key.revoked_at = datetime.now(UTC)
            else:
                existing_key.revoked_at = None
        else:
            db.add(
                UserIdentityKey(
                    id=uuid4(),
                    user_id=user.id,
                    device_id=dev_id,
                    device_label_ciphertext=b"remote",
                    ik_sig_pub=ik_sig_pub,
                    dk_kem_pub=dk_kem_pub,
                    device_self_sig=device_self_sig,
                    fingerprint_sha384=fp_hex,
                )
            )
    await db.flush()
    return user


async def fetch_and_sync_remote_user(
    request: Request,
    db: AsyncSession,
    *,
    remote_username: str,
    remote_domain: str,
) -> tuple[User, list[dict[str, Any]]]:
    """Fetch remote user profile + verified PQ device keys via signed S2S call."""
    norm_user = remote_username.strip().lower()
    norm_domain = remote_domain.strip().lower()
    endpoint = f"/api/v1/federation/users/{norm_user}/keys"
    try:
        resp = await signed_s2s_call(
            request,
            db,
            target_domain=norm_domain,
            method="GET",
            endpoint_path=endpoint,
        )
    except FederationTransportError as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Failed fetching remote user keys: {exc}",
        ) from exc

    if resp.status_code == 404:
        raise HTTPException(
            status_code=status.HTTP_404_NOT_FOUND,
            detail="Remote user not found",
        )
    if resp.status_code == 403:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Remote server rejected federation key lookup",
        )
    if resp.status_code != 200:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail=f"Remote user key lookup returned HTTP {resp.status_code}",
        )
    try:
        data = json.loads(resp.content.decode("utf-8"))
    except (UnicodeDecodeError, json.JSONDecodeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Remote user key lookup returned invalid JSON",
        ) from exc

    devices = data.get("devices")
    if not isinstance(devices, list):
        raise HTTPException(
            status_code=status.HTTP_502_BAD_GATEWAY,
            detail="Remote user key lookup missing devices list",
        )
    user = await upsert_shadow_user_and_keys(
        db,
        remote_user_id=UUID(str(data["user_id"])),
        remote_username=str(data.get("username") or norm_user),
        remote_domain=str(data.get("home_domain") or norm_domain),
        display_name=str(data.get("display_name") or norm_user),
        devices=devices,
        avatar_sha256=data.get("avatar_sha256"),
    )
    return user, devices


async def can_guest_access_channel(
    db: AsyncSession,
    user: User,
    channel: Channel,
    *,
    peer: FederatedPeer | None = None,
    server_cfg: ServerSettings | None = None,
) -> bool:
    """Strict default-deny check for visiting federated guests."""
    if not (user.is_remote or user.role == "guest"):
        return False
    if user.is_banned or user.status != "active":
        return False
    if channel.type == "dm" or channel.is_private:
        return False
    if channel.federation_access == "local_only":
        return False

    cfg_row = server_cfg if server_cfg is not None else await db.get(ServerSettings, 1)
    if cfg_row is None or not cfg_row.federation_enabled:
        return False

    peer_domain = user.home_domain.strip().lower()
    peer_row = peer if peer is not None else await db.get(FederatedPeer, peer_domain)
    if peer_row is None or peer_row.status != "peered":
        return False

    if channel.type == "text" and not peer_row.allow_text_channels:
        return False
    if channel.type in ("campfire", "video") and not peer_row.allow_campfires:
        return False

    if channel.federation_access == "federated_allowlist":
        allow_row = await db.get(ChannelFederationPeer, (channel.id, peer_domain))
        if allow_row is None:
            return False
    elif channel.federation_access != "federated_public":
        return False

    return True


async def list_guest_accessible_channels(
    db: AsyncSession,
    user: User,
) -> list[Channel]:
    """List all channels a federated guest is permitted to discover/enter."""
    server_cfg = await db.get(ServerSettings, 1)
    if server_cfg is None or not server_cfg.federation_enabled:
        return []
    peer_domain = user.home_domain.strip().lower()
    peer = await db.get(FederatedPeer, peer_domain)
    if peer is None or peer.status != "peered":
        return []

    rows = (
        await db.execute(
            select(Channel)
            .where(
                Channel.type != "dm",
                Channel.is_private.is_(False),
                Channel.federation_access != "local_only",
            )
            .order_by(Channel.position.asc(), Channel.created_at.asc())
        )
    ).scalars().all()
    allowed: list[Channel] = []
    for ch in rows:
        if await can_guest_access_channel(db, user, ch, peer=peer, server_cfg=server_cfg):
            allowed.append(ch)
    return allowed


async def get_active_guest_grant(
    db: AsyncSession,
    user_id: UUID,
    channel_id: UUID,
) -> FederatedGuestGrant | None:
    """Return active non-expired ``FederatedGuestGrant`` for ``(user_id, channel_id)``."""
    grant = await db.get(FederatedGuestGrant, (user_id, channel_id))
    if grant is None:
        return None
    if ensure_utc(grant.expires_at) <= datetime.now(UTC):
        return None
    return grant


async def compute_guest_min_epoch(db: AsyncSession, channel: Channel) -> int:
    """Return ``current_key_epoch + 1`` if ANY messages exist in the current epoch."""
    msg_count = (
        await db.execute(
            select(func.count(Message.id)).where(
                Message.channel_id == channel.id,
                Message.epoch == channel.current_key_epoch,
            )
        )
    ).scalar_one()
    if int(msg_count or 0) > 0:
        return int(channel.current_key_epoch) + 1
    return int(channel.current_key_epoch)


async def revoke_guest_channel_grant(
    db: AsyncSession,
    *,
    user_id: UUID,
    channel: Channel,
    reason: str,
) -> tuple[bool, int]:
    """Delete guest grant + guest's CEK envelopes for ``channel`` and flag rotation."""
    del_grant = await db.execute(
        delete(FederatedGuestGrant).where(
            FederatedGuestGrant.user_id == user_id,
            FederatedGuestGrant.channel_id == channel.id,
        )
    )
    had_grant = (del_grant.rowcount or 0) > 0

    guest_device_ids = (
        await db.execute(
            select(UserIdentityKey.device_id).where(UserIdentityKey.user_id == user_id)
        )
    ).scalars().all()
    if guest_device_ids:
        await db.execute(
            delete(ChannelKeyEnvelope).where(
                ChannelKeyEnvelope.channel_id == channel.id,
                ChannelKeyEnvelope.recipient_device_id.in_(guest_device_ids),
            )
        )
    if had_grant:
        channel.cek_rotation_pending = True
    _ = reason
    return had_grant, int(channel.current_key_epoch)


async def enqueue_federation_outbox(
    db: AsyncSession,
    *,
    target_domain: str,
    endpoint_path: str,
    payload: dict[str, Any],
    max_attempts: int = 8,
) -> FederationDmOutbox:
    """Persist an outbound signed S2S payload for store-and-forward retry delivery."""
    now = datetime.now(UTC)
    row = FederationDmOutbox(
        id=uuid4(),
        target_domain=target_domain.strip().lower(),
        endpoint_path=endpoint_path,
        payload_json=payload,
        status="pending",
        attempts=0,
        max_attempts=max_attempts,
        next_attempt_at=now,
        created_at=now,
        updated_at=now,
    )
    db.add(row)
    await db.flush()
    return row


async def flush_federation_outbox(
    app_state: Any,
    session_factory: Any,
    *,
    batch_size: int = 50,
    only_ids: set[UUID] | None = None,
) -> dict[str, int]:
    """Attempt delivery of due ``federation_dm_outbox`` items with exponential backoff."""
    delivered = 0
    retried = 0
    failed = 0
    now = datetime.now(UTC)

    async with session_factory() as db:
        server_cfg = await db.get(ServerSettings, 1)
        if server_cfg is None or not server_cfg.federation_enabled:
            return {"delivered": 0, "retried": 0, "failed": 0}

        stmt = select(FederationDmOutbox).where(
            FederationDmOutbox.status == "pending",
            FederationDmOutbox.next_attempt_at <= now,
        )
        if only_ids is not None:
            if not only_ids:
                return {"delivered": 0, "retried": 0, "failed": 0}
            stmt = stmt.where(FederationDmOutbox.id.in_(only_ids))
        stmt = stmt.order_by(FederationDmOutbox.next_attempt_at.asc()).limit(batch_size)
        items = (await db.execute(stmt)).scalars().all()

        for item in items:
            raw_body = json.dumps(item.payload_json, separators=(",", ":")).encode("utf-8")
            try:
                resp = await signed_s2s_call(
                    app_state,
                    db,
                    target_domain=item.target_domain,
                    method="POST",
                    endpoint_path=item.endpoint_path,
                    body_bytes=raw_body,
                )
                status_code = resp.status_code
                err_text: str | None = None
                if 200 <= status_code < 300:
                    item.status = "delivered"
                    item.attempts += 1
                    item.last_error = None
                    item.updated_at = datetime.now(UTC)
                    delivered += 1
                    continue
                err_text = f"HTTP {status_code}"
                # Non-retryable 4xx (except 408/429) fail immediately.
                permanent = 400 <= status_code < 500 and status_code not in (408, 429)
            except Exception as exc:
                err_text = f"{type(exc).__name__}: {str(exc)[:200]}"
                permanent = False

            item.attempts += 1
            item.last_error = (err_text or "delivery failed")[:512]
            item.updated_at = datetime.now(UTC)
            if permanent or item.attempts >= item.max_attempts:
                item.status = "failed"
                failed += 1
            else:
                delay = min(
                    OUTBOX_BASE_BACKOFF_SECONDS * (2 ** max(0, item.attempts - 1)),
                    OUTBOX_MAX_BACKOFF_SECONDS,
                )
                item.next_attempt_at = datetime.now(UTC) + timedelta(seconds=delay)
                retried += 1

        await db.commit()

    return {"delivered": delivered, "retried": retried, "failed": failed}


async def revoke_all_peer_guests(
    db: AsyncSession,
    *,
    peer_domain: str,
) -> tuple[list[tuple[UUID, int]], list[UUID]]:
    """Revoke all guest grants, envelopes & sessions for ``peer_domain``.

    Returns ``(affected_channels[(channel_id, current_epoch)], revoked_user_ids)``.
    """
    norm_domain = peer_domain.strip().lower()
    grant_rows = (
        await db.execute(
            select(FederatedGuestGrant).where(
                FederatedGuestGrant.peer_domain == norm_domain
            )
        )
    ).scalars().all()
    affected_ch_ids = {g.channel_id for g in grant_rows}
    guest_users = (
        await db.execute(
            select(User.id).where(
                User.is_remote.is_(True),
                User.home_domain == norm_domain,
            )
        )
    ).scalars().all()
    revoked_user_ids = list(guest_users)

    if affected_ch_ids and revoked_user_ids:
        guest_device_ids = (
            await db.execute(
                select(UserIdentityKey.device_id).where(
                    UserIdentityKey.user_id.in_(revoked_user_ids)
                )
            )
        ).scalars().all()
        if guest_device_ids:
            await db.execute(
                delete(ChannelKeyEnvelope).where(
                    ChannelKeyEnvelope.channel_id.in_(affected_ch_ids),
                    ChannelKeyEnvelope.recipient_device_id.in_(guest_device_ids),
                )
            )

    await db.execute(
        delete(FederatedGuestGrant).where(
            FederatedGuestGrant.peer_domain == norm_domain
        )
    )

    from campfire_server.db.models import Session

    if revoked_user_ids:
        await db.execute(
            update(Session)
            .where(
                Session.user_id.in_(revoked_user_ids),
                Session.revoked_at.is_(None),
            )
            .values(revoked_at=datetime.now(UTC))
        )

    affected_channels: list[tuple[UUID, int]] = []
    if affected_ch_ids:
        ch_rows = (
            await db.execute(select(Channel).where(Channel.id.in_(affected_ch_ids)))
        ).scalars().all()
        for ch in ch_rows:
            ch.cek_rotation_pending = True
            affected_channels.append((ch.id, int(ch.current_key_epoch)))

    return affected_channels, revoked_user_ids

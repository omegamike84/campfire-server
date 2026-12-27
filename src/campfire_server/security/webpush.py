"""Zero-metadata WebPush (RFC 8291/8292) & UnifiedPush opaque-wakeup engine.

Uses only ``cryptography`` (already a core dependency) and reuses the SSRF-hardened,
DNS-pinned transport from ``campfire_server.federation.transport``.

ZERO-METADATA INVARIANT:
- Outbound push bodies contain ONLY opaque wakeup tickles:
  - WebPush (encrypted via RFC 8291 ``aes128gcm``):
    ``{"v":1,"t":"wakeup","ts":<unix_s>,"n":"<16_hex_chars>"}``
  - Plain UnifiedPush (no client encryption keys):
    ``{"v":1,"t":"wakeup"}``
- No sender identity, channel ID, message body, spark note, or community name ever
  traverses a push relay.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import secrets
import struct
import time
from collections.abc import Iterable
from datetime import UTC, datetime
from typing import Any, Final, Literal
from urllib.parse import urlsplit
from uuid import UUID

import httpx
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, utils
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy import delete, or_, select, update
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    ChannelReadState,
    Friendship,
    PushSubscription,
    ServerSettings,
    User,
    UserNotificationPreferences,
)
from campfire_server.federation.transport import _PinnedAsyncTransport
from campfire_server.security.server_secrets import (
    load_encrypted_server_secrets,
    save_encrypted_server_secrets,
)
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)

logger = logging.getLogger("campfire_server.security.webpush")

PUSH_TRIGGER_KIND = Literal["spark", "campfire_lit", "dm_message", "dm_call"]
MAX_PUSH_ENDPOINT_LEN: Final[int] = 1024
WEBPUSH_RECORD_SIZE: Final[int] = 4096
WEBPUSH_TIMEOUT_SECONDS: Final[float] = 5.0
WEBPUSH_MAX_CONCURRENCY: Final[int] = 8
WEBPUSH_DEFAULT_TTL_SECONDS: Final[int] = 300
VAPID_JWT_EXP_SECONDS: Final[int] = 3600
_VAPID_SECRET_KEY: Final[str] = "vapid_private_pem"  # noqa: S105
_WEBPUSH_HEADER_LEN: Final[int] = 16 + 4 + 1 + 65  # salt + rs + idlen + as_pub(65)
_P256_UNCOMPRESSED_LEN: Final[int] = 65
_WEBPUSH_AUTH_LEN: Final[int] = 16

_VAPID_INIT_LOCK = asyncio.Lock()


class WebPushError(ValueError):
    """Raised on invalid WebPush subscription keys, payloads, or encryption state."""


def _b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode("ascii")


def _b64_decode_flexible(value: str, field_name: str) -> bytes:
    cleaned = value.strip()
    if not cleaned:
        raise WebPushError(f"{field_name} must not be empty")
    padded = cleaned + "=" * (-len(cleaned) % 4)
    try:
        return base64.urlsafe_b64decode(padded.encode("ascii"))
    except (ValueError, UnicodeEncodeError) as exc:
        raise WebPushError(f"Invalid base64url encoding for {field_name}") from exc


def encode_vapid_public_key_b64url(private_key: ec.EllipticCurvePrivateKey) -> str:
    """Encode a P-256 public key as 65-byte uncompressed X9.62 point in unpadded base64url."""
    pub_bytes = private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    return _b64url_encode(pub_bytes)


def _vapid_subject(settings: Settings) -> str:
    domain = (settings.home_domain or "campfire.local").strip().lower()
    if not domain or any(ch.isspace() for ch in domain):
        domain = "campfire.local"
    return f"mailto:admin@{domain}"


async def ensure_vapid_keypair(
    db: AsyncSession,
    settings: Settings,
) -> tuple[ec.EllipticCurvePrivateKey, str]:
    """Load or lazily generate the server's P-256 VAPID keypair encrypted at rest."""
    async with _VAPID_INIT_LOCK:
        row = await db.get(ServerSettings, 1)
        if row is None:
            raise WebPushError("ServerSettings singleton row is not initialized")

        secrets_dict = load_encrypted_server_secrets(
            settings.secret_key_bytes,
            row.encrypted_server_secrets,
        )
        existing_pem = secrets_dict.get(_VAPID_SECRET_KEY)
        if isinstance(existing_pem, str) and existing_pem.strip():
            loaded = serialization.load_pem_private_key(
                existing_pem.encode("utf-8"),
                password=None,
            )
            if isinstance(loaded, ec.EllipticCurvePrivateKey) and isinstance(
                loaded.curve, ec.SECP256R1
            ):
                return loaded, encode_vapid_public_key_b64url(loaded)

        private_key = ec.generate_private_key(ec.SECP256R1())
        pem_bytes = private_key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption(),
        )
        secrets_dict[_VAPID_SECRET_KEY] = pem_bytes.decode("utf-8")
        row.encrypted_server_secrets = save_encrypted_server_secrets(
            settings.secret_key_bytes,
            secrets_dict,
        )
        await db.commit()
        return private_key, encode_vapid_public_key_b64url(private_key)


def _audience_from_endpoint(endpoint_url: str) -> str:
    parsed = urlsplit(endpoint_url)
    scheme = parsed.scheme.lower()
    host = parsed.hostname or ""
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"
    port = parsed.port
    if port is None or (scheme == "https" and port == 443) or (scheme == "http" and port == 80):
        return f"{scheme}://{host}"
    return f"{scheme}://{host}:{port}"


def build_vapid_headers(
    endpoint_url: str,
    private_key: ec.EllipticCurvePrivateKey,
    public_key_b64url: str,
    subject: str,
    ttl: int = WEBPUSH_DEFAULT_TTL_SECONDS,
    *,
    now_unix: int | None = None,
    urgency: str = "normal",
) -> dict[str, str]:
    """Generate RFC 8292 VAPID ES256 headers with IEEE P1363 64-byte ``r || s`` signature."""
    ts = int(time.time()) if now_unix is None else int(now_unix)
    header_json = json.dumps(
        {"typ": "JWT", "alg": "ES256"},
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    claims_json = json.dumps(
        {
            "aud": _audience_from_endpoint(endpoint_url),
            "exp": ts + VAPID_JWT_EXP_SECONDS,
            "sub": subject,
        },
        separators=(",", ":"),
        sort_keys=True,
    ).encode("utf-8")
    signing_input = f"{_b64url_encode(header_json)}.{_b64url_encode(claims_json)}".encode("ascii")
    der_sig = private_key.sign(signing_input, ec.ECDSA(hashes.SHA256()))
    r, s = utils.decode_dss_signature(der_sig)
    raw_sig = r.to_bytes(32, "big") + s.to_bytes(32, "big")
    jwt_token = f"{signing_input.decode('ascii')}.{_b64url_encode(raw_sig)}"
    return {
        "Authorization": f"vapid t={jwt_token}, k={public_key_b64url}",
        "TTL": str(max(0, int(ttl))),
        "Urgency": urgency,
    }


def _derive_webpush_keys(
    *,
    ecdh_secret: bytes,
    auth_secret: bytes,
    ua_pub_65: bytes,
    as_pub_65: bytes,
    salt: bytes,
) -> tuple[bytes, bytes]:
    key_info = b"WebPush: info\x00" + ua_pub_65 + as_pub_65
    ikm = HKDF(
        algorithm=hashes.SHA256(),
        length=32,
        salt=auth_secret,
        info=key_info,
    ).derive(ecdh_secret)
    cek = HKDF(
        algorithm=hashes.SHA256(),
        length=16,
        salt=salt,
        info=b"Content-Encoding: aes128gcm\x00",
    ).derive(ikm)
    nonce = HKDF(
        algorithm=hashes.SHA256(),
        length=12,
        salt=salt,
        info=b"Content-Encoding: nonce\x00",
    ).derive(ikm)
    return cek, nonce


def encrypt_webpush_aes128gcm(
    payload_bytes: bytes,
    p256dh_b64: str,
    auth_b64: str,
) -> bytes:
    """Encrypt ``payload_bytes`` according to RFC 8291 (``aes128gcm`` content encoding)."""
    ua_pub_65 = _b64_decode_flexible(p256dh_b64, "p256dh_b64")
    if len(ua_pub_65) != _P256_UNCOMPRESSED_LEN or ua_pub_65[0] != 0x04:
        raise WebPushError("p256dh_b64 must decode to a 65-byte uncompressed P-256 point")
    try:
        ua_pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), ua_pub_65)
    except ValueError as exc:
        raise WebPushError("p256dh_b64 is not a valid P-256 public key") from exc

    auth_secret = _b64_decode_flexible(auth_b64, "auth_b64")
    if len(auth_secret) != _WEBPUSH_AUTH_LEN:
        raise WebPushError("auth_b64 must decode to exactly 16 bytes")

    if len(payload_bytes) > WEBPUSH_RECORD_SIZE - 17:
        raise WebPushError("WebPush payload exceeds single aes128gcm record size")

    as_priv = ec.generate_private_key(ec.SECP256R1())
    as_pub_65 = as_priv.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    ecdh_secret = as_priv.exchange(ec.ECDH(), ua_pub_key)
    salt = os.urandom(16)
    cek, nonce = _derive_webpush_keys(
        ecdh_secret=ecdh_secret,
        auth_secret=auth_secret,
        ua_pub_65=ua_pub_65,
        as_pub_65=as_pub_65,
        salt=salt,
    )
    ciphertext = AESGCM(cek).encrypt(nonce, payload_bytes + b"\x02", None)
    header = salt + struct.pack(">IB", WEBPUSH_RECORD_SIZE, len(as_pub_65)) + as_pub_65
    return header + ciphertext


def decrypt_webpush_aes128gcm(
    body: bytes,
    ua_private_key: ec.EllipticCurvePrivateKey,
    auth_b64: str,
) -> bytes:
    """Decrypt an RFC 8291 single-record ``aes128gcm`` message (used for roundtrip tests)."""
    if len(body) < _WEBPUSH_HEADER_LEN + 17:
        raise WebPushError("Encrypted WebPush body is too short")
    auth_secret = _b64_decode_flexible(auth_b64, "auth_b64")
    if len(auth_secret) != _WEBPUSH_AUTH_LEN:
        raise WebPushError("auth_b64 must decode to exactly 16 bytes")

    salt = body[:16]
    record_size, id_len = struct.unpack(">IB", body[16:21])
    if record_size < 18:
        raise WebPushError("Invalid aes128gcm record size")
    if id_len != _P256_UNCOMPRESSED_LEN:
        raise WebPushError("Expected 65-byte uncompressed sender key ID")
    as_pub_65 = body[21:86]
    ciphertext = body[86:]

    try:
        as_pub_key = ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), as_pub_65)
    except ValueError as exc:
        raise WebPushError("Invalid sender P-256 public key in header") from exc

    ua_pub_65 = ua_private_key.public_key().public_bytes(
        encoding=serialization.Encoding.X962,
        format=serialization.PublicFormat.UncompressedPoint,
    )
    ecdh_secret = ua_private_key.exchange(ec.ECDH(), as_pub_key)
    cek, nonce = _derive_webpush_keys(
        ecdh_secret=ecdh_secret,
        auth_secret=auth_secret,
        ua_pub_65=ua_pub_65,
        as_pub_65=as_pub_65,
        salt=salt,
    )
    try:
        padded = AESGCM(cek).decrypt(nonce, ciphertext, None)
    except InvalidTag as exc:
        raise WebPushError("AES-128-GCM authentication failed") from exc

    stripped = padded.rstrip(b"\x00")
    if not stripped or stripped[-1] != 0x02:
        raise WebPushError("Missing RFC 8291 final-record delimiter byte (0x02)")
    return stripped[:-1]


def validate_push_endpoint(
    endpoint_url: str,
    *,
    allowlist: tuple[str, ...] | set[str] | frozenset[str] = (),
    resolve_dns: bool = True,
) -> tuple[str, tuple[str, ...]]:
    """Validate a push endpoint URL strictly via the federation SSRF guard."""
    if not isinstance(endpoint_url, str) or len(endpoint_url.strip()) > MAX_PUSH_ENDPOINT_LEN:
        raise SsrfValidationError(
            f"Push endpoint URL must be at most {MAX_PUSH_ENDPOINT_LEN} characters"
        )
    normalized, resolved_ips = validate_and_resolve_federation_url(
        endpoint_url,
        allowlist=allowlist,
        resolve_dns=resolve_dns,
    )
    parsed = urlsplit(normalized)
    if parsed.scheme != "https" and (parsed.hostname or "").lower() not in {
        h.strip().lower().rstrip(".") for h in allowlist
    }:
        raise SsrfValidationError("Push endpoint URL must use https://")
    return normalized, resolved_ips


def is_in_quiet_hours(prefs: UserNotificationPreferences, now_utc: datetime) -> bool:
    """Return ``True`` if ``now_utc`` falls inside the user's configured UTC quiet hours."""
    if not prefs.quiet_hours_enabled:
        return False
    utc_dt = now_utc.astimezone(UTC) if now_utc.tzinfo is not None else now_utc.replace(tzinfo=UTC)
    current_min = utc_dt.hour * 60 + utc_dt.minute
    start_min = int(prefs.quiet_hours_start_min)
    end_min = int(prefs.quiet_hours_end_min)
    if start_min == end_min:
        return False
    if start_min < end_min:
        return start_min <= current_min < end_min
    return current_min >= start_min or current_min < end_min


def _trigger_enabled(prefs: UserNotificationPreferences, trigger_kind: PUSH_TRIGGER_KIND) -> bool:
    if not prefs.push_enabled:
        return False
    if trigger_kind == "spark":
        return bool(prefs.notify_sparks)
    if trigger_kind == "campfire_lit":
        return bool(prefs.notify_campfire_lit)
    if trigger_kind == "dm_message":
        return bool(prefs.notify_dm_messages)
    if trigger_kind == "dm_call":
        return bool(prefs.notify_dm_calls)
    return False


async def _send_single_push(
    *,
    app_state: Any,
    sub_kind: str,
    endpoint_url: str,
    p256dh_b64: str | None,
    auth_b64: str | None,
    vapid_private_key: ec.EllipticCurvePrivateKey | None,
    vapid_public_b64url: str | None,
    vapid_subject: str,
    now_unix: int,
    urgency: str,
) -> int:
    custom_transport: httpx.AsyncBaseTransport | None = getattr(
        app_state, "push_http_transport", None
    )
    has_keys = bool(p256dh_b64 and auth_b64)

    if has_keys and vapid_private_key is not None and vapid_public_b64url is not None:
        plaintext = json.dumps(
            {
                "v": 1,
                "t": "wakeup",
                "ts": now_unix,
                "n": secrets.token_hex(8),
            },
            separators=(",", ":"),
        ).encode("utf-8")
        body = encrypt_webpush_aes128gcm(plaintext, p256dh_b64 or "", auth_b64 or "")
        headers = build_vapid_headers(
            endpoint_url,
            vapid_private_key,
            vapid_public_b64url,
            vapid_subject,
            ttl=WEBPUSH_DEFAULT_TTL_SECONDS,
            urgency=urgency,
        )
        headers["Content-Type"] = "application/octet-stream"
        headers["Content-Encoding"] = "aes128gcm"
    elif sub_kind == "unifiedpush" or not has_keys:
        body = json.dumps({"v": 1, "t": "wakeup"}, separators=(",", ":")).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "TTL": str(WEBPUSH_DEFAULT_TTL_SECONDS),
        }
    else:
        raise WebPushError("Incomplete WebPush encryption keys")

    if custom_transport is not None:
        async with httpx.AsyncClient(
            transport=custom_transport,
            follow_redirects=False,
            timeout=WEBPUSH_TIMEOUT_SECONDS,
        ) as client:
            resp = await client.post(endpoint_url, content=body, headers=headers)
            return resp.status_code

    normalized, resolved_ips = await asyncio.to_thread(
        validate_push_endpoint,
        endpoint_url,
        allowlist=(),
        resolve_dns=True,
    )
    parsed = urlsplit(normalized)
    host = parsed.hostname or ""
    transport = _PinnedAsyncTransport(host, resolved_ips)
    try:
        async with httpx.AsyncClient(
            transport=transport,
            follow_redirects=False,
            timeout=WEBPUSH_TIMEOUT_SECONDS,
        ) as client:
            resp = await client.post(normalized, content=body, headers=headers)
            return resp.status_code
    finally:
        await transport.aclose()


async def dispatch_push_wakeups(
    app_state: Any,
    db_session_factory: Any,
    *,
    target_user_ids: Iterable[UUID],
    channel_id: UUID | None = None,
    trigger_kind: PUSH_TRIGGER_KIND,
    actor_user_id: UUID | None = None,
    current_occupant_count: int | None = None,
    now_utc: datetime | None = None,
) -> int:
    """Dispatch zero-metadata wakeup tickles to eligible offline/idle subscribers.

    Returns the number of push relay requests that responded with 2xx.
    """
    if db_session_factory is None:
        return 0

    now = now_utc or datetime.now(UTC)
    now_unix = int(now.timestamp())
    candidate_ids = {uid for uid in target_user_ids if uid != actor_user_id}
    if not candidate_ids:
        return 0

    # Filter out users with active online/dnd WebSocket connections.
    ws_hub = getattr(app_state, "ws_hub", None)
    if ws_hub is not None:
        filtered_ids: set[UUID] = set()
        for uid in candidate_ids:
            presence = ws_hub.get_presence(uid)
            if presence in ("online", "dnd"):
                continue
            filtered_ids.add(uid)
        candidate_ids = filtered_ids
    if not candidate_ids:
        return 0

    settings: Settings | None = getattr(app_state, "settings", None)
    if settings is None:
        return 0

    deliveries: list[tuple[UUID, str, str, str | None, str | None]] = []
    vapid_priv: ec.EllipticCurvePrivateKey | None = None
    vapid_pub_b64url: str | None = None
    vapid_subject = _vapid_subject(settings)

    async with db_session_factory() as db:
        active_users = set(
            (
                await db.execute(
                    select(User.id).where(
                        User.id.in_(candidate_ids),
                        User.status == "active",
                        User.is_banned.is_(False),
                        User.is_bot.is_(False),
                        User.is_remote.is_(False),
                    )
                )
            ).scalars().all()
        )
        candidate_ids &= active_users
        if not candidate_ids:
            return 0

        if actor_user_id is not None:
            block_rows = (
                await db.execute(
                    select(Friendship.user_id, Friendship.peer_user_id).where(
                        Friendship.status == "blocked",
                        or_(
                            (Friendship.user_id == actor_user_id)
                            & Friendship.peer_user_id.in_(candidate_ids),
                            (Friendship.peer_user_id == actor_user_id)
                            & Friendship.user_id.in_(candidate_ids),
                        ),
                    )
                )
            ).all()
            for uid, pid in block_rows:
                candidate_ids.discard(pid if uid == actor_user_id else uid)
        if not candidate_ids:
            return 0

        if channel_id is not None:
            muted_ids = set(
                (
                    await db.execute(
                        select(ChannelReadState.user_id).where(
                            ChannelReadState.channel_id == channel_id,
                            ChannelReadState.user_id.in_(candidate_ids),
                            ChannelReadState.muted.is_(True),
                        )
                    )
                ).scalars().all()
            )
            candidate_ids -= muted_ids
        if not candidate_ids:
            return 0

        pref_rows = (
            await db.execute(
                select(UserNotificationPreferences).where(
                    UserNotificationPreferences.user_id.in_(candidate_ids)
                )
            )
        ).scalars().all()
        eligible_ids: set[UUID] = set()
        for prefs in pref_rows:
            if not _trigger_enabled(prefs, trigger_kind):
                continue
            if is_in_quiet_hours(prefs, now):
                continue
            if (
                trigger_kind == "campfire_lit"
                and current_occupant_count is not None
                and current_occupant_count < int(prefs.campfire_lit_threshold)
            ):
                continue
            eligible_ids.add(prefs.user_id)
        if not eligible_ids:
            return 0

        sub_rows = (
            await db.execute(
                select(PushSubscription).where(PushSubscription.user_id.in_(eligible_ids))
            )
        ).scalars().all()
        if not sub_rows:
            return 0

        needs_vapid = any(bool(s.p256dh_b64 and s.auth_b64) for s in sub_rows)
        if needs_vapid:
            try:
                vapid_priv, vapid_pub_b64url = await ensure_vapid_keypair(db, settings)
            except Exception as exc:
                logger.warning(
                    "failed loading VAPID keypair for push wakeup",
                    extra={"error": type(exc).__name__},
                )
                return 0

        deliveries = [
            (s.id, s.kind, s.endpoint_url, s.p256dh_b64, s.auth_b64) for s in sub_rows
        ]

    # DB session is closed before making outbound network calls.
    urgency = "high" if trigger_kind == "dm_call" else "normal"
    sem = asyncio.Semaphore(WEBPUSH_MAX_CONCURRENCY)

    async def _deliver_one(
        sub_id: UUID,
        sub_kind: str,
        endpoint_url: str,
        p256dh_b64: str | None,
        auth_b64: str | None,
    ) -> tuple[UUID, str]:
        async with sem:
            try:
                status_code = await _send_single_push(
                    app_state=app_state,
                    sub_kind=sub_kind,
                    endpoint_url=endpoint_url,
                    p256dh_b64=p256dh_b64,
                    auth_b64=auth_b64,
                    vapid_private_key=vapid_priv,
                    vapid_public_b64url=vapid_pub_b64url,
                    vapid_subject=vapid_subject,
                    now_unix=now_unix,
                    urgency=urgency,
                )
                if 200 <= status_code < 300:
                    return sub_id, "ok"
                if status_code in (404, 410):
                    return sub_id, "stale"
                logger.debug(
                    "push relay returned non-2xx status",
                    extra={"subscription_id": str(sub_id), "status_code": status_code},
                )
                return sub_id, "failed"
            except Exception as exc:
                logger.debug(
                    "push wakeup delivery failed",
                    extra={"subscription_id": str(sub_id), "error": type(exc).__name__},
                )
                return sub_id, "failed"

    results = await asyncio.gather(
        *(_deliver_one(*item) for item in deliveries),
        return_exceptions=True,
    )
    sent_count = 0
    succeeded_ids: list[UUID] = []
    stale_ids: list[UUID] = []
    for res in results:
        if isinstance(res, BaseException):
            continue
        sub_id, outcome = res
        if outcome == "ok":
            sent_count += 1
            succeeded_ids.append(sub_id)
        elif outcome == "stale":
            stale_ids.append(sub_id)

    if succeeded_ids or stale_ids:
        async with db_session_factory() as db:
            if stale_ids:
                await db.execute(
                    delete(PushSubscription).where(PushSubscription.id.in_(stale_ids))
                )
            if succeeded_ids:
                await db.execute(
                    update(PushSubscription)
                    .where(PushSubscription.id.in_(succeeded_ids))
                    .values(last_used_at=now)
                )
            await db.commit()

    return sent_count


def schedule_push_wakeups(
    app_state: Any,
    db_session_factory: Any,
    *,
    target_user_ids: Iterable[UUID],
    channel_id: UUID | None = None,
    trigger_kind: PUSH_TRIGGER_KIND,
    actor_user_id: UUID | None = None,
    current_occupant_count: int | None = None,
    now_utc: datetime | None = None,
) -> asyncio.Task[int] | None:
    """Schedule ``dispatch_push_wakeups`` as a tracked background task on ``app_state``."""
    if db_session_factory is None:
        return None
    target_list = list(target_user_ids)
    if not target_list:
        return None
    try:
        loop = asyncio.get_running_loop()
    except RuntimeError:
        return None

    tasks: set[asyncio.Task[Any]] | None = getattr(app_state, "_push_tasks", None)
    if tasks is None:
        tasks = set()
        app_state._push_tasks = tasks

    async def _runner() -> int:
        try:
            return await dispatch_push_wakeups(
                app_state,
                db_session_factory,
                target_user_ids=target_list,
                channel_id=channel_id,
                trigger_kind=trigger_kind,
                actor_user_id=actor_user_id,
                current_occupant_count=current_occupant_count,
                now_utc=now_utc,
            )
        except Exception as exc:
            logger.debug(
                "background push wakeup task failed",
                extra={"trigger_kind": trigger_kind, "error": type(exc).__name__},
            )
            return 0

    task = loop.create_task(_runner())
    tasks.add(task)
    task.add_done_callback(tasks.discard)
    return task

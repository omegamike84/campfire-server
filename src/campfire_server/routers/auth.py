"""Authentication, session rotation, zero-SMTP recovery, and admin reset endpoints."""

from __future__ import annotations

import asyncio
import logging
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import (
    APIRouter,
    BackgroundTasks,
    Body,
    Depends,
    HTTPException,
    Request,
    Response,
    status,
)
from fastapi.responses import JSONResponse
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import delete, func, select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    AccountClaimToken,
    AvatarPreset,
    Channel,
    ChannelMember,
    ChannelReadState,
    CustomAvatarAsset,
    DmParticipant,
    DmThread,
    Friendship,
    HearthSpark,
    HearthTrace,
    Invite,
    ModerationLog,
    PasswordResetToken,
    PushSubscription,
    RecoveryResetChallenge,
    ServerSettings,
    Session,
    User,
    UserCampfireAvatar,
    UserIdentityKey,
    UserKeyBackup,
    UserMfaBackupCode,
    UserNotificationPreferences,
    effective_username,
    format_user_handle,
)
from campfire_server.pqc import (
    ARGON2_HASH_LEN,
    ARGON2_SALT_LEN,
    HYBRID_KEM_PUB_LEN,
    HYBRID_SIG_LEN,
    HYBRID_SIG_PUB_LEN,
    RECOVERY_RESET_SIG_DOMAIN_V2,
    build_recovery_reset_message_v2,
    hash_auth_secret,
    hash_auth_secret_async,
    sig_fingerprint_sha384,
    sig_verify_async,
    verify_auth_secret_async,
    verify_plain_password_async,
)
from campfire_server.rooms.livekit_service import LiveKitServiceProtocol, build_room_name
from campfire_server.rooms.state import RoomStateManager
from campfire_server.routers.keys import MAX_ACTIVE_DEVICES_PER_USER
from campfire_server.routers.schemas import (
    AccountDeleteRequest,
    AccountDeleteResponse,
    KeyBackupInput,
    KeyBackupPublic,
    UserPublic,
)
from campfire_server.security.deps import (
    STAFF_ROLES,
    AuthContext,
    ensure_not_guest,
    get_current_auth,
    get_db,
    invalidate_auth_cache,
)
from campfire_server.security.rate_limit import (
    acheck_not_limited,
    acheck_rate_limit,
    arecord_rate_limit_hit,
)
from campfire_server.security.server_secrets import encrypt_mod_log_note
from campfire_server.security.smtp import SmtpConfig, resolve_smtp_config, send_reset_email
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    b64_encode,
    build_device_self_sig_message,
    compute_dummy_auth_salt,
    compute_dummy_recovery_salt,
    create_access_token,
    decode_b64_bytes,
    ensure_utc,
    generate_opaque_token,
    hash_invite_code,
    hash_opaque_token,
    validate_kdf_params,
)
from campfire_server.security.totp import (
    build_otpauth_uri,
    compute_email_lookup_hmac,
    create_pending_enrollment_token,
    decrypt_totp_secret,
    encrypt_email,
    encrypt_totp_secret,
    generate_backup_codes,
    generate_totp_secret,
    hash_backup_code,
    normalize_email,
    parse_pending_enrollment_token,
    verify_backup_code_hash,
    verify_totp,
)

logger = logging.getLogger("campfire_server.auth")

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$|^[a-z0-9]{2}$")
_EMAIL_RE = re.compile(r"^[^@\s\x00-\x1f\x7f]+@[^@\s\x00-\x1f\x7f]+\.[^@\s\x00-\x1f\x7f]+$")
_MIN_VAULT_BLOB_BYTES = 12 + 16  # 12 B nonce + 16 B GCM tag
_MAX_VAULT_BLOB_BYTES = 192 * 1024
_MAX_DEVICE_LABEL_BYTES = 4096
_MFA_VERIFY_LIMIT = 5
_MFA_VERIFY_WINDOW_SECONDS = 300
_LOGIN_USER_FAILED_LIMIT = 20
_LOGIN_USER_FAILED_WINDOW_SECONDS = 300
_LOGIN_USER_MAX_CONCURRENT_ARGON2 = 2
_SMTP_RESET_TTL_MINUTES = 30

# Precomputed dummy Argon2id PHC hash to equalize timing when a username does not exist.
_DUMMY_ARGON2_HASH = hash_auth_secret(os.urandom(ARGON2_HASH_LEN))


class RegisterRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    invite_code: str | None = Field(default=None, min_length=1, max_length=128)
    server_password: str | None = Field(default=None, min_length=1, max_length=256)
    username: Annotated[str, Field(min_length=2, max_length=64)]
    display_name: Annotated[str, Field(min_length=1, max_length=64)]
    auth_salt: str
    auth_secret_b64: str
    recovery_salt: str
    recovery_auth_secret_b64: str
    device_id: UUID
    device_label_ciphertext: str
    ik_sig_pub: str
    dk_kem_pub: str
    device_self_sig: str
    key_backup: KeyBackupInput


class LoginChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=1, max_length=64)]


class LoginChallengeResponse(BaseModel):
    auth_salt: str
    kdf_params_json: dict[str, object]


class RecoveryParamsRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=1, max_length=64)]


class RecoveryParamsResponse(BaseModel):
    recovery_salt: str
    kdf_params_json: dict[str, object]


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=1, max_length=64)]
    auth_secret_b64: str
    device_id: UUID
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)
    backup_code: str | None = Field(default=None, min_length=1, max_length=32)
    # Optional PQ device registration bundle when logging in on a new device.
    device_label_ciphertext: str | None = None
    ik_sig_pub: str | None = None
    dk_kem_pub: str | None = None
    device_self_sig: str | None = None


class AuthSessionResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int
    device_id: UUID
    user: UserPublic
    key_backup: KeyBackupPublic
    mfa_enrollment_required: bool = False


class RefreshRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: Annotated[str, Field(min_length=16, max_length=256)]


class RefreshResponse(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105
    expires_in_seconds: int


class LogoutRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    refresh_token: str | None = Field(default=None, min_length=16, max_length=256)
    all_devices: bool = False


class MeResponse(BaseModel):
    user: UserPublic
    device_id: UUID


class RecoveryChallengeRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=1, max_length=64)]
    recovery_auth_secret_b64: str
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)
    backup_code: str | None = Field(default=None, min_length=1, max_length=32)


class RecoveryChallengeResponse(BaseModel):
    challenge_id: UUID
    challenge_nonce_b64: str
    expires_in_seconds: int
    expires_at: datetime
    recovery_wrapped_vault: str
    kdf_params_json: dict[str, object]
    vault_version: int


class RecoveryCompleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    challenge_id: UUID
    device_id: UUID
    new_auth_salt_b64: str
    new_auth_secret_b64: str
    new_password_wrapped_vault: str
    kdf_params_json: dict[str, object]
    signature_b64: str


class RecoveryCompleteResponse(BaseModel):
    status: str = "password_reset"
    vault_version: int
    sessions_revoked: bool = True


class AdminResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    reset_token: Annotated[str, Field(min_length=16, max_length=256)]
    auth_salt: str
    auth_secret_b64: str
    recovery_salt: str
    recovery_auth_secret_b64: str
    device_id: UUID
    device_label_ciphertext: str
    ik_sig_pub: str
    dk_kem_pub: str
    device_self_sig: str
    key_backup: KeyBackupInput
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)
    backup_code: str | None = Field(default=None, min_length=1, max_length=32)


class MfaEnrollResponse(BaseModel):
    secret_b32: str
    otpauth_uri: str
    pending_enrollment_token: str


class MfaConfirmRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    pending_enrollment_token: Annotated[str, Field(min_length=16, max_length=1024)]
    totp_code: Annotated[str, Field(min_length=6, max_length=16)]


class MfaConfirmResponse(BaseModel):
    mfa_enabled: bool = True
    backup_codes: list[str]


class MfaDisableRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_secret_b64: str
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)
    backup_code: str | None = Field(default=None, min_length=1, max_length=32)


class MfaDisableResponse(BaseModel):
    mfa_enabled: bool = False


class MfaBackupCodesRegenerateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    totp_code: Annotated[str, Field(min_length=6, max_length=16)]


class MfaBackupCodesResponse(BaseModel):
    backup_codes: list[str]


class MfaStatusResponse(BaseModel):
    mfa_enabled: bool
    backup_codes_remaining: int
    mfa_enrollment_required: bool
    email_configured: bool


class ClaimAccountRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    claim_token: Annotated[str, Field(min_length=16, max_length=256)]
    auth_salt: str
    auth_secret_b64: str
    recovery_salt: str
    recovery_auth_secret_b64: str
    device_id: UUID
    device_label_ciphertext: str
    ik_sig_pub: str
    dk_kem_pub: str
    device_self_sig: str
    key_backup: KeyBackupInput


class EmailUpdateRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: Annotated[str, Field(min_length=3, max_length=254)]
    auth_secret_b64: str
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)
    backup_code: str | None = Field(default=None, min_length=1, max_length=32)


class EmailDeleteRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    auth_secret_b64: str
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)
    backup_code: str | None = Field(default=None, min_length=1, max_length=32)


class EmailUpdateResponse(BaseModel):
    email_configured: bool = True


class SmtpResetRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    email: Annotated[str, Field(min_length=3, max_length=254)]


class SmtpResetResponse(BaseModel):
    status: str = "if_configured_email_sent"


def _normalize_username(raw: str) -> str:
    cleaned = raw.strip().lower()
    if not _USERNAME_RE.fullmatch(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Username must be 2-64 chars using lowercase letters, digits, '.', '_', '-'",
        )
    return cleaned


def _user_to_public(user: User) -> UserPublic:
    has_avatar = bool(user.avatar_sha256)
    return UserPublic(
        id=user.id,
        username=effective_username(user),
        display_name=user.display_name,
        home_domain=user.home_domain,
        handle=format_user_handle(user),
        role=user.role,  # type: ignore[arg-type]
        is_bot=user.is_bot,
        is_remote=bool(user.is_remote),
        has_avatar=has_avatar,
        avatar_sha256=user.avatar_sha256 if has_avatar else None,
        mfa_enabled=user.mfa_enabled,
        default_avatar_preset_id=user.default_avatar_preset_id,
    )


def _backup_to_public(backup: UserKeyBackup) -> KeyBackupPublic:
    return KeyBackupPublic(
        kdf_params_json=dict(backup.kdf_params_json),
        password_wrapped_vault=b64_encode(backup.password_wrapped_vault),
        recovery_wrapped_vault=b64_encode(backup.recovery_wrapped_vault),
        vault_version=backup.vault_version,
    )


def _normalize_and_validate_email(raw: str) -> str:
    cleaned = normalize_email(raw)
    if len(cleaned) > 254 or not _EMAIL_RE.fullmatch(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Invalid email address format",
        )
    return cleaned


def _get_login_argon2_inflight(request: Request) -> dict[str, int]:
    inflight: dict[str, int] | None = getattr(request.app.state, "login_argon2_inflight", None)
    if inflight is None:
        inflight = {}
        request.app.state.login_argon2_inflight = inflight
    return inflight


def _normalize_kdf_params(raw: dict[str, object] | None) -> dict[str, object]:
    src = raw if isinstance(raw, dict) else DEFAULT_KDF_PARAMS
    return {
        "alg": src.get("alg", DEFAULT_KDF_PARAMS["alg"]),
        "memory_kib": src.get("memory_kib", DEFAULT_KDF_PARAMS["memory_kib"]),
        "time_cost": src.get("time_cost", DEFAULT_KDF_PARAMS["time_cost"]),
        "parallelism": src.get("parallelism", DEFAULT_KDF_PARAMS["parallelism"]),
    }


async def _acheck_mfa_user_rate_limit(request: Request, user_id: UUID) -> None:
    if (
        getattr(request.app.state, "rate_limiter", None) is None
        and getattr(request.app.state, "security_rate_limiter", None) is None
        and getattr(request.app.state, "distributed_rate_limiter", None) is None
    ):
        return
    await acheck_rate_limit(
        request,
        "auth_mfa_verify_user",
        limit=_MFA_VERIFY_LIMIT,
        window_seconds=_MFA_VERIFY_WINDOW_SECONDS,
        extra_key=str(user_id).lower(),
        include_ip=False,
    )


def _mfa_required_response() -> JSONResponse:
    return JSONResponse(
        status_code=status.HTTP_401_UNAUTHORIZED,
        content={"detail": "mfa_required", "mfa_required": True},
    )


async def _is_mfa_enrollment_required(db: AsyncSession, user: User) -> bool:
    if user.role not in STAFF_ROLES or user.mfa_enabled:
        return False
    server_cfg = await db.get(ServerSettings, 1)
    return bool(server_cfg is not None and server_cfg.require_mfa_for_staff)


async def _verify_totp_for_user(
    *,
    db: AsyncSession,
    settings: Settings,
    request: Request,
    user: User,
    totp_code: str,
) -> int:
    """Verify a TOTP code and atomically advance ``mfa_last_used_step``."""
    await _acheck_mfa_user_rate_limit(request, user.id)
    if not user.totp_secret_enc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )
    try:
        secret_b32 = decrypt_totp_secret(settings.secret_key_bytes, user.id, user.totp_secret_enc)
    except Exception as exc:
        logger.warning(
            "failed decrypting user TOTP secret",
            extra={"user_id": str(user.id), "error": type(exc).__name__},
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        ) from exc

    ok, step = verify_totp(
        secret_b32,
        totp_code,
        window=1,
        last_used_step=user.mfa_last_used_step,
    )
    if not ok or step is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    # Atomic monotonic update blocks concurrent replay of the same TOTP step.
    upd = await db.execute(
        update(User)
        .where(
            User.id == user.id,
            (User.mfa_last_used_step.is_(None)) | (User.mfa_last_used_step < step),
        )
        .values(mfa_last_used_step=step)
        .execution_options(synchronize_session=False)
    )
    if upd.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )
    user.mfa_last_used_step = step
    return step


async def _verify_backup_code_for_user(
    *,
    db: AsyncSession,
    settings: Settings,
    request: Request,
    user: User,
    backup_code: str,
) -> None:
    """Verify and atomically consume one single-use MFA backup code."""
    await _acheck_mfa_user_rate_limit(request, user.id)
    now = datetime.now(UTC)
    unused_rows = (
        await db.execute(
            select(UserMfaBackupCode.id, UserMfaBackupCode.code_hash).where(
                UserMfaBackupCode.user_id == user.id,
                UserMfaBackupCode.used_at.is_(None),
            )
        )
    ).all()

    matched_id: UUID | None = None
    for row_id, stored_hash in unused_rows:
        if verify_backup_code_hash(settings.secret_key_bytes, user.id, backup_code, stored_hash):
            matched_id = row_id
            break

    if matched_id is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    consume = await db.execute(
        update(UserMfaBackupCode)
        .where(UserMfaBackupCode.id == matched_id, UserMfaBackupCode.used_at.is_(None))
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if consume.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )


async def _enforce_mfa_if_enabled(
    *,
    db: AsyncSession,
    settings: Settings,
    request: Request,
    user: User,
    totp_code: str | None,
    backup_code: str | None,
) -> JSONResponse | None:
    """Return ``401 mfa_required`` JSONResponse if missing, raise 401 on invalid code."""
    if not user.mfa_enabled:
        return None
    if backup_code:
        await _verify_backup_code_for_user(
            db=db,
            settings=settings,
            request=request,
            user=user,
            backup_code=backup_code,
        )
        return None
    if totp_code:
        await _verify_totp_for_user(
            db=db,
            settings=settings,
            request=request,
            user=user,
            totp_code=totp_code,
        )
        return None
    return _mfa_required_response()


async def _replace_backup_codes(
    db: AsyncSession,
    secret_key_bytes: bytes,
    user_id: UUID,
) -> list[str]:
    await db.execute(delete(UserMfaBackupCode).where(UserMfaBackupCode.user_id == user_id))
    fresh_codes = generate_backup_codes()
    for code in fresh_codes:
        db.add(
            UserMfaBackupCode(
                id=uuid4(),
                user_id=user_id,
                code_hash=hash_backup_code(secret_key_bytes, user_id, code),
            )
        )
    return fresh_codes


async def _validate_and_verify_device_bundle(
    *,
    device_id: UUID,
    device_label_ciphertext_b64: str,
    ik_sig_pub_b64: str,
    dk_kem_pub_b64: str,
    device_self_sig_b64: str,
) -> tuple[bytes, bytes, bytes, bytes, str]:
    """Decode and cryptographically verify a device's PQ public keys & self-signature."""
    label_ct = decode_b64_bytes(
        device_label_ciphertext_b64,
        field_name="device_label_ciphertext",
        min_len=1,
        max_len=_MAX_DEVICE_LABEL_BYTES,
    )
    ik_sig_pub = decode_b64_bytes(
        ik_sig_pub_b64,
        field_name="ik_sig_pub",
        exact_len=HYBRID_SIG_PUB_LEN,
    )
    dk_kem_pub = decode_b64_bytes(
        dk_kem_pub_b64,
        field_name="dk_kem_pub",
        exact_len=HYBRID_KEM_PUB_LEN,
    )
    device_self_sig = decode_b64_bytes(
        device_self_sig_b64,
        field_name="device_self_sig",
        exact_len=HYBRID_SIG_LEN,
    )
    signed_msg = build_device_self_sig_message(device_id, ik_sig_pub, dk_kem_pub)
    if not await sig_verify_async(
        ik_sig_pub,
        signed_msg,
        device_self_sig,
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    ):
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Invalid hybrid device_self_sig signature",
        )
    fp_hex = sig_fingerprint_sha384(ik_sig_pub).hex()
    return label_ct, ik_sig_pub, dk_kem_pub, device_self_sig, fp_hex


async def _seed_public_channel_read_states(
    db: AsyncSession,
    user_id: UUID,
    now: datetime,
) -> None:
    """Seed ``last_read_seq = channels.last_message_seq`` so new users skip historical unreads."""
    pub_channels = (
        await db.execute(
            select(Channel.id, Channel.last_message_seq).where(
                Channel.type != "dm",
                Channel.is_private.is_(False),
                Channel.last_message_seq > 0,
            )
        )
    ).all()
    if not pub_channels:
        return
    for ch_id, last_seq in pub_channels:
        db.add(
            ChannelReadState(
                user_id=user_id,
                channel_id=ch_id,
                last_read_message_id=None,
                unread_count=0,
                last_read_seq=int(last_seq),
                muted=False,
                updated_at=now,
            )
        )


async def _issue_session_bundle(
    *,
    db: AsyncSession,
    settings: Settings,
    user: User,
    device_id: UUID,
    backup: UserKeyBackup,
    mfa_enrollment_required: bool = False,
) -> AuthSessionResponse:
    now = datetime.now(UTC)
    refresh_token = generate_opaque_token(48)
    session_row = Session(
        id=uuid4(),
        user_id=user.id,
        device_id=device_id,
        refresh_token_hash=hash_opaque_token(refresh_token),
        token_family_id=uuid4(),
        expires_at=now + timedelta(days=settings.jwt_refresh_ttl_days),
        last_seen_at=now,
    )
    db.add(session_row)
    await db.commit()
    access_token, _ = create_access_token(
        secret_key_bytes=settings.secret_key_bytes,
        user_id=user.id,
        device_id=device_id,
        session_id=session_row.id,
        role=user.role,
        ttl_seconds=settings.jwt_access_ttl_seconds,
    )
    return AuthSessionResponse(
        access_token=access_token,
        refresh_token=refresh_token,
        token_type="bearer",  # noqa: S106
        expires_in_seconds=settings.jwt_access_ttl_seconds,
        device_id=device_id,
        user=_user_to_public(user),
        key_backup=_backup_to_public(backup),
        mfa_enrollment_required=mfa_enrollment_required,
    )


@router.post("/register", response_model=AuthSessionResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    await acheck_rate_limit(request, "auth_register", limit=10, window_seconds=60)
    settings: Settings = request.app.state.settings
    now = datetime.now(UTC)

    username = _normalize_username(payload.username)
    auth_salt = decode_b64_bytes(
        payload.auth_salt, field_name="auth_salt", exact_len=ARGON2_SALT_LEN
    )
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )
    recovery_salt = decode_b64_bytes(
        payload.recovery_salt, field_name="recovery_salt", exact_len=ARGON2_SALT_LEN
    )
    recovery_auth_secret = decode_b64_bytes(
        payload.recovery_auth_secret_b64,
        field_name="recovery_auth_secret_b64",
        exact_len=ARGON2_HASH_LEN,
    )
    pw_vault = decode_b64_bytes(
        payload.key_backup.password_wrapped_vault,
        field_name="key_backup.password_wrapped_vault",
        min_len=_MIN_VAULT_BLOB_BYTES,
        max_len=_MAX_VAULT_BLOB_BYTES,
    )
    rec_vault = decode_b64_bytes(
        payload.key_backup.recovery_wrapped_vault,
        field_name="key_backup.recovery_wrapped_vault",
        min_len=_MIN_VAULT_BLOB_BYTES,
        max_len=_MAX_VAULT_BLOB_BYTES,
    )
    kdf_params = validate_kdf_params(payload.key_backup.kdf_params_json)

    label_ct, ik_sig_pub, dk_kem_pub, device_self_sig, fp_hex = (
        await _validate_and_verify_device_bundle(
            device_id=payload.device_id,
            device_label_ciphertext_b64=payload.device_label_ciphertext,
            ik_sig_pub_b64=payload.ik_sig_pub,
            dk_kem_pub_b64=payload.dk_kem_pub,
            device_self_sig_b64=payload.device_self_sig,
        )
    )

    server_cfg = await db.get(ServerSettings, 1)
    require_invite = (
        server_cfg.require_invite if server_cfg is not None else settings.require_invite
    )

    # Check optional server gate password BEFORE username uniqueness (prevents enumeration).
    if (
        server_cfg is not None
        and server_cfg.server_password_hash
        and (
            not payload.server_password
            or not await verify_plain_password_async(
                server_cfg.server_password_hash,
                payload.server_password,
            )
        )
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Invalid or missing server password",
        )

    # Validate invite BEFORE username uniqueness (prevents unauthenticated enumeration).
    grants_role = "member"
    invite: Invite | None = None
    if payload.invite_code is not None:
        invite_hash = hash_invite_code(payload.invite_code)
        invite = (
            await db.execute(select(Invite).where(Invite.code_hash == invite_hash))
        ).scalar_one_or_none()
        if (
            invite is None
            or invite.revoked
            or (invite.expires_at is not None and ensure_utc(invite.expires_at) <= now)
            or (invite.max_uses is not None and invite.use_count >= invite.max_uses)
        ):
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invalid, expired, revoked, or exhausted invite code",
            )
        grants_role = invite.grants_role
    elif require_invite:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="An invite code is required to register on this server",
        )

    # Check username uniqueness and global device_id uniqueness before consuming invite use count.
    existing = (
        await db.execute(select(User.id).where(User.username == username))
    ).scalar_one_or_none()
    if existing is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username is already registered",
        )

    existing_device = (
        await db.execute(
            select(UserIdentityKey.id).where(UserIdentityKey.device_id == payload.device_id)
        )
    ).scalar_one_or_none()
    if existing_device is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="device_id is already registered",
        )

    if invite is not None:
        # Atomic conditional increment prevents single-use invite race conditions.
        inc_stmt = (
            update(Invite)
            .where(
                Invite.id == invite.id,
                Invite.revoked.is_(False),
                (Invite.expires_at.is_(None)) | (Invite.expires_at > now),
                (Invite.max_uses.is_(None)) | (Invite.use_count < Invite.max_uses),
            )
            .values(use_count=Invite.use_count + 1)
            .execution_options(synchronize_session=False)
        )
        inc_result = await db.execute(inc_stmt)
        if inc_result.rowcount != 1:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_403_FORBIDDEN,
                detail="Invite code is no longer valid",
            )

    user = User(
        id=uuid4(),
        username=username,
        home_domain=settings.home_domain,
        auth_salt=auth_salt,
        password_hash=await hash_auth_secret_async(auth_secret),
        recovery_salt=recovery_salt,
        recovery_auth_hash=await hash_auth_secret_async(recovery_auth_secret),
        display_name=payload.display_name.strip(),
        role=grants_role,
        status="active",
        is_bot=False,
        is_banned=False,
    )
    device_key = UserIdentityKey(
        id=uuid4(),
        user_id=user.id,
        device_id=payload.device_id,
        device_label_ciphertext=label_ct,
        ik_sig_pub=ik_sig_pub,
        dk_kem_pub=dk_kem_pub,
        device_self_sig=device_self_sig,
        fingerprint_sha384=fp_hex,
    )
    key_backup = UserKeyBackup(
        user_id=user.id,
        kdf_params_json=kdf_params,
        password_wrapped_vault=pw_vault,
        recovery_wrapped_vault=rec_vault,
        vault_version=1,
    )
    db.add(user)
    db.add(device_key)
    db.add(key_backup)
    try:
        await db.flush()
        await _seed_public_channel_read_states(db, user.id, now)
        logger.info("user registered", extra={"user_id": str(user.id), "role": user.role})
        return await _issue_session_bundle(
            db=db,
            settings=settings,
            user=user,
            device_id=payload.device_id,
            backup=key_backup,
        )
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Username or device_id is already registered",
        ) from exc


@router.post("/login-challenge", response_model=LoginChallengeResponse)
async def login_challenge(
    payload: LoginChallengeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> LoginChallengeResponse:
    await acheck_rate_limit(request, "auth_login_challenge", limit=30, window_seconds=60)
    settings: Settings = request.app.state.settings
    username_lower = payload.username.strip().lower()

    # Always compute dummy salt to equalize latency across existing and unknown accounts.
    dummy_salt = compute_dummy_auth_salt(settings.secret_key_bytes, username_lower)
    user = (
        await db.execute(select(User).where(User.username == username_lower))
    ).scalar_one_or_none()
    if (
        user is not None
        and user.status == "active"
        and not user.is_remote
        and not user.is_banned
        and not user.is_bot
    ):
        backup = await db.get(UserKeyBackup, user.id)
        return LoginChallengeResponse(
            auth_salt=b64_encode(user.auth_salt),
            kdf_params_json=_normalize_kdf_params(
                backup.kdf_params_json if backup is not None else None
            ),
        )

    # Deterministic dummy salt prevents account enumeration.
    return LoginChallengeResponse(
        auth_salt=b64_encode(dummy_salt),
        kdf_params_json=_normalize_kdf_params(None),
    )


@router.post("/recovery/params", response_model=RecoveryParamsResponse)
async def recovery_params(
    payload: RecoveryParamsRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RecoveryParamsResponse:
    await acheck_rate_limit(request, "auth_recovery_params", limit=30, window_seconds=60)
    settings: Settings = request.app.state.settings
    username_lower = payload.username.strip().lower()

    row = (
        await db.execute(
            select(User, UserKeyBackup)
            .outerjoin(UserKeyBackup, UserKeyBackup.user_id == User.id)
            .where(User.username == username_lower)
        )
    ).first()
    # Always compute dummy salt to equalize latency across existing and unknown accounts.
    dummy_salt = compute_dummy_recovery_salt(settings.secret_key_bytes, username_lower)
    if row is not None:
        user, backup = row
        salt_bytes = bytes(user.recovery_salt) if user.recovery_salt else b""
        if (
            user.status == "active"
            and not user.is_remote
            and not user.is_banned
            and not user.is_bot
            and salt_bytes
            and any(b != 0 for b in salt_bytes)
        ):
            kdf_params = (
                dict(backup.kdf_params_json) if backup is not None else dict(DEFAULT_KDF_PARAMS)
            )
            return RecoveryParamsResponse(
                recovery_salt=b64_encode(salt_bytes),
                kdf_params_json=kdf_params,
            )

    return RecoveryParamsResponse(
        recovery_salt=b64_encode(dummy_salt),
        kdf_params_json=dict(DEFAULT_KDF_PARAMS),
    )


@router.post("/login", response_model=AuthSessionResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    username_lower = payload.username.strip().lower()
    await acheck_rate_limit(request, "auth_login_ip", limit=30, window_seconds=60)
    await acheck_rate_limit(
        request,
        "auth_login",
        limit=15,
        window_seconds=60,
        extra_key=username_lower,
    )
    # Global failed-only per-username throttle (prevents password spraying without
    # enabling pre-verify single-username lockout DoS).
    await acheck_not_limited(
        request,
        "auth_login_user_failed",
        limit=_LOGIN_USER_FAILED_LIMIT,
        window_seconds=_LOGIN_USER_FAILED_WINDOW_SECONDS,
        extra_key=username_lower,
        include_ip=False,
    )
    settings: Settings = request.app.state.settings
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )

    user = (
        await db.execute(select(User).where(User.username == username_lower))
    ).scalar_one_or_none()

    inflight = _get_login_argon2_inflight(request)
    if inflight.get(username_lower, 0) >= _LOGIN_USER_MAX_CONCURRENT_ARGON2:
        raise HTTPException(
            status_code=status.HTTP_429_TOO_MANY_REQUESTS,
            detail="Too many concurrent login attempts; please retry shortly",
            headers={"Retry-After": "1"},
        )

    stored_hash = (
        user.password_hash
        if user is not None and user.password_hash is not None
        else _DUMMY_ARGON2_HASH
    )
    inflight[username_lower] = inflight.get(username_lower, 0) + 1
    try:
        pw_ok = await verify_auth_secret_async(stored_hash, auth_secret)
    finally:
        remaining = inflight.get(username_lower, 1) - 1
        if remaining <= 0:
            inflight.pop(username_lower, None)
        else:
            inflight[username_lower] = remaining

    if user is None or user.is_remote or not pw_ok or user.is_banned or user.status != "active":
        await arecord_rate_limit_hit(
            request,
            "auth_login_user_failed",
            window_seconds=_LOGIN_USER_FAILED_WINDOW_SECONDS,
            extra_key=username_lower,
            include_ip=False,
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or credentials",
        )
    mfa_err = await _enforce_mfa_if_enabled(
        db=db,
        settings=settings,
        request=request,
        user=user,
        totp_code=payload.totp_code,
        backup_code=payload.backup_code,
    )
    if mfa_err is not None:
        return mfa_err  # type: ignore[return-value]
    mfa_enrollment_required = await _is_mfa_enrollment_required(db, user)

    # Check device registration or optional new-device onboarding bundle.
    optional_device_fields = (
        payload.device_label_ciphertext,
        payload.ik_sig_pub,
        payload.dk_kem_pub,
        payload.device_self_sig,
    )
    has_any_device_field = any(field is not None for field in optional_device_fields)
    has_all_device_fields = all(field is not None for field in optional_device_fields)
    if has_any_device_field and not has_all_device_fields:
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail=(
                "device_label_ciphertext, ik_sig_pub, dk_kem_pub, and device_self_sig "
                "must all be provided together"
            ),
        )

    existing_device = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.device_id == payload.device_id,
            )
        )
    ).scalar_one_or_none()

    if existing_device is not None and existing_device.user_id != user.id:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="device_id is already registered to another account",
        )

    if existing_device is not None and existing_device.revoked_at is not None:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="This device has been revoked; register a new device_id",
        )

    if existing_device is None:
        if not has_all_device_fields:
            raise HTTPException(
                status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
                detail="Unregistered device_id requires a valid device key bundle",
            )
        await db.execute(select(User.id).where(User.id == user.id).with_for_update())
        active_count = (
            await db.execute(
                select(func.count(UserIdentityKey.id)).where(
                    UserIdentityKey.user_id == user.id,
                    UserIdentityKey.revoked_at.is_(None),
                )
            )
        ).scalar_one()
        if active_count >= MAX_ACTIVE_DEVICES_PER_USER:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail=(
                    f"Maximum active devices ({MAX_ACTIVE_DEVICES_PER_USER}) reached; "
                    "revoke an old device first"
                ),
            )
        label_ct, ik_sig_pub, dk_kem_pub, device_self_sig, fp_hex = (
            await _validate_and_verify_device_bundle(
                device_id=payload.device_id,
                device_label_ciphertext_b64=payload.device_label_ciphertext or "",
                ik_sig_pub_b64=payload.ik_sig_pub or "",
                dk_kem_pub_b64=payload.dk_kem_pub or "",
                device_self_sig_b64=payload.device_self_sig or "",
            )
        )
        db.add(
            UserIdentityKey(
                id=uuid4(),
                user_id=user.id,
                device_id=payload.device_id,
                device_label_ciphertext=label_ct,
                ik_sig_pub=ik_sig_pub,
                dk_kem_pub=dk_kem_pub,
                device_self_sig=device_self_sig,
                fingerprint_sha384=fp_hex,
            )
        )
        try:
            await db.flush()
        except IntegrityError as exc:
            await db.rollback()
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="device_id is already registered",
            ) from exc

    backup = await db.get(UserKeyBackup, user.id)
    if backup is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User key backup record is missing",
        )

    try:
        return await _issue_session_bundle(
            db=db,
            settings=settings,
            user=user,
            device_id=payload.device_id,
            backup=backup,
            mfa_enrollment_required=mfa_enrollment_required,
        )
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent session or device registration conflict",
        ) from exc


@router.post("/refresh", response_model=RefreshResponse)
async def refresh_session(
    payload: RefreshRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RefreshResponse:
    await acheck_rate_limit(request, "auth_refresh", limit=30, window_seconds=60)
    settings: Settings = request.app.state.settings
    now = datetime.now(UTC)

    token_hash = hash_opaque_token(payload.refresh_token)
    session_row = (
        await db.execute(select(Session).where(Session.refresh_token_hash == token_hash))
    ).scalar_one_or_none()

    if session_row is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid refresh token",
        )

    # Reuse / replay detection: revoke the ENTIRE token family immediately!
    if session_row.revoked_at is not None:
        await db.execute(
            update(Session)
            .where(
                Session.token_family_id == session_row.token_family_id,
                Session.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await db.commit()
        invalidate_auth_cache(request, user_id=session_row.user_id)
        logger.warning(
            "refresh token replay detected; revoked token family",
            extra={
                "user_id": str(session_row.user_id),
                "token_family_id": str(session_row.token_family_id),
            },
        )
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected; session family revoked",
        )

    if ensure_utc(session_row.expires_at) <= now:
        session_row.revoked_at = now
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token expired",
        )

    user = await db.get(User, session_row.user_id)
    if user is None or user.is_banned or user.status != "active":
        session_row.revoked_at = now
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
        )
    if user.is_remote or user.role == "guest":
        session_row.revoked_at = now
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Guest sessions are non-refreshable",
        )

    revoked_device = (
        await db.execute(
            select(UserIdentityKey.revoked_at).where(
                UserIdentityKey.user_id == user.id,
                UserIdentityKey.device_id == session_row.device_id,
            )
        )
    ).first()
    if revoked_device is None or revoked_device[0] is not None:
        session_row.revoked_at = now
        await db.commit()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Device is unregistered or has been revoked",
        )

    # Atomically mark old token rotated (guards against concurrent refresh races).
    rotate_result = await db.execute(
        update(Session)
        .where(Session.id == session_row.id, Session.revoked_at.is_(None))
        .values(revoked_at=now, last_seen_at=now)
    )
    if rotate_result.rowcount != 1:
        await db.execute(
            update(Session)
            .where(
                Session.token_family_id == session_row.token_family_id,
                Session.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
        await db.commit()
        invalidate_auth_cache(request, user_id=user.id)
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Refresh token reuse detected; session family revoked",
        )

    new_refresh_token = generate_opaque_token(48)
    new_session = Session(
        id=uuid4(),
        user_id=user.id,
        device_id=session_row.device_id,
        refresh_token_hash=hash_opaque_token(new_refresh_token),
        token_family_id=session_row.token_family_id,
        expires_at=now + timedelta(days=settings.jwt_refresh_ttl_days),
        last_seen_at=now,
    )
    db.add(new_session)
    try:
        await db.commit()
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Concurrent session refresh conflict; please retry",
        ) from exc

    access_token, _ = create_access_token(
        secret_key_bytes=settings.secret_key_bytes,
        user_id=user.id,
        device_id=session_row.device_id,
        session_id=new_session.id,
        role=user.role,
        ttl_seconds=settings.jwt_access_ttl_seconds,
    )
    return RefreshResponse(
        access_token=access_token,
        refresh_token=new_refresh_token,
        token_type="bearer",  # noqa: S106
        expires_in_seconds=settings.jwt_access_ttl_seconds,
    )


@router.post("/logout", status_code=status.HTTP_204_NO_CONTENT)
async def logout(
    request: Request,
    payload: LogoutRequest | None = None,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    now = datetime.now(UTC)
    disconnect_all = False
    if payload is not None and payload.all_devices:
        disconnect_all = True
        await db.execute(
            update(Session)
            .where(Session.user_id == auth.user.id, Session.revoked_at.is_(None))
            .values(revoked_at=now)
        )
    elif payload is not None and payload.refresh_token:
        target_hash = hash_opaque_token(payload.refresh_token)
        await db.execute(
            update(Session)
            .where(
                Session.user_id == auth.user.id,
                Session.refresh_token_hash == target_hash,
                Session.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
    else:
        await db.execute(
            update(Session)
            .where(
                Session.user_id == auth.user.id,
                Session.device_id == auth.device_id,
                Session.revoked_at.is_(None),
            )
            .values(revoked_at=now)
        )
    await db.commit()
    if disconnect_all:
        invalidate_auth_cache(request, user_id=auth.user.id)
    else:
        invalidate_auth_cache(request, user_id=auth.user.id, device_id=auth.device_id)

    ws_hub = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        if disconnect_all:
            await ws_hub.disconnect_user(auth.user.id, code=4401, reason="logged_out")
        else:
            await ws_hub.disconnect_device(
                auth.user.id,
                auth.device_id,
                code=4401,
                reason="logged_out",
            )
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/me", response_model=MeResponse)
async def get_me(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
) -> MeResponse:
    return MeResponse(user=_user_to_public(auth.user), device_id=auth.device_id)


@router.delete("/me", response_model=AccountDeleteResponse)
async def delete_me(
    request: Request,
    payload: AccountDeleteRequest = Body(...),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AccountDeleteResponse:
    """Permanently delete (anonymize & wipe credentials of) the caller's account."""
    ensure_not_guest(auth, "Guests cannot delete accounts on this server")
    await acheck_rate_limit(
        request,
        "auth_delete_me",
        limit=5,
        window_seconds=300,
        extra_key=str(auth.user.id),
    )
    settings: Settings = request.app.state.settings
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )

    # Re-fetch and lock the User row so auth/MFA/status/role checks never use a stale snapshot.
    user = (
        await db.execute(select(User).where(User.id == auth.user.id).with_for_update())
    ).scalar_one_or_none()
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
        )

    if payload.confirm_username.strip().lower() != user.username.lower():
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="confirm_username does not match your username",
        )

    stored_hash = user.password_hash or _DUMMY_ARGON2_HASH
    if not await verify_auth_secret_async(stored_hash, auth_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    totp_val: str | None = None
    backup_val: str | None = None
    if payload.totp_code is not None:
        cleaned_code = payload.totp_code.strip()
        if cleaned_code:
            if len(cleaned_code) == 6 and cleaned_code.isascii() and cleaned_code.isdigit():
                totp_val = cleaned_code
            else:
                backup_val = cleaned_code

    mfa_err = await _enforce_mfa_if_enabled(
        db=db,
        settings=settings,
        request=request,
        user=user,
        totp_code=totp_val,
        backup_code=backup_val,
    )
    if mfa_err is not None:
        return mfa_err  # type: ignore[return-value]

    # Lock active owner rows when deleting an owner to prevent concurrent deletion of last owner.
    if user.role == "owner":
        owner_ids = (
            await db.execute(
                select(User.id)
                .where(
                    User.role == "owner",
                    User.status == "active",
                    User.is_banned.is_(False),
                )
                .with_for_update()
            )
        ).scalars().all()
        if len(owner_ids) <= 1:
            raise HTTPException(
                status_code=status.HTTP_409_CONFLICT,
                detail="Cannot delete the sole active server owner; promote another owner first",
            )

    user_id = user.id
    anon_username = f"deleted-{user_id.hex[:12]}"
    anon_handle = f"{anon_username}@{user.home_domain.lower()}"
    now = datetime.now(UTC)

    # Record all channels the user belonged to, plus any channel where they hold room/stream state.
    room_state: RoomStateManager | None = getattr(request.app.state, "room_state", None)
    occupied_channel_uuids: set[UUID] = set()
    if room_state is not None:
        for raw_cid in await room_state.aactive_channel_ids_for_user(user_id):
            try:
                occupied_channel_uuids.add(UUID(raw_cid))
            except ValueError:
                continue

    member_ch_ids_subq = select(ChannelMember.channel_id).where(ChannelMember.user_id == user_id)
    ch_condition = (Channel.is_private.is_(False)) | (Channel.id.in_(member_ch_ids_subq))
    if occupied_channel_uuids:
        ch_condition = ch_condition | (Channel.id.in_(occupied_channel_uuids))

    affected_channels = (
        await db.execute(
            select(
                Channel.id,
                Channel.is_private,
                Channel.current_key_epoch,
                Channel.max_occupants,
            ).where(ch_condition)
        )
    ).all()
    affected_channel_ids = [ch_id for ch_id, _, _, _ in affected_channels]
    affected_channel_meta: dict[UUID, tuple[bool, int, int]] = {
        ch_id: (ch_priv, ch_epoch, ch_max_occ)
        for ch_id, ch_priv, ch_epoch, ch_max_occ in affected_channels
    }

    if affected_channel_ids:
        await db.execute(
            update(Channel)
            .where(Channel.id.in_(affected_channel_ids))
            .values(cek_rotation_pending=True)
        )

    # Revoke all sessions and identity keys.
    await db.execute(
        update(Session)
        .where(Session.user_id == user_id, Session.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await db.execute(
        update(UserIdentityKey)
        .where(UserIdentityKey.user_id == user_id, UserIdentityKey.revoked_at.is_(None))
        .values(revoked_at=now)
    )

    # Delete user-owned secrets, memberships, read states, avatars, and tokens.
    await db.execute(delete(ChannelMember).where(ChannelMember.user_id == user_id))
    await db.execute(delete(UserMfaBackupCode).where(UserMfaBackupCode.user_id == user_id))
    await db.execute(delete(UserKeyBackup).where(UserKeyBackup.user_id == user_id))
    await db.execute(delete(PasswordResetToken).where(PasswordResetToken.user_id == user_id))
    await db.execute(delete(AccountClaimToken).where(AccountClaimToken.user_id == user_id))
    await db.execute(
        delete(RecoveryResetChallenge).where(RecoveryResetChallenge.user_id == user_id)
    )
    await db.execute(delete(ChannelReadState).where(ChannelReadState.user_id == user_id))
    await db.execute(delete(HearthSpark).where(HearthSpark.user_id == user_id))
    trace_paths = [
        p
        for p in (
            await db.execute(
                select(HearthTrace.storage_uuid_path).where(
                    HearthTrace.author_id == user_id,
                    HearthTrace.storage_uuid_path.is_not(None),
                )
            )
        )
        .scalars()
        .all()
        if p
    ]
    await db.execute(delete(HearthTrace).where(HearthTrace.author_id == user_id))
    await db.execute(delete(PushSubscription).where(PushSubscription.user_id == user_id))
    await db.execute(
        delete(UserNotificationPreferences).where(UserNotificationPreferences.user_id == user_id)
    )
    await db.execute(delete(UserCampfireAvatar).where(UserCampfireAvatar.user_id == user_id))
    await db.execute(delete(AvatarPreset).where(AvatarPreset.user_id == user_id))
    avatar_asset_paths = [
        p
        for p in (
            await db.execute(
                select(CustomAvatarAsset.storage_uuid_path).where(
                    CustomAvatarAsset.owner_id == user_id,
                    CustomAvatarAsset.storage_uuid_path.is_not(None),
                )
            )
        )
        .scalars()
        .all()
        if p
    ]
    await db.execute(delete(CustomAvatarAsset).where(CustomAvatarAsset.owner_id == user_id))
    # Scrub caller's friendships and any peer non-blocked rows; anonymize retained blocks.
    await db.execute(
        delete(Friendship).where(
            (Friendship.user_id == user_id)
            | ((Friendship.peer_user_id == user_id) & (Friendship.status != "blocked"))
        )
    )
    await db.execute(
        update(Friendship)
        .where(
            Friendship.peer_user_id == user_id,
            Friendship.status == "blocked",
        )
        .values(peer_handle=anon_handle)
    )
    # Scrub deleted user's handle from 1:1 peers' dm_participants rows and cleanly
    # leave any group DMs (transferring owner_id or deleting empty threads).
    dm_rows = (
        await db.execute(
            select(DmThread.id, DmThread.is_group, DmThread.owner_id)
            .join(DmParticipant, DmParticipant.dm_thread_id == DmThread.id)
            .where(DmParticipant.user_id == user_id)
        )
    ).all()
    one_to_one_dm_ids = [dm_id for dm_id, is_group, _ in dm_rows if not is_group]
    group_dm_rows = [(dm_id, owner_id) for dm_id, is_group, owner_id in dm_rows if is_group]
    if one_to_one_dm_ids:
        await db.execute(
            update(DmParticipant)
            .where(
                DmParticipant.dm_thread_id.in_(one_to_one_dm_ids),
                DmParticipant.user_id != user_id,
            )
            .values(peer_handle=anon_handle)
        )
    surviving_group_dm_members: dict[UUID, list[UUID]] = {}
    if group_dm_rows:
        group_dm_ids = [dm_id for dm_id, _ in group_dm_rows]
        await db.execute(
            delete(DmParticipant).where(
                DmParticipant.dm_thread_id.in_(group_dm_ids),
                DmParticipant.user_id == user_id,
            )
        )
        await db.flush()
        for dm_id, owner_id in group_dm_rows:
            remaining_member_ids = list(
                (
                    await db.execute(
                        select(DmParticipant.user_id)
                        .where(DmParticipant.dm_thread_id == dm_id)
                        .order_by(DmParticipant.joined_at.asc(), DmParticipant.user_id.asc())
                    )
                )
                .scalars()
                .all()
            )
            if not remaining_member_ids:
                ch_row = await db.get(Channel, dm_id)
                if ch_row is not None:
                    await db.delete(ch_row)
            else:
                if owner_id == user_id:
                    await db.execute(
                        update(DmThread)
                        .where(DmThread.id == dm_id)
                        .values(owner_id=remaining_member_ids[0])
                    )
                surviving_group_dm_members[dm_id] = remaining_member_ids
    await db.flush()

    private_ch_ids = [ch_id for ch_id, ch_priv, _, _ in affected_channels if ch_priv]
    rot_member_map: dict[UUID, set[str]] = {cid: set() for cid in private_ch_ids}
    if private_ch_ids:
        m_rows = (
            await db.execute(
                select(ChannelMember.channel_id, ChannelMember.user_id).where(
                    ChannelMember.channel_id.in_(private_ch_ids)
                )
            )
        ).all()
        for cid, uid in m_rows:
            rot_member_map[cid].add(str(uid).lower())

    # Anonymize user row & wipe all credentials (preserving signed Message FKs).
    user.auth_salt = os.urandom(ARGON2_SALT_LEN)
    user.password_hash = None
    user.recovery_salt = None
    user.recovery_auth_hash = None
    user.totp_secret_enc = None
    user.mfa_enabled = False
    user.mfa_last_used_step = None
    user.email_ciphertext = None
    user.email_lookup_hmac = None
    user.default_avatar_preset_id = None
    user.avatar_bytes = None
    user.avatar_mime = None
    user.avatar_sha256 = None
    user.display_name = "Deleted User"
    user.username = anon_username
    user.role = "member"
    user.status = "deleted"

    db.add(
        ModerationLog(
            id=uuid4(),
            action="account_deleted",
            actor_id=user_id,
            target_user_id=user_id,
            notes_encrypted=encrypt_mod_log_note(
                settings.secret_key_bytes,
                {"user_id": str(user_id)},
            ),
        )
    )
    await db.commit()
    ws_hub = getattr(request.app.state, "ws_hub", None)
    group_dm_updated_events: list[tuple[UUID, dict[str, object]]] = []
    if ws_hub is not None and surviving_group_dm_members:
        from campfire_server.routers.dms import _load_dm_summary_for_user

        for dm_id, remaining_member_ids in surviving_group_dm_members.items():
            for member_id in remaining_member_ids:
                summary = await _load_dm_summary_for_user(db, dm_id, member_id, ws_hub)
                group_dm_updated_events.append((member_id, summary.model_dump(mode="json")))
    # Release DB connection before disk cleanup, external LiveKit RPCs, and WS fan-out.
    await db.close()

    if avatar_asset_paths or trace_paths:
        from campfire_server.routers.attachments import safe_unlink_upload

        for stored_path in (*avatar_asset_paths, *trace_paths):
            await asyncio.to_thread(safe_unlink_upload, settings.uploads_dir, stored_path)

    lk_service: LiveKitServiceProtocol | None = getattr(request.app.state, "livekit_service", None)

    if ws_hub is not None and group_dm_updated_events:
        for member_id, event_payload in group_dm_updated_events:
            await ws_hub.send_to_user(member_id, "dm_members_updated", event_payload)

    cleanup_channel_ids = list(dict.fromkeys([*affected_channel_ids, *occupied_channel_uuids]))
    for ch_id in cleanup_channel_ids:
        ch_meta = affected_channel_meta.get(ch_id)
        ch_private = ch_meta[0] if ch_meta is not None else False
        ch_max_occ = ch_meta[2] if ch_meta is not None else 16
        rot_members = rot_member_map.get(ch_id, set()) if ch_private else None

        leave_result = None
        if room_state is not None:
            leave_result = await room_state.mark_left(ch_id, user_id)

        if lk_service is not None and (ch_id in occupied_channel_uuids):
            room_name = build_room_name(ch_id)
            try:
                await lk_service.remove_participant(room_name, str(user_id).lower())
            except Exception as exc:
                logger.warning(
                    "failed removing deleted user from LiveKit",
                    extra={
                        "room_name": room_name,
                        "target_user_id": str(user_id),
                        "error": type(exc).__name__,
                    },
                )

        if ws_hub is not None:
            if leave_result is not None:
                if leave_result.released_surface_id is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "stream_surface_unbound",
                        {
                            "channel_id": str(ch_id),
                            "surface_id": leave_result.released_surface_id,
                            "user_id": str(user_id),
                        },
                        exclude_user_id=user_id,
                    )
                if leave_result.stopped_stream:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "stream_stopped",
                        {
                            "channel_id": str(ch_id),
                            "user_id": str(user_id),
                            "released_surface_id": leave_result.released_surface_id,
                        },
                        exclude_user_id=user_id,
                    )
                if leave_result.released_seat_id is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "seat_updated",
                        {
                            "channel_id": str(ch_id),
                            "seat_id": leave_result.released_seat_id,
                            "user_id": None,
                        },
                        exclude_user_id=user_id,
                    )
                if leave_result.exited_booth is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "booth_state_changed",
                        leave_result.exited_booth,
                        exclude_user_id=user_id,
                    )
                for table_summary in leave_result.tables_updated:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "table_session_updated",
                        {
                            "channel_id": str(ch_id),
                            "table": table_summary,
                            "actor_user_id": str(user_id),
                        },
                        exclude_user_id=user_id,
                    )
                if leave_result.bard_updated is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "bard_state_updated",
                        {
                            "channel_id": str(ch_id),
                            "bard": leave_result.bard_updated,
                            "actor_user_id": str(user_id),
                        },
                        exclude_user_id=user_id,
                    )
                if leave_result.cowatch_updated is not None:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "cowatch_state_updated",
                        {
                            "channel_id": str(ch_id),
                            "cowatch": leave_result.cowatch_updated,
                            "actor_user_id": str(user_id),
                        },
                        exclude_user_id=user_id,
                    )
                if leave_result.released_toast:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "toast_updated",
                        {
                            "channel_id": str(ch_id),
                            "active": False,
                            "actor_id": str(user_id),
                            "expires_at": None,
                        },
                        exclude_user_id=user_id,
                    )
                if leave_result.removed:
                    await ws_hub.broadcast_channel(
                        ch_id,
                        rot_members,
                        "occupancy_update",
                        {
                            "channel_id": str(ch_id),
                            "occupant_count": leave_result.occupant_count,
                            "max_occupants": ch_max_occ,
                            "occupants": await room_state.aoccupant_summaries(ch_id),
                        },
                        exclude_user_id=user_id,
                    )

            if ch_meta is not None:
                ch_epoch = ch_meta[1]
                await ws_hub.broadcast_channel(
                    ch_id,
                    rot_members,
                    "cek_rotation_required",
                    {
                        "channel_id": str(ch_id),
                        "current_epoch": ch_epoch,
                        "next_epoch": ch_epoch + 1,
                        "reason": "member_deleted",
                        "excluded_user_id": str(user_id),
                        "excluded_device_id": None,
                    },
                    exclude_user_id=user_id,
                )

    invalidate_auth_cache(request, user_id=user_id)
    if ws_hub is not None:
        await ws_hub.broadcast_all(
            "user_avatar_updated",
            {
                "user_id": str(user_id),
                "username": anon_username,
                "has_avatar": False,
                "avatar_sha256": None,
            },
            exclude_user_id=user_id,
        )
        await ws_hub.disconnect_user(user_id, code=4401, reason="account_deleted")

    return AccountDeleteResponse(
        ok=True,
        deleted_user_id=user_id,
        affected_channels=affected_channel_ids,
    )


@router.post("/recovery/challenge", response_model=RecoveryChallengeResponse)
async def recovery_challenge(
    payload: RecoveryChallengeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RecoveryChallengeResponse:
    username_lower = payload.username.strip().lower()
    await acheck_rate_limit(request, "auth_recovery_challenge_ip", limit=15, window_seconds=60)
    await acheck_rate_limit(
        request,
        "auth_recovery_challenge",
        limit=5,
        window_seconds=60,
        extra_key=username_lower,
    )
    settings: Settings = request.app.state.settings
    recovery_secret = decode_b64_bytes(
        payload.recovery_auth_secret_b64,
        field_name="recovery_auth_secret_b64",
        exact_len=ARGON2_HASH_LEN,
    )

    user = (
        await db.execute(select(User).where(User.username == username_lower))
    ).scalar_one_or_none()
    stored_hash = (
        user.recovery_auth_hash
        if user is not None and user.recovery_auth_hash is not None
        else _DUMMY_ARGON2_HASH
    )
    ok = await verify_auth_secret_async(stored_hash, recovery_secret)
    if user is None or user.is_remote or not ok or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid recovery credentials",
        )
    mfa_err = await _enforce_mfa_if_enabled(
        db=db,
        settings=settings,
        request=request,
        user=user,
        totp_code=payload.totp_code,
        backup_code=payload.backup_code,
    )
    if mfa_err is not None:
        return mfa_err  # type: ignore[return-value]

    backup = await db.get(UserKeyBackup, user.id)
    if backup is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User key backup record is missing",
        )

    now = datetime.now(UTC)
    ttl = settings.recovery_challenge_ttl_seconds
    expires_at = now + timedelta(seconds=ttl)
    nonce = os.urandom(32)
    challenge = RecoveryResetChallenge(
        id=uuid4(),
        user_id=user.id,
        challenge_nonce=nonce,
        expires_at=expires_at,
    )
    db.add(challenge)
    await db.commit()

    return RecoveryChallengeResponse(
        challenge_id=challenge.id,
        challenge_nonce_b64=b64_encode(nonce),
        expires_in_seconds=ttl,
        expires_at=expires_at,
        recovery_wrapped_vault=b64_encode(backup.recovery_wrapped_vault),
        kdf_params_json=dict(backup.kdf_params_json),
        vault_version=backup.vault_version,
    )


@router.post("/recovery/complete", response_model=RecoveryCompleteResponse)
async def recovery_complete(
    payload: RecoveryCompleteRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RecoveryCompleteResponse:
    await acheck_rate_limit(request, "auth_recovery_complete", limit=10, window_seconds=60)
    now = datetime.now(UTC)

    new_auth_salt = decode_b64_bytes(
        payload.new_auth_salt_b64,
        field_name="new_auth_salt_b64",
        exact_len=ARGON2_SALT_LEN,
    )
    new_auth_secret = decode_b64_bytes(
        payload.new_auth_secret_b64,
        field_name="new_auth_secret_b64",
        exact_len=ARGON2_HASH_LEN,
    )
    new_pw_vault = decode_b64_bytes(
        payload.new_password_wrapped_vault,
        field_name="new_password_wrapped_vault",
        min_len=_MIN_VAULT_BLOB_BYTES,
        max_len=_MAX_VAULT_BLOB_BYTES,
    )
    signature = decode_b64_bytes(
        payload.signature_b64,
        field_name="signature_b64",
        exact_len=HYBRID_SIG_LEN,
    )
    kdf_params = validate_kdf_params(payload.kdf_params_json)

    challenge = await db.get(RecoveryResetChallenge, payload.challenge_id)
    if (
        challenge is None
        or challenge.used_at is not None
        or ensure_utc(challenge.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already-used recovery challenge",
        )

    user = await db.get(User, challenge.user_id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is banned or inactive",
        )

    device_key = (
        await db.execute(
            select(UserIdentityKey).where(
                UserIdentityKey.user_id == user.id,
                UserIdentityKey.device_id == payload.device_id,
                UserIdentityKey.revoked_at.is_(None),
            )
        )
    ).scalar_one_or_none()
    if device_key is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Active identity key not found for device",
        )

    challenge_nonce_b64 = b64_encode(challenge.challenge_nonce)
    reset_message = build_recovery_reset_message_v2(
        str(challenge.id),
        challenge_nonce_b64,
        payload.new_auth_salt_b64,
        payload.new_auth_secret_b64,
        new_pw_vault,
        kdf_params,
    )
    if not await sig_verify_async(
        device_key.ik_sig_pub,
        reset_message,
        signature,
        domain_prefix=RECOVERY_RESET_SIG_DOMAIN_V2,
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid hybrid signature over recovery reset challenge",
        )

    # Atomically consume the single-use challenge before mutating credentials.
    consume_result = await db.execute(
        update(RecoveryResetChallenge)
        .where(
            RecoveryResetChallenge.id == challenge.id,
            RecoveryResetChallenge.used_at.is_(None),
            RecoveryResetChallenge.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if consume_result.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Recovery challenge has already been consumed",
        )

    backup = await db.get(UserKeyBackup, user.id)
    if backup is None:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="User key backup record is missing",
        )

    user.auth_salt = new_auth_salt
    user.password_hash = await hash_auth_secret_async(new_auth_secret)
    backup.password_wrapped_vault = new_pw_vault
    backup.kdf_params_json = kdf_params
    backup.vault_version += 1

    # Revoke ALL active sessions for this user.
    await db.execute(
        update(Session)
        .where(Session.user_id == user.id, Session.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    db.add(
        ModerationLog(
            id=uuid4(),
            action="password_recovery_reset",
            actor_id=user.id,
            target_user_id=user.id,
        )
    )
    await db.commit()
    invalidate_auth_cache(request, user_id=user.id)

    ws_hub = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.disconnect_user(user.id, code=4401, reason="password_reset")

    return RecoveryCompleteResponse(
        status="password_reset",
        vault_version=backup.vault_version,
        sessions_revoked=True,
    )


async def _complete_token_reset(
    *,
    payload: AdminResetRequest,
    request: Request,
    db: AsyncSession,
    allowed_sources: tuple[str, ...],
) -> AuthSessionResponse | JSONResponse:
    await acheck_rate_limit(request, "auth_admin_reset", limit=5, window_seconds=60)
    settings: Settings = request.app.state.settings
    now = datetime.now(UTC)

    auth_salt = decode_b64_bytes(
        payload.auth_salt, field_name="auth_salt", exact_len=ARGON2_SALT_LEN
    )
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )
    recovery_salt = decode_b64_bytes(
        payload.recovery_salt, field_name="recovery_salt", exact_len=ARGON2_SALT_LEN
    )
    recovery_auth_secret = decode_b64_bytes(
        payload.recovery_auth_secret_b64,
        field_name="recovery_auth_secret_b64",
        exact_len=ARGON2_HASH_LEN,
    )
    pw_vault = decode_b64_bytes(
        payload.key_backup.password_wrapped_vault,
        field_name="key_backup.password_wrapped_vault",
        min_len=_MIN_VAULT_BLOB_BYTES,
        max_len=_MAX_VAULT_BLOB_BYTES,
    )
    rec_vault = decode_b64_bytes(
        payload.key_backup.recovery_wrapped_vault,
        field_name="key_backup.recovery_wrapped_vault",
        min_len=_MIN_VAULT_BLOB_BYTES,
        max_len=_MAX_VAULT_BLOB_BYTES,
    )
    kdf_params = validate_kdf_params(payload.key_backup.kdf_params_json)

    label_ct, ik_sig_pub, dk_kem_pub, device_self_sig, fp_hex = (
        await _validate_and_verify_device_bundle(
            device_id=payload.device_id,
            device_label_ciphertext_b64=payload.device_label_ciphertext,
            ik_sig_pub_b64=payload.ik_sig_pub,
            dk_kem_pub_b64=payload.dk_kem_pub,
            device_self_sig_b64=payload.device_self_sig,
        )
    )

    token_hash = hash_opaque_token(payload.reset_token)
    reset_row = (
        await db.execute(
            select(PasswordResetToken).where(
                PasswordResetToken.token_hash == token_hash,
                PasswordResetToken.source.in_(allowed_sources),
            )
        )
    ).scalar_one_or_none()
    if (
        reset_row is None
        or reset_row.used_at is not None
        or ensure_utc(reset_row.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already-used password reset token",
        )

    user = await db.get(User, reset_row.user_id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is banned or inactive",
        )
    mfa_err = await _enforce_mfa_if_enabled(
        db=db,
        settings=settings,
        request=request,
        user=user,
        totp_code=payload.totp_code,
        backup_code=payload.backup_code,
    )
    if mfa_err is not None:
        return mfa_err

    existing_same_device = (
        await db.execute(
            select(UserIdentityKey.id).where(
                UserIdentityKey.device_id == payload.device_id,
            )
        )
    ).scalar_one_or_none()
    if existing_same_device is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Password reset requires a fresh globally unique device_id",
        )

    consume_result = await db.execute(
        update(PasswordResetToken)
        .where(
            PasswordResetToken.id == reset_row.id,
            PasswordResetToken.used_at.is_(None),
            PasswordResetToken.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if consume_result.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Password reset token has already been consumed",
        )

    # Gather accessible channels before issuing new session so we can emit CEK rotation events.
    member_ch_ids_subq = select(ChannelMember.channel_id).where(ChannelMember.user_id == user.id)
    accessible_channels = (
        await db.execute(
            select(Channel.id, Channel.is_private, Channel.current_key_epoch).where(
                (Channel.is_private.is_(False)) | (Channel.id.in_(member_ch_ids_subq))
            )
        )
    ).all()
    if accessible_channels:
        await db.execute(
            update(Channel)
            .where(Channel.id.in_([cid for cid, _, _ in accessible_channels]))
            .values(cek_rotation_pending=True)
        )
    private_ch_ids = [cid for cid, is_priv, _ in accessible_channels if is_priv]
    rot_member_map: dict[UUID, set[str]] = {cid: set() for cid in private_ch_ids}
    if private_ch_ids:
        m_rows = (
            await db.execute(
                select(ChannelMember.channel_id, ChannelMember.user_id).where(
                    ChannelMember.channel_id.in_(private_ch_ids)
                )
            )
        ).all()
        for cid, uid in m_rows:
            rot_member_map[cid].add(str(uid).lower())

    # Revoke ALL prior sessions and identity keys (peers will observe TOFU key change).
    await db.execute(
        update(Session)
        .where(Session.user_id == user.id, Session.revoked_at.is_(None))
        .values(revoked_at=now)
    )
    await db.execute(
        update(UserIdentityKey)
        .where(UserIdentityKey.user_id == user.id, UserIdentityKey.revoked_at.is_(None))
        .values(revoked_at=now)
    )

    user.auth_salt = auth_salt
    user.password_hash = await hash_auth_secret_async(auth_secret)
    user.recovery_salt = recovery_salt
    user.recovery_auth_hash = await hash_auth_secret_async(recovery_auth_secret)

    db.add(
        UserIdentityKey(
            id=uuid4(),
            user_id=user.id,
            device_id=payload.device_id,
            device_label_ciphertext=label_ct,
            ik_sig_pub=ik_sig_pub,
            dk_kem_pub=dk_kem_pub,
            device_self_sig=device_self_sig,
            fingerprint_sha384=fp_hex,
        )
    )

    backup = await db.get(UserKeyBackup, user.id)
    if backup is None:
        backup = UserKeyBackup(
            user_id=user.id,
            kdf_params_json=kdf_params,
            password_wrapped_vault=pw_vault,
            recovery_wrapped_vault=rec_vault,
            vault_version=1,
        )
        db.add(backup)
    else:
        backup.kdf_params_json = kdf_params
        backup.password_wrapped_vault = pw_vault
        backup.recovery_wrapped_vault = rec_vault
        backup.vault_version += 1

    action_name = "smtp_password_reset" if reset_row.source == "smtp" else "admin_password_reset"
    db.add(
        ModerationLog(
            id=uuid4(),
            action=action_name,
            actor_id=reset_row.created_by_admin_id,
            target_user_id=user.id,
            notes_encrypted=encrypt_mod_log_note(
                settings.secret_key_bytes,
                {"source": reset_row.source, "new_device_id": str(payload.device_id)},
            ),
        )
    )
    mfa_enrollment_required = await _is_mfa_enrollment_required(db, user)
    target_user_id = user.id
    try:
        await db.flush()
        session_bundle = await _issue_session_bundle(
            db=db,
            settings=settings,
            user=user,
            device_id=payload.device_id,
            backup=backup,
            mfa_enrollment_required=mfa_enrollment_required,
        )
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Password reset conflicted with an existing device_id or session",
        ) from exc

    invalidate_auth_cache(request, user_id=target_user_id)
    ws_hub = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.disconnect_user(target_user_id, code=4401, reason="password_reset")
        await ws_hub.broadcast_all(
            "member_identity_changed",
            {
                "user_id": str(target_user_id),
                "device_id": str(payload.device_id),
                "fingerprint_sha384": fp_hex,
            },
        )
        for ch_id, ch_private, ch_epoch in accessible_channels:
            rot_members = rot_member_map[ch_id] if ch_private else None
            await ws_hub.broadcast_channel(
                ch_id,
                rot_members,
                "cek_rotation_required",
                {
                    "channel_id": str(ch_id),
                    "current_epoch": ch_epoch,
                    "next_epoch": ch_epoch + 1,
                    "reason": "identity_reset",
                    "excluded_user_id": None,
                    "excluded_device_id": None,
                },
            )
    return session_bundle


@router.post("/admin-reset", response_model=AuthSessionResponse)
async def admin_reset(
    payload: AdminResetRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    return await _complete_token_reset(  # type: ignore[return-value]
        payload=payload,
        request=request,
        db=db,
        allowed_sources=("admin",),
    )


@router.post("/token-reset/complete", response_model=AuthSessionResponse)
async def token_reset_complete(
    payload: AdminResetRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    return await _complete_token_reset(  # type: ignore[return-value]
        payload=payload,
        request=request,
        db=db,
        allowed_sources=("admin", "smtp"),
    )


# ---------------------------------------------------------------------------
# TOTP MFA (RFC 6238) & Backup Codes
# ---------------------------------------------------------------------------


@router.post("/mfa/enroll", response_model=MfaEnrollResponse)
async def mfa_enroll(
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MfaEnrollResponse:
    await acheck_rate_limit(
        request,
        "auth_mfa_enroll",
        limit=10,
        window_seconds=300,
        extra_key=str(auth.user.id),
    )
    ensure_not_guest(auth, "Guests cannot enroll MFA on this server")
    settings: Settings = request.app.state.settings
    server_cfg = await db.get(ServerSettings, 1)
    issuer = server_cfg.community_name if server_cfg is not None else settings.community_name
    secret_b32 = generate_totp_secret()
    otpauth_uri = build_otpauth_uri(secret_b32, auth.user.username, issuer)
    pending_token = create_pending_enrollment_token(
        settings.secret_key_bytes,
        auth.user.id,
        secret_b32,
    )
    return MfaEnrollResponse(
        secret_b32=secret_b32,
        otpauth_uri=otpauth_uri,
        pending_enrollment_token=pending_token,
    )


@router.post("/mfa/confirm", response_model=MfaConfirmResponse)
async def mfa_confirm(
    payload: MfaConfirmRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MfaConfirmResponse:
    settings: Settings = request.app.state.settings
    await _acheck_mfa_user_rate_limit(request, auth.user.id)
    ensure_not_guest(auth, "Guests cannot enroll MFA on this server")

    user = await db.get(User, auth.user.id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
        )
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="MFA is already enabled on this account",
        )
    try:
        secret_b32 = parse_pending_enrollment_token(
            settings.secret_key_bytes,
            user.id,
            payload.pending_enrollment_token,
        )
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail=str(exc),
        ) from exc

    ok, step = verify_totp(secret_b32, payload.totp_code, window=1)
    if not ok or step is None:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid MFA code",
        )

    user.totp_secret_enc = encrypt_totp_secret(settings.secret_key_bytes, user.id, secret_b32)
    user.mfa_enabled = True
    user.mfa_last_used_step = step
    backup_codes = await _replace_backup_codes(db, settings.secret_key_bytes, user.id)
    db.add(
        ModerationLog(
            id=uuid4(),
            action="mfa_enabled",
            actor_id=user.id,
            target_user_id=user.id,
        )
    )
    await db.commit()
    invalidate_auth_cache(request, user_id=user.id)
    return MfaConfirmResponse(mfa_enabled=True, backup_codes=backup_codes)


@router.post("/mfa/disable", response_model=MfaDisableResponse)
async def mfa_disable(
    payload: MfaDisableRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MfaDisableResponse:
    settings: Settings = request.app.state.settings
    ensure_not_guest(auth, "Guests cannot modify MFA settings on this server")
    user = await db.get(User, auth.user.id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
        )
    server_cfg = await db.get(ServerSettings, 1)
    if (
        server_cfg is not None
        and server_cfg.require_mfa_for_staff
        and auth.role in STAFF_ROLES
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA cannot be disabled while required for staff accounts",
        )
    if not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is not enabled on this account",
        )

    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )
    stored_hash = user.password_hash or _DUMMY_ARGON2_HASH
    if not await verify_auth_secret_async(stored_hash, auth_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )

    if not payload.totp_code and not payload.backup_code:
        return _mfa_required_response()  # type: ignore[return-value]
    if payload.backup_code:
        await _verify_backup_code_for_user(
            db=db,
            settings=settings,
            request=request,
            user=user,
            backup_code=payload.backup_code,
        )
    else:
        await _verify_totp_for_user(
            db=db,
            settings=settings,
            request=request,
            user=user,
            totp_code=payload.totp_code or "",
        )

    user.mfa_enabled = False
    user.totp_secret_enc = None
    user.mfa_last_used_step = None
    await db.execute(delete(UserMfaBackupCode).where(UserMfaBackupCode.user_id == user.id))
    db.add(
        ModerationLog(
            id=uuid4(),
            action="mfa_disabled",
            actor_id=user.id,
            target_user_id=user.id,
        )
    )
    await db.commit()
    invalidate_auth_cache(request, user_id=user.id)
    return MfaDisableResponse(mfa_enabled=False)


@router.post("/mfa/backup-codes/regenerate", response_model=MfaBackupCodesResponse)
async def mfa_regenerate_backup_codes(
    payload: MfaBackupCodesRegenerateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MfaBackupCodesResponse:
    settings: Settings = request.app.state.settings
    ensure_not_guest(auth, "Guests cannot modify MFA settings on this server")
    user = await db.get(User, auth.user.id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
        )
    if not user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="MFA is not enabled on this account",
        )
    await _verify_totp_for_user(
        db=db,
        settings=settings,
        request=request,
        user=user,
        totp_code=payload.totp_code,
    )
    fresh_codes = await _replace_backup_codes(db, settings.secret_key_bytes, user.id)
    await db.commit()
    return MfaBackupCodesResponse(backup_codes=fresh_codes)


@router.get("/mfa/status", response_model=MfaStatusResponse)
async def mfa_status(
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> MfaStatusResponse:
    remaining = int(
        (
            await db.execute(
                select(func.count(UserMfaBackupCode.id)).where(
                    UserMfaBackupCode.user_id == auth.user.id,
                    UserMfaBackupCode.used_at.is_(None),
                )
            )
        ).scalar_one()
    )
    email_configured = bool(
        (
            await db.execute(
                select(User.email_lookup_hmac.is_not(None)).where(User.id == auth.user.id)
            )
        ).scalar_one_or_none()
    )
    return MfaStatusResponse(
        mfa_enabled=auth.user.mfa_enabled,
        backup_codes_remaining=remaining,
        mfa_enrollment_required=await _is_mfa_enrollment_required(db, auth.user),
        email_configured=email_configured,
    )


# ---------------------------------------------------------------------------
# Provisioned Account Claim & Encrypted Email / Optional SMTP Reset Fallback
# ---------------------------------------------------------------------------


@router.post("/claim-account", response_model=AuthSessionResponse)
async def claim_account(
    payload: ClaimAccountRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    await acheck_rate_limit(request, "auth_claim_account", limit=10, window_seconds=60)
    settings: Settings = request.app.state.settings
    now = datetime.now(UTC)

    auth_salt = decode_b64_bytes(
        payload.auth_salt, field_name="auth_salt", exact_len=ARGON2_SALT_LEN
    )
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )
    recovery_salt = decode_b64_bytes(
        payload.recovery_salt, field_name="recovery_salt", exact_len=ARGON2_SALT_LEN
    )
    recovery_auth_secret = decode_b64_bytes(
        payload.recovery_auth_secret_b64,
        field_name="recovery_auth_secret_b64",
        exact_len=ARGON2_HASH_LEN,
    )
    pw_vault = decode_b64_bytes(
        payload.key_backup.password_wrapped_vault,
        field_name="key_backup.password_wrapped_vault",
        min_len=_MIN_VAULT_BLOB_BYTES,
        max_len=_MAX_VAULT_BLOB_BYTES,
    )
    rec_vault = decode_b64_bytes(
        payload.key_backup.recovery_wrapped_vault,
        field_name="key_backup.recovery_wrapped_vault",
        min_len=_MIN_VAULT_BLOB_BYTES,
        max_len=_MAX_VAULT_BLOB_BYTES,
    )
    kdf_params = validate_kdf_params(payload.key_backup.kdf_params_json)

    label_ct, ik_sig_pub, dk_kem_pub, device_self_sig, fp_hex = (
        await _validate_and_verify_device_bundle(
            device_id=payload.device_id,
            device_label_ciphertext_b64=payload.device_label_ciphertext,
            ik_sig_pub_b64=payload.ik_sig_pub,
            dk_kem_pub_b64=payload.dk_kem_pub,
            device_self_sig_b64=payload.device_self_sig,
        )
    )

    token_hash = hash_opaque_token(payload.claim_token)
    claim_row = (
        await db.execute(
            select(AccountClaimToken).where(AccountClaimToken.token_hash == token_hash)
        )
    ).scalar_one_or_none()
    if (
        claim_row is None
        or claim_row.used_at is not None
        or ensure_utc(claim_row.expires_at) <= now
    ):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid, expired, or already-used account claim token",
        )

    user = await db.get(User, claim_row.user_id)
    if user is None or user.is_banned or user.status != "pending_claim":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account cannot be claimed",
        )

    existing_device = (
        await db.execute(
            select(UserIdentityKey.id).where(UserIdentityKey.device_id == payload.device_id)
        )
    ).scalar_one_or_none()
    if existing_device is not None:
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="device_id is already registered",
        )

    consume_result = await db.execute(
        update(AccountClaimToken)
        .where(
            AccountClaimToken.id == claim_row.id,
            AccountClaimToken.used_at.is_(None),
            AccountClaimToken.expires_at > now,
        )
        .values(used_at=now)
        .execution_options(synchronize_session=False)
    )
    if consume_result.rowcount != 1:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account claim token has already been consumed",
        )

    user.auth_salt = auth_salt
    user.password_hash = await hash_auth_secret_async(auth_secret)
    user.recovery_salt = recovery_salt
    user.recovery_auth_hash = await hash_auth_secret_async(recovery_auth_secret)
    user.status = "active"

    device_key = UserIdentityKey(
        id=uuid4(),
        user_id=user.id,
        device_id=payload.device_id,
        device_label_ciphertext=label_ct,
        ik_sig_pub=ik_sig_pub,
        dk_kem_pub=dk_kem_pub,
        device_self_sig=device_self_sig,
        fingerprint_sha384=fp_hex,
    )
    key_backup = UserKeyBackup(
        user_id=user.id,
        kdf_params_json=kdf_params,
        password_wrapped_vault=pw_vault,
        recovery_wrapped_vault=rec_vault,
        vault_version=1,
    )
    db.add(device_key)
    db.add(key_backup)
    db.add(
        ModerationLog(
            id=uuid4(),
            action="account_claimed",
            actor_id=user.id,
            target_user_id=user.id,
        )
    )
    mfa_enrollment_required = await _is_mfa_enrollment_required(db, user)
    try:
        await db.flush()
        await _seed_public_channel_read_states(db, user.id, now)
        return await _issue_session_bundle(
            db=db,
            settings=settings,
            user=user,
            device_id=payload.device_id,
            backup=key_backup,
            mfa_enrollment_required=mfa_enrollment_required,
        )
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="Account claim conflicted with an existing device_id or session",
        ) from exc


async def _send_reset_email_safe(
    *,
    smtp_cfg: SmtpConfig,
    to_email: str,
    reset_token: str,
    community_name: str,
    home_domain: str,
    require_tls: bool,
    user_id: UUID,
) -> None:
    try:
        await send_reset_email(
            smtp_cfg,
            to_email,
            reset_token,
            community_name,
            home_domain=home_domain,
            require_tls=require_tls,
        )
    except Exception as exc:
        logger.warning(
            "failed sending SMTP password reset email",
            extra={"user_id": str(user_id), "error": type(exc).__name__},
        )


@router.put("/email", response_model=EmailUpdateResponse)
async def set_recovery_email(
    payload: EmailUpdateRequest,
    request: Request,
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> EmailUpdateResponse:
    settings: Settings = request.app.state.settings
    ensure_not_guest(auth, "Guests cannot configure recovery email on this server")
    normalized = _normalize_and_validate_email(payload.email)
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )
    user = await db.get(User, auth.user.id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
        )
    stored_hash = user.password_hash or _DUMMY_ARGON2_HASH
    if not await verify_auth_secret_async(stored_hash, auth_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    mfa_err = await _enforce_mfa_if_enabled(
        db=db,
        settings=settings,
        request=request,
        user=user,
        totp_code=payload.totp_code,
        backup_code=payload.backup_code,
    )
    if mfa_err is not None:
        return mfa_err  # type: ignore[return-value]

    lookup_hmac = compute_email_lookup_hmac(settings.secret_key_bytes, normalized)
    existing_owner = (
        await db.execute(
            select(User.id).where(
                User.email_lookup_hmac == lookup_hmac,
                User.id != user.id,
            )
        )
    ).scalar_one_or_none()
    if existing_owner is not None:
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail="Could not update recovery email",
        )

    user.email_ciphertext = encrypt_email(
        settings.secret_key_bytes,
        user.id,
        normalized,
    )
    user.email_lookup_hmac = lookup_hmac
    await db.commit()
    invalidate_auth_cache(request, user_id=user.id)
    return EmailUpdateResponse(email_configured=True)


@router.delete("/email", status_code=status.HTTP_204_NO_CONTENT)
async def delete_recovery_email(
    request: Request,
    payload: EmailDeleteRequest = Body(...),  # noqa: B008
    auth: AuthContext = Depends(get_current_auth),  # noqa: B008
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> Response:
    settings: Settings = request.app.state.settings
    ensure_not_guest(auth, "Guests cannot configure recovery email on this server")
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )
    user = await db.get(User, auth.user.id)
    if user is None or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Account is inactive or banned",
        )
    stored_hash = user.password_hash or _DUMMY_ARGON2_HASH
    if not await verify_auth_secret_async(stored_hash, auth_secret):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid credentials",
        )
    mfa_err = await _enforce_mfa_if_enabled(
        db=db,
        settings=settings,
        request=request,
        user=user,
        totp_code=payload.totp_code,
        backup_code=payload.backup_code,
    )
    if mfa_err is not None:
        return mfa_err  # type: ignore[return-value]

    user.email_ciphertext = None
    user.email_lookup_hmac = None
    await db.commit()
    invalidate_auth_cache(request, user_id=user.id)
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/smtp-reset/request", response_model=SmtpResetResponse)
async def smtp_reset_request(
    payload: SmtpResetRequest,
    request: Request,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> SmtpResetResponse:
    await acheck_rate_limit(request, "auth_smtp_reset_ip", limit=10, window_seconds=60)
    normalized = _normalize_and_validate_email(payload.email)
    settings: Settings = request.app.state.settings
    lookup_hmac = compute_email_lookup_hmac(settings.secret_key_bytes, normalized)
    await acheck_rate_limit(
        request,
        "auth_smtp_reset_email",
        limit=3,
        window_seconds=300,
        extra_key=lookup_hmac.hex()[:24],
    )

    server_cfg = await db.get(ServerSettings, 1)
    smtp_cfg = resolve_smtp_config(settings, server_cfg)
    if smtp_cfg is None:
        return SmtpResetResponse()

    user = (
        await db.execute(
            select(User).where(
                User.email_lookup_hmac == lookup_hmac,
                User.status == "active",
                User.is_banned.is_(False),
            )
        )
    ).scalar_one_or_none()
    if user is None:
        return SmtpResetResponse()

    now = datetime.now(UTC)
    raw_token = generate_opaque_token(32)
    db.add(
        PasswordResetToken(
            id=uuid4(),
            user_id=user.id,
            source="smtp",
            token_hash=hash_opaque_token(raw_token),
            expires_at=now + timedelta(minutes=_SMTP_RESET_TTL_MINUTES),
        )
    )
    await db.commit()

    community_name = (
        server_cfg.community_name if server_cfg is not None else settings.community_name
    )
    background_tasks.add_task(
        _send_reset_email_safe,
        smtp_cfg=smtp_cfg,
        to_email=normalized,
        reset_token=raw_token,
        community_name=community_name,
        home_domain=settings.home_domain,
        require_tls=not settings.dev_mode,
        user_id=user.id,
    )
    return SmtpResetResponse()

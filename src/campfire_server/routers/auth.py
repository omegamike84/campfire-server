"""Authentication, session rotation, zero-SMTP recovery, and admin reset endpoints."""

from __future__ import annotations

import logging
import os
import re
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, HTTPException, Request, Response, status
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from sqlalchemy.ext.asyncio import AsyncSession

from campfire_server.config import Settings
from campfire_server.db.models import (
    Invite,
    ModerationLog,
    PasswordResetToken,
    RecoveryResetChallenge,
    ServerSettings,
    Session,
    User,
    UserIdentityKey,
    UserKeyBackup,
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
from campfire_server.routers.schemas import (
    KeyBackupInput,
    KeyBackupPublic,
    UserPublic,
)
from campfire_server.security.deps import AuthContext, get_current_auth, get_db
from campfire_server.security.rate_limit import check_rate_limit
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    b64_encode,
    build_device_self_sig_message,
    compute_dummy_auth_salt,
    create_access_token,
    decode_b64_bytes,
    ensure_utc,
    generate_opaque_token,
    hash_invite_code,
    hash_opaque_token,
    validate_kdf_params,
)

logger = logging.getLogger("campfire_server.auth")

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

_USERNAME_RE = re.compile(r"^[a-z0-9][a-z0-9._-]{1,62}[a-z0-9]$|^[a-z0-9]{2}$")
_MIN_VAULT_BLOB_BYTES = 12 + 16  # 12 B nonce + 16 B GCM tag
_MAX_VAULT_BLOB_BYTES = 192 * 1024
_MAX_DEVICE_LABEL_BYTES = 4096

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


class LoginRequest(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: Annotated[str, Field(min_length=1, max_length=64)]
    auth_secret_b64: str
    device_id: UUID
    totp_code: str | None = Field(default=None, min_length=1, max_length=32)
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


def _normalize_username(raw: str) -> str:
    cleaned = raw.strip().lower()
    if not _USERNAME_RE.fullmatch(cleaned):
        raise HTTPException(
            status_code=status.HTTP_422_UNPROCESSABLE_CONTENT,
            detail="Username must be 2-64 chars using lowercase letters, digits, '.', '_', '-'",
        )
    return cleaned


def _user_to_public(user: User) -> UserPublic:
    return UserPublic(
        id=user.id,
        username=user.username,
        display_name=user.display_name,
        home_domain=user.home_domain,
        role=user.role,  # type: ignore[arg-type]
        is_bot=user.is_bot,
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


async def _issue_session_bundle(
    *,
    db: AsyncSession,
    settings: Settings,
    user: User,
    device_id: UUID,
    backup: UserKeyBackup,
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
    )


@router.post("/register", response_model=AuthSessionResponse, status_code=status.HTTP_201_CREATED)
async def register(
    payload: RegisterRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    check_rate_limit(request, "auth_register", limit=10, window_seconds=60)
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
    check_rate_limit(request, "auth_login_challenge", limit=30, window_seconds=60)
    settings: Settings = request.app.state.settings
    username_lower = payload.username.strip().lower()

    user = (
        await db.execute(select(User).where(User.username == username_lower))
    ).scalar_one_or_none()
    if user is not None and user.status == "active":
        backup = await db.get(UserKeyBackup, user.id)
        kdf_params = (
            dict(backup.kdf_params_json) if backup is not None else dict(DEFAULT_KDF_PARAMS)
        )
        return LoginChallengeResponse(
            auth_salt=b64_encode(user.auth_salt),
            kdf_params_json=kdf_params,
        )

    # Deterministic dummy salt prevents account enumeration.
    dummy_salt = compute_dummy_auth_salt(settings.secret_key_bytes, username_lower)
    return LoginChallengeResponse(
        auth_salt=b64_encode(dummy_salt),
        kdf_params_json=dict(DEFAULT_KDF_PARAMS),
    )


@router.post("/login", response_model=AuthSessionResponse)
async def login(
    payload: LoginRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    username_lower = payload.username.strip().lower()
    check_rate_limit(request, "auth_login_ip", limit=30, window_seconds=60)
    check_rate_limit(request, "auth_login", limit=15, window_seconds=60, extra_key=username_lower)
    settings: Settings = request.app.state.settings
    auth_secret = decode_b64_bytes(
        payload.auth_secret_b64, field_name="auth_secret_b64", exact_len=ARGON2_HASH_LEN
    )

    user = (
        await db.execute(select(User).where(User.username == username_lower))
    ).scalar_one_or_none()

    stored_hash = (
        user.password_hash
        if user is not None and user.password_hash is not None
        else _DUMMY_ARGON2_HASH
    )
    pw_ok = await verify_auth_secret_async(stored_hash, auth_secret)
    if user is None or not pw_ok:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid username or credentials",
        )
    if user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Account is banned or inactive",
        )
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="MFA is enabled on this account but TOTP verification is not yet implemented",
        )
    server_cfg = await db.get(ServerSettings, 1)
    if (
        server_cfg is not None
        and server_cfg.require_mfa_for_staff
        and user.role in ("owner", "admin", "moderator")
    ):
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="MFA is required for staff accounts",
        )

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
    check_rate_limit(request, "auth_refresh", limit=30, window_seconds=60)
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


@router.post("/recovery/challenge", response_model=RecoveryChallengeResponse)
async def recovery_challenge(
    payload: RecoveryChallengeRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> RecoveryChallengeResponse:
    username_lower = payload.username.strip().lower()
    check_rate_limit(request, "auth_recovery_challenge_ip", limit=15, window_seconds=60)
    check_rate_limit(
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
    if user is None or not ok or user.is_banned or user.status != "active":
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid recovery credentials",
        )
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="MFA is enabled on this account but TOTP verification is not yet implemented",
        )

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
    check_rate_limit(request, "auth_recovery_complete", limit=10, window_seconds=60)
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

    ws_hub = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.disconnect_user(user.id, code=4401, reason="password_reset")

    return RecoveryCompleteResponse(
        status="password_reset",
        vault_version=backup.vault_version,
        sessions_revoked=True,
    )


@router.post("/admin-reset", response_model=AuthSessionResponse)
async def admin_reset(
    payload: AdminResetRequest,
    request: Request,
    db: AsyncSession = Depends(get_db),  # noqa: B008
) -> AuthSessionResponse:
    check_rate_limit(request, "auth_admin_reset", limit=5, window_seconds=60)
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
                PasswordResetToken.source == "admin",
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
    if user.mfa_enabled:
        raise HTTPException(
            status_code=status.HTTP_501_NOT_IMPLEMENTED,
            detail="MFA is enabled on this account but TOTP verification is not yet implemented",
        )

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
            detail="admin-reset requires a fresh globally unique device_id",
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

    db.add(
        ModerationLog(
            id=uuid4(),
            action="admin_password_reset",
            actor_id=reset_row.created_by_admin_id,
            target_user_id=user.id,
        )
    )
    try:
        await db.flush()
        session_bundle = await _issue_session_bundle(
            db=db,
            settings=settings,
            user=user,
            device_id=payload.device_id,
            backup=backup,
        )
    except IntegrityError as exc:
        await db.rollback()
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="admin-reset conflicted with an existing device_id or session",
        ) from exc
    ws_hub = getattr(request.app.state, "ws_hub", None)
    if ws_hub is not None:
        await ws_hub.disconnect_user(user.id, code=4401, reason="password_reset")
    return session_bundle

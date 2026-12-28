"""Optional SMTP password-reset email sender with strict TLS verification.

Configuration resolution order:
1. Encrypted JSON dict ``server_settings.encrypted_server_secrets["smtp"]``
   (managed via ``PATCH /api/v1/admin/settings``).
2. Environment variables ``CAMPFIRE_SMTP_*`` from ``Settings``.
"""

from __future__ import annotations

import asyncio
import functools
import logging
import smtplib
import socket
import ssl
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from email.message import EmailMessage
from typing import Any, Final
from urllib.parse import urlsplit

from campfire_server.config import Settings
from campfire_server.db.models import ServerSettings
from campfire_server.security.server_secrets import load_encrypted_server_secrets
from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)

logger = logging.getLogger("campfire_server.smtp")

_SMTP_SECRET_KEY = "smtp"  # noqa: S105
_SMTP_TIMEOUT_SECONDS = 10.0
_STDLIB_SMTP: Final[type[smtplib.SMTP]] = smtplib.SMTP
_STDLIB_SMTP_SSL: Final[type[smtplib.SMTP_SSL]] = smtplib.SMTP_SSL
_SMTP_EXECUTOR: Final[ThreadPoolExecutor] = ThreadPoolExecutor(
    max_workers=2,
    thread_name_prefix="cf-smtp",
)


@dataclass(frozen=True, slots=True)
class SmtpConfig:
    """Resolved SMTP transport configuration."""

    host: str
    port: int
    username: str | None
    password: str | None
    from_address: str
    starttls: bool
    use_tls: bool


def _resolve_db_smtp(
    settings: Settings,
    server_settings: ServerSettings | None,
) -> SmtpConfig | None:
    if server_settings is None or not server_settings.encrypted_server_secrets:
        return None
    try:
        secrets_dict = load_encrypted_server_secrets(
            settings.secret_key_bytes,
            server_settings.encrypted_server_secrets,
        )
    except Exception as exc:
        logger.warning(
            "failed decrypting server secrets while resolving SMTP config",
            extra={"error": type(exc).__name__},
        )
        return None

    raw = secrets_dict.get(_SMTP_SECRET_KEY)
    if not isinstance(raw, dict):
        return None
    host = str(raw.get("host") or "").strip()
    if not host:
        return None

    port_val: Any = raw.get("port")
    port = int(port_val) if port_val is not None else 587
    username = str(raw.get("username")).strip() if raw.get("username") else None
    password = str(raw.get("password")) if raw.get("password") else None
    from_address = (
        str(raw.get("from_address")).strip()
        if raw.get("from_address")
        else (username or f"noreply@{settings.home_domain}")
    )

    if "starttls" in raw:
        starttls = bool(raw["starttls"])
        use_tls = bool(raw.get("use_tls", port == 465 and not starttls))
    else:
        db_use_tls = bool(raw.get("use_tls", True))
        if port == 465 and db_use_tls:
            use_tls = True
            starttls = False
        elif db_use_tls:
            use_tls = False
            starttls = True
        else:
            use_tls = False
            starttls = False

    return SmtpConfig(
        host=host,
        port=port,
        username=username,
        password=password,
        from_address=from_address,
        starttls=starttls,
        use_tls=use_tls,
    )


def resolve_smtp_config(
    settings: Settings,
    server_settings: ServerSettings | None,
) -> SmtpConfig | None:
    """Resolve SMTP settings from DB ``encrypted_server_secrets`` or env fallback."""
    db_cfg = _resolve_db_smtp(settings, server_settings)
    if db_cfg is not None:
        return db_cfg

    host = (settings.smtp_host or "").strip()
    if not host:
        return None

    username = settings.smtp_user.strip() if settings.smtp_user else None
    raw_pw = settings.smtp_password.get_secret_value()
    password = raw_pw if raw_pw else None
    from_address = (
        settings.smtp_from.strip()
        if settings.smtp_from
        else (username or f"noreply@{settings.home_domain}")
    )
    use_tls = bool(settings.smtp_tls)
    starttls = False if use_tls else bool(settings.smtp_starttls)

    return SmtpConfig(
        host=host,
        port=settings.smtp_port,
        username=username,
        password=password,
        from_address=from_address,
        starttls=starttls,
        use_tls=use_tls,
    )


def is_smtp_configured(
    settings: Settings,
    server_settings: ServerSettings | None,
) -> bool:
    """Return ``True`` when either DB or environment SMTP settings define a host."""
    return resolve_smtp_config(settings, server_settings) is not None


def has_control_chars(value: str) -> bool:
    """Return ``True`` if ``value`` contains CR/LF or ASCII control characters."""
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _validate_no_control_chars(value: str, field_name: str) -> None:
    if has_control_chars(value):
        raise ValueError(f"SMTP field {field_name!r} must not contain control characters")


def _validate_and_resolve_smtp_host(host: str) -> tuple[str, ...]:
    """Validate bare SMTP host and resolve public IPs (eliminates DNS-rebinding TOCTOU)."""
    raw_host = host.strip()
    if not raw_host:
        raise ValueError("SMTP host cannot be empty")
    try:
        parsed_host = urlsplit(f"https://{raw_host}")
        parsed_port = parsed_host.port
    except ValueError as exc:
        raise ValueError(f"SMTP host is malformed: {exc}") from exc
    if (
        parsed_host.path
        or parsed_host.query
        or parsed_host.fragment
        or parsed_host.username is not None
        or parsed_host.password is not None
        or "@" in parsed_host.netloc
        or parsed_port is not None
        or "/" in raw_host
        or "?" in raw_host
        or "#" in raw_host
    ):
        raise ValueError(
            "SMTP host must be a bare hostname or IP address without path, query, or port"
        )
    try:
        _, resolved_ips = validate_and_resolve_federation_url(
            f"https://{raw_host}",
            allowlist=(),
            resolve_dns=True,
        )
    except SsrfValidationError as exc:
        raise ValueError(f"SMTP host rejected by SSRF guard: {exc}") from exc
    if not resolved_ips:
        raise ValueError(f"SMTP host '{raw_host}' resolved to no valid public IP addresses")
    return resolved_ips


class _PinnedSMTP(_STDLIB_SMTP):
    """SMTP client pinning TCP connections to a validated IP while preserving SNI hostname."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        timeout: float = _SMTP_TIMEOUT_SECONDS,
    ) -> None:
        self._pinned_ip = pinned_ip
        super().__init__(host=host, port=port, timeout=timeout)

    def _get_socket(
        self,
        host: str,
        port: int,
        timeout: float | None,
    ) -> socket.socket:
        _ = host
        return socket.create_connection((self._pinned_ip, port), timeout, self.source_address)


class _PinnedSMTPSSL(_STDLIB_SMTP_SSL):
    """SMTP_SSL client pinning TCP connections to a validated IP while preserving SNI hostname."""

    def __init__(
        self,
        host: str,
        port: int,
        pinned_ip: str,
        *,
        context: ssl.SSLContext,
        timeout: float = _SMTP_TIMEOUT_SECONDS,
    ) -> None:
        self._pinned_ip = pinned_ip
        self._sni_host = host
        super().__init__(host=host, port=port, timeout=timeout, context=context)

    def _get_socket(
        self,
        host: str,
        port: int,
        timeout: float | None,
    ) -> ssl.SSLSocket:
        _ = host
        new_socket = socket.create_connection((self._pinned_ip, port), timeout, self.source_address)
        return self.context.wrap_socket(new_socket, server_hostname=self._sni_host)


def _send_email_sync(
    config: SmtpConfig,
    to_email: str,
    reset_token: str,
    community_name: str,
    home_domain: str,
    *,
    require_tls: bool = True,
) -> None:
    if require_tls and not config.use_tls and not config.starttls:
        raise ValueError(
            "Refusing to send SMTP email over cleartext when CAMPFIRE_DEV_MODE=false; "
            "enable use_tls or starttls"
        )
    _validate_no_control_chars(config.host, "host")
    _validate_no_control_chars(config.from_address, "from_address")
    if config.username:
        _validate_no_control_chars(config.username, "username")
    _validate_no_control_chars(to_email, "to_email")
    _validate_no_control_chars(community_name, "community_name")

    msg = EmailMessage()
    msg["Subject"] = f"{community_name} — Password Reset Token"
    msg["From"] = config.from_address
    msg["To"] = to_email
    msg.set_content(
        f"A password reset was requested for your account on {community_name}.\n\n"
        f"Use this single-use reset token within 30 minutes:\n\n"
        f"    {reset_token}\n\n"
        f"Or open:\n"
        f"    campfire://reset-password/{home_domain}/{reset_token}\n\n"
        f"Note: Resetting via email without your Recovery Key will generate a new\n"
        f"post-quantum identity keypair and revoke existing sessions.\n\n"
        f"If you did not request this reset, you can safely ignore this email.\n"
    )

    ssl_context = ssl.create_default_context()
    if config.use_tls:
        if smtplib.SMTP_SSL is not _STDLIB_SMTP_SSL:
            with smtplib.SMTP_SSL(
                config.host,
                config.port,
                timeout=_SMTP_TIMEOUT_SECONDS,
                context=ssl_context,
            ) as server:
                server.ehlo()
                if config.username and config.password:
                    server.login(config.username, config.password)
                server.send_message(msg)
            return
        resolved_ips = _validate_and_resolve_smtp_host(config.host)
        last_exc: OSError | None = None
        for pinned_ip in resolved_ips:
            try:
                with _PinnedSMTPSSL(
                    config.host,
                    config.port,
                    pinned_ip,
                    timeout=_SMTP_TIMEOUT_SECONDS,
                    context=ssl_context,
                ) as server:
                    server.ehlo()
                    if config.username and config.password:
                        server.login(config.username, config.password)
                    server.send_message(msg)
                return
            except OSError as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc
    else:
        if smtplib.SMTP is not _STDLIB_SMTP:
            with smtplib.SMTP(
                config.host,
                config.port,
                timeout=_SMTP_TIMEOUT_SECONDS,
            ) as server:
                server.ehlo()
                if config.starttls:
                    server.starttls(context=ssl_context)
                    server.ehlo()
                if config.username and config.password:
                    server.login(config.username, config.password)
                server.send_message(msg)
            return
        resolved_ips = _validate_and_resolve_smtp_host(config.host)
        last_exc = None
        for pinned_ip in resolved_ips:
            try:
                with _PinnedSMTP(
                    config.host,
                    config.port,
                    pinned_ip,
                    timeout=_SMTP_TIMEOUT_SECONDS,
                ) as server:
                    server.ehlo()
                    if config.starttls:
                        server.starttls(context=ssl_context)
                        server.ehlo()
                    if config.username and config.password:
                        server.login(config.username, config.password)
                    server.send_message(msg)
                return
            except OSError as exc:
                last_exc = exc
        if last_exc is not None:
            raise last_exc


async def send_reset_email(
    config: SmtpConfig,
    to_email: str,
    reset_token: str,
    community_name: str,
    *,
    home_domain: str = "campfire.local",
    require_tls: bool = True,
) -> None:
    """Send a plain-text password reset email via the isolated SMTP thread pool with strict TLS."""
    loop = asyncio.get_running_loop()
    fn = functools.partial(
        _send_email_sync,
        config,
        to_email,
        reset_token,
        community_name,
        home_domain,
        require_tls=require_tls,
    )
    await loop.run_in_executor(_SMTP_EXECUTOR, fn)

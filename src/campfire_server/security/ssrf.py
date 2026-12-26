"""Strict SSRF validation for opt-in AI agent provider endpoint URLs."""

from __future__ import annotations

import ipaddress
import socket
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_CLOUD_METADATA_IPS = frozenset(
    {
        ipaddress.ip_address("169.254.169.254"),
        ipaddress.ip_address("fd00:ec2::254"),
    }
)


class SsrfValidationError(ValueError):
    """Raised when a configured AI provider endpoint URL violates SSRF policy."""


def _normalize_hostname(host: str) -> str:
    cleaned = host.strip().lower()
    if cleaned.startswith("[") and cleaned.endswith("]"):
        cleaned = cleaned[1:-1]
    return cleaned.rstrip(".")


def parse_ollama_allowlist(raw: str | Iterable[str]) -> tuple[str, ...]:
    """Parse a comma-separated string or iterable of hostnames into normalized entries."""
    items = raw.split(",") if isinstance(raw, str) else raw
    result: list[str] = []
    seen: set[str] = set()
    for item in items:
        norm = _normalize_hostname(str(item))
        if norm and norm not in seen:
            seen.add(norm)
            result.append(norm)
    return tuple(result)


def _has_control_or_whitespace(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F or ch.isspace() for ch in value)


def _unwrap_ip(
    addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address:
    if isinstance(addr, ipaddress.IPv6Address) and addr.ipv4_mapped is not None:
        return addr.ipv4_mapped
    return addr


def _check_ip_allowed(
    raw_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> None:
    addr = _unwrap_ip(raw_addr)
    if addr in _CLOUD_METADATA_IPS:
        raise SsrfValidationError(f"Endpoint IP {addr} is blocked (cloud metadata)")
    if addr.is_link_local:
        raise SsrfValidationError(f"Endpoint IP {addr} is blocked (link-local)")
    if addr.is_multicast:
        raise SsrfValidationError(f"Endpoint IP {addr} is blocked (multicast)")
    if addr.is_unspecified:
        raise SsrfValidationError(f"Endpoint IP {addr} is blocked (unspecified)")
    if addr.is_reserved:
        raise SsrfValidationError(f"Endpoint IP {addr} is blocked (reserved)")

    if not allow_private:
        if addr.is_loopback:
            raise SsrfValidationError(f"Endpoint IP {addr} is blocked (loopback)")
        if isinstance(addr, ipaddress.IPv4Address) and addr in _CGNAT_NETWORK:
            raise SsrfValidationError(f"Endpoint IP {addr} is blocked (CGNAT)")
        if addr.is_private:
            raise SsrfValidationError(f"Endpoint IP {addr} is blocked (private network)")


def _parse_literal_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    candidate = host.split("%", 1)[0]
    try:
        return ipaddress.ip_address(candidate)
    except ValueError:
        return None


def validate_provider_endpoint_url(
    url: str,
    *,
    provider_kind: str,
    allow_local_endpoint: bool = False,
    ollama_allowlist: tuple[str, ...] | set[str] | frozenset[str] = (),
    resolve_dns: bool = True,
) -> str:
    """Validate and normalize an AI provider endpoint URL against SSRF policy.

    - Requires ``https://`` by default.
    - Forbids userinfo (``user:pass@``), fragments (``#``), control chars, non-HTTP(S) schemes.
    - Blocks private, loopback, link-local, multicast, reserved, unspecified, CGNAT
      (``100.64.0.0/10``), and cloud metadata (``169.254.169.254``) on both literal IPs
      and resolved DNS answers (when ``resolve_dns=True``).
    - Permits ``http://`` and private/Docker/LAN hosts ONLY when
      ``provider_kind == "ollama"`` AND ``allow_local_endpoint is True`` AND the normalized
      hostname is explicitly in ``ollama_allowlist``. Cloud metadata and link-local
      addresses remain blocked even when allowlisted.
    """
    if not isinstance(url, str):
        raise SsrfValidationError("Endpoint URL must be a string")
    raw = url.strip()
    if not raw:
        raise SsrfValidationError("Endpoint URL cannot be empty")
    if _has_control_or_whitespace(raw):
        raise SsrfValidationError("Endpoint URL must not contain control characters or whitespace")
    if "#" in raw:
        raise SsrfValidationError("Endpoint URL must not contain fragments (#)")

    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise SsrfValidationError("Endpoint URL is malformed") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SsrfValidationError("Endpoint URL must use http:// or https://")
    if parsed.fragment:
        raise SsrfValidationError("Endpoint URL must not contain fragments (#)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SsrfValidationError("Endpoint URL must not contain userinfo credentials")

    raw_host = parsed.hostname
    if not raw_host:
        raise SsrfValidationError("Endpoint URL must specify a hostname")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SsrfValidationError("Endpoint URL contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SsrfValidationError("Endpoint URL port must be between 1 and 65535")

    norm_host = _normalize_hostname(raw_host)
    if not norm_host:
        raise SsrfValidationError("Endpoint URL must specify a valid hostname")

    norm_allowlist = {_normalize_hostname(h) for h in ollama_allowlist if _normalize_hostname(h)}
    is_allowlisted_ollama = (
        provider_kind == "ollama"
        and allow_local_endpoint is True
        and norm_host in norm_allowlist
    )

    if scheme == "http" and not is_allowlisted_ollama:
        raise SsrfValidationError(
            "Plaintext http:// endpoints are forbidden except for allowlisted local Ollama hosts"
        )

    literal_ip = _parse_literal_ip(norm_host)
    if literal_ip is not None:
        if literal_ip in _CLOUD_METADATA_IPS:
            raise SsrfValidationError(f"Endpoint IP {literal_ip} is blocked (cloud metadata)")
        _check_ip_allowed(literal_ip, allow_private=is_allowlisted_ollama)
        formatted_host = (
            f"[{literal_ip}]"
            if isinstance(literal_ip, ipaddress.IPv6Address)
            else str(literal_ip)
        )
    else:
        is_localhost = norm_host == "localhost" or norm_host.endswith(".localhost")
        if is_localhost and not is_allowlisted_ollama:
            raise SsrfValidationError("Endpoint hostname 'localhost' is blocked")
        if resolve_dns:
            lookup_port = port if port is not None else (443 if scheme == "https" else 80)
            try:
                infos = socket.getaddrinfo(norm_host, lookup_port, type=socket.SOCK_STREAM)
            except socket.gaierror as exc:
                raise SsrfValidationError(
                    f"Could not resolve endpoint hostname '{norm_host}'"
                ) from exc
            if not infos:
                raise SsrfValidationError(
                    f"Endpoint hostname '{norm_host}' resolved to no addresses"
                )
            for info in infos:
                sockaddr = info[4]
                if not sockaddr:
                    continue
                ip_text = str(sockaddr[0]).split("%", 1)[0]
                resolved_ip = _parse_literal_ip(ip_text)
                if resolved_ip is None:
                    raise SsrfValidationError(
                        f"Endpoint hostname '{norm_host}' resolved to an invalid IP"
                    )
                _check_ip_allowed(resolved_ip, allow_private=is_allowlisted_ollama)
        formatted_host = norm_host

    netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
    normalized = urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))
    return normalized

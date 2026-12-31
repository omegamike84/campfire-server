"""Strict SSRF validation for opt-in AI agent provider endpoint URLs."""

from __future__ import annotations

import ipaddress
import re
import socket
import threading
import time
from collections import OrderedDict
from collections.abc import Iterable
from urllib.parse import urlsplit, urlunsplit

_ORIG_GETADDRINFO = socket.getaddrinfo
_DNS_CACHE_TTL_SECONDS = 30.0
_DNS_CACHE_MAX_ENTRIES = 512
_DNS_CACHE_LOCK = threading.Lock()
_DNS_CACHE: OrderedDict[tuple[str, int, bool], tuple[float, tuple[str, ...]]] = OrderedDict()


def clear_ssrf_dns_cache() -> None:
    """Clear the positive SSRF-validated DNS resolution cache."""
    with _DNS_CACHE_LOCK:
        _DNS_CACHE.clear()

_CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")
_NAT64_WELL_KNOWN_NETWORK = ipaddress.ip_network("64:ff9b::/96")
_NAT64_LOCAL_USE_NETWORK = ipaddress.ip_network("64:ff9b:1::/48")
_TEREDO_NETWORK = ipaddress.ip_network("2001:0000::/32")
_OBFUSCATED_IPV4_PART_RE = re.compile(r"^(?:0[xX][0-9a-fA-F]+|0[0-7]*|[1-9][0-9]*)$")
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
    if isinstance(addr, ipaddress.IPv6Address):
        if addr.ipv4_mapped is not None:
            return addr.ipv4_mapped
        if addr.sixtofour is not None:
            return addr.sixtofour
        if addr in _NAT64_WELL_KNOWN_NETWORK:
            return ipaddress.IPv4Address(int(addr) & 0xFFFFFFFF)
        if addr.teredo is not None:
            return addr.teredo[1]
    return addr


def _check_ip_allowed(
    raw_addr: ipaddress.IPv4Address | ipaddress.IPv6Address,
    *,
    allow_private: bool,
) -> None:
    if isinstance(raw_addr, ipaddress.IPv6Address):
        if raw_addr in _NAT64_WELL_KNOWN_NETWORK:
            raise SsrfValidationError(f"Endpoint IP {raw_addr} is blocked (NAT64)")
        if raw_addr in _NAT64_LOCAL_USE_NETWORK:
            raise SsrfValidationError(f"Endpoint IP {raw_addr} is blocked (NAT64 local-use)")
        if raw_addr in _TEREDO_NETWORK:
            raise SsrfValidationError(f"Endpoint IP {raw_addr} is blocked (Teredo)")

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


def _parse_obfuscated_ipv4(host: str) -> ipaddress.IPv4Address | None:
    """Parse POSIX ``inet_aton``-style obfuscated IPv4 literals (decimal, octal, hex, short)."""
    parts = host.split(".")
    if not (1 <= len(parts) <= 4):
        return None
    if not all(_OBFUSCATED_IPV4_PART_RE.fullmatch(part) for part in parts):
        return None

    values: list[int] = []
    for part in parts:
        if part.startswith(("0x", "0X")):
            values.append(int(part, 16))
        elif len(part) > 1 and part.startswith("0"):
            values.append(int(part, 8))
        else:
            values.append(int(part, 10))

    if len(values) == 1:
        if not (0 <= values[0] <= 0xFFFFFFFF):
            return None
        packed = values[0]
    elif len(values) == 2:
        if not (0 <= values[0] <= 0xFF and 0 <= values[1] <= 0xFFFFFF):
            return None
        packed = (values[0] << 24) | values[1]
    elif len(values) == 3:
        if not (0 <= values[0] <= 0xFF and 0 <= values[1] <= 0xFF and 0 <= values[2] <= 0xFFFF):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | values[2]
    else:
        if not all(0 <= val <= 0xFF for val in values):
            return None
        packed = (values[0] << 24) | (values[1] << 16) | (values[2] << 8) | values[3]

    return ipaddress.IPv4Address(packed)


def _parse_literal_ip(
    host: str,
) -> ipaddress.IPv4Address | ipaddress.IPv6Address | None:
    if "%" in host:
        raise SsrfValidationError("Endpoint IP zone identifiers (%) are blocked")
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return _parse_obfuscated_ipv4(host)


def is_host_in_ollama_allowlist(
    endpoint_url: str | None,
    ollama_allowlist: tuple[str, ...] | set[str] | frozenset[str],
) -> bool:
    """Return ``True`` only when ``endpoint_url`` parses cleanly and its host is allowlisted."""
    if not endpoint_url or not endpoint_url.strip():
        return False
    try:
        parsed = urlsplit(endpoint_url.strip())
    except ValueError:
        return False
    if not parsed.hostname:
        return False
    norm_host = _normalize_hostname(parsed.hostname)
    norm_allowlist = {_normalize_hostname(h) for h in ollama_allowlist if _normalize_hostname(h)}
    return bool(norm_host and norm_host in norm_allowlist)


def validate_and_resolve_provider_endpoint(
    url: str,
    *,
    provider_kind: str,
    allow_local_endpoint: bool = False,
    ollama_allowlist: tuple[str, ...] | set[str] | frozenset[str] = (),
    resolve_dns: bool = True,
) -> tuple[str, tuple[str, ...]]:
    """Validate an AI provider endpoint URL once and return ``(normalized_url, resolved_ips)``.

    Callers performing outbound HTTP requests should pin their connection to ``resolved_ips``
    (while keeping the original hostname for HTTP ``Host``, TLS SNI, and cert verification)
    to eliminate DNS-rebinding TOCTOU windows.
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
    if "%" in norm_host:
        raise SsrfValidationError("Endpoint URL must not contain zone identifiers (%)")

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

    resolved_ips: list[str] = []
    literal_ip = _parse_literal_ip(norm_host)
    if literal_ip is not None:
        unwrapped = _unwrap_ip(literal_ip)
        if unwrapped in _CLOUD_METADATA_IPS:
            raise SsrfValidationError(f"Endpoint IP {unwrapped} is blocked (cloud metadata)")
        _check_ip_allowed(literal_ip, allow_private=is_allowlisted_ollama)
        formatted_host = (
            f"[{literal_ip}]"
            if isinstance(literal_ip, ipaddress.IPv6Address)
            else str(literal_ip)
        )
        resolved_ips.append(str(unwrapped))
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
            seen_ips: set[str] = set()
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
                canon = str(_unwrap_ip(resolved_ip))
                if canon not in seen_ips:
                    seen_ips.add(canon)
                    resolved_ips.append(canon)
            if not resolved_ips:
                raise SsrfValidationError(
                    f"Endpoint hostname '{norm_host}' resolved to no valid addresses"
                )
        formatted_host = norm_host

    netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
    normalized = urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))
    return normalized, tuple(resolved_ips)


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
      (including obfuscated decimal/octal/hex/short IPv4) and resolved DNS answers (when
      ``resolve_dns=True``).
    - Permits ``http://`` and private/Docker/LAN hosts ONLY when
      ``provider_kind == "ollama"`` AND ``allow_local_endpoint is True`` AND the normalized
      hostname is explicitly in ``ollama_allowlist``. Cloud metadata and link-local
      addresses remain blocked even when allowlisted.
    """
    normalized, _ = validate_and_resolve_provider_endpoint(
        url,
        provider_kind=provider_kind,
        allow_local_endpoint=allow_local_endpoint,
        ollama_allowlist=ollama_allowlist,
        resolve_dns=resolve_dns,
    )
    return normalized


def validate_and_resolve_federation_url(
    url: str,
    *,
    allowlist: tuple[str, ...] | set[str] | frozenset[str] = (),
    resolve_dns: bool = True,
) -> tuple[str, tuple[str, ...]]:
    """Validate an outbound federation peer URL and return ``(normalized_url, resolved_ips)``.

    - Requires ``https://`` by default.
    - Forbids userinfo (``user:pass@``), fragments (``#``), control chars, non-HTTP(S) schemes.
    - Blocks loopback, private, CGNAT (``100.64.0.0/10``), link-local, multicast, reserved,
      unspecified, and cloud metadata IPs on both literal (including obfuscated IPv4) and
      resolved DNS answers.
    - Permits ``http://`` and private/loopback hosts ONLY when the normalized hostname is
      explicitly in ``allowlist``. Cloud metadata and link-local remain blocked even when
      allowlisted.
    """
    if not isinstance(url, str):
        raise SsrfValidationError("Federation URL must be a string")
    raw = url.strip()
    if not raw:
        raise SsrfValidationError("Federation URL cannot be empty")
    if _has_control_or_whitespace(raw):
        raise SsrfValidationError(
            "Federation URL must not contain control characters or whitespace"
        )
    if "#" in raw:
        raise SsrfValidationError("Federation URL must not contain fragments (#)")

    try:
        parsed = urlsplit(raw)
    except ValueError as exc:
        raise SsrfValidationError("Federation URL is malformed") from exc

    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https"):
        raise SsrfValidationError("Federation URL must use https:// (or allowlisted http://)")
    if parsed.fragment:
        raise SsrfValidationError("Federation URL must not contain fragments (#)")
    if parsed.username is not None or parsed.password is not None or "@" in parsed.netloc:
        raise SsrfValidationError("Federation URL must not contain userinfo credentials")

    raw_host = parsed.hostname
    if not raw_host:
        raise SsrfValidationError("Federation URL must specify a hostname")

    try:
        port = parsed.port
    except ValueError as exc:
        raise SsrfValidationError("Federation URL contains an invalid port") from exc
    if port is not None and not (1 <= port <= 65535):
        raise SsrfValidationError("Federation URL port must be between 1 and 65535")

    norm_host = _normalize_hostname(raw_host)
    if not norm_host:
        raise SsrfValidationError("Federation URL must specify a valid hostname")
    if "%" in norm_host:
        raise SsrfValidationError("Federation URL must not contain zone identifiers (%)")

    norm_allowlist = {_normalize_hostname(h) for h in allowlist if _normalize_hostname(h)}
    is_allowlisted = norm_host in norm_allowlist

    if scheme == "http" and not is_allowlisted:
        raise SsrfValidationError(
            "Plaintext http:// federation URLs are forbidden except for allowlisted hosts"
        )

    resolved_ips: list[str] = []
    literal_ip = _parse_literal_ip(norm_host)
    if literal_ip is not None:
        unwrapped = _unwrap_ip(literal_ip)
        if unwrapped in _CLOUD_METADATA_IPS:
            raise SsrfValidationError(f"Federation IP {unwrapped} is blocked (cloud metadata)")
        _check_ip_allowed(literal_ip, allow_private=is_allowlisted)
        formatted_host = (
            f"[{literal_ip}]"
            if isinstance(literal_ip, ipaddress.IPv6Address)
            else str(literal_ip)
        )
        resolved_ips.append(str(unwrapped))
    else:
        is_localhost = norm_host == "localhost" or norm_host.endswith(".localhost")
        if is_localhost and not is_allowlisted:
            raise SsrfValidationError("Federation hostname 'localhost' is blocked")
        if resolve_dns:
            lookup_port = port if port is not None else (443 if scheme == "https" else 80)
            use_cache = socket.getaddrinfo is _ORIG_GETADDRINFO
            cache_key = (norm_host, lookup_port, is_allowlisted)
            if use_cache:
                now_mono = time.monotonic()
                with _DNS_CACHE_LOCK:
                    cached = _DNS_CACHE.get(cache_key)
                    if cached is not None:
                        exp_mono, cached_ips = cached
                        if now_mono < exp_mono:
                            _DNS_CACHE.move_to_end(cache_key)
                            resolved_ips.extend(cached_ips)
                        else:
                            _DNS_CACHE.pop(cache_key, None)
            if not resolved_ips:
                try:
                    infos = socket.getaddrinfo(norm_host, lookup_port, type=socket.SOCK_STREAM)
                except socket.gaierror as exc:
                    raise SsrfValidationError(
                        f"Could not resolve federation hostname '{norm_host}'"
                    ) from exc
                if not infos:
                    raise SsrfValidationError(
                        f"Federation hostname '{norm_host}' resolved to no addresses"
                    )
                seen_ips: set[str] = set()
                for info in infos:
                    sockaddr = info[4]
                    if not sockaddr:
                        continue
                    ip_text = str(sockaddr[0]).split("%", 1)[0]
                    resolved_ip = _parse_literal_ip(ip_text)
                    if resolved_ip is None:
                        raise SsrfValidationError(
                            f"Federation hostname '{norm_host}' resolved to an invalid IP"
                        )
                    _check_ip_allowed(resolved_ip, allow_private=is_allowlisted)
                    canon = str(_unwrap_ip(resolved_ip))
                    if canon not in seen_ips:
                        seen_ips.add(canon)
                        resolved_ips.append(canon)
                if not resolved_ips:
                    raise SsrfValidationError(
                        f"Federation hostname '{norm_host}' resolved to no valid addresses"
                    )
                if use_cache:
                    with _DNS_CACHE_LOCK:
                        while len(_DNS_CACHE) >= _DNS_CACHE_MAX_ENTRIES:
                            _DNS_CACHE.popitem(last=False)
                        _DNS_CACHE[cache_key] = (
                            time.monotonic() + _DNS_CACHE_TTL_SECONDS,
                            tuple(resolved_ips),
                        )
        formatted_host = norm_host

    netloc = f"{formatted_host}:{port}" if port is not None else formatted_host
    normalized = urlunsplit((scheme, netloc, parsed.path, parsed.query, ""))
    return normalized, tuple(resolved_ips)

"""SSRF-hardened, DNS-pinned outbound HTTP transport for server-to-server federation."""

from __future__ import annotations

import asyncio
import ssl
from collections import OrderedDict
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from typing import Any, Final, Protocol
from urllib.parse import urlsplit

import httpcore
import httpx

from campfire_server.security.ssrf import (
    SsrfValidationError,
    validate_and_resolve_federation_url,
)

FEDERATION_TIMEOUT_SECONDS: Final[float] = 10.0
FEDERATION_STREAM_TIMEOUT_SECONDS: Final[float] = 60.0
FEDERATION_MAX_RESPONSE_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MiB hard cap for JSON S2S calls
FEDERATION_MAX_STREAM_BYTES: Final[int] = 60 * 1024 * 1024  # 60 MiB cap for attachment streams
FEDERATION_MAX_POOLED_ORIGINS: Final[int] = 64


class FederationTransportError(RuntimeError):
    """Raised when an outbound S2S request fails validation, network, or size caps."""


@dataclass(frozen=True, slots=True)
class FederationHttpResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes


class FederationStreamResponse:
    """Bounded async-streaming S2S HTTP response; callers MUST invoke ``aclose()``."""

    def __init__(
        self,
        *,
        status_code: int,
        headers: dict[str, str],
        body_iter: AsyncIterator[bytes],
        close_cb: Callable[[], Awaitable[None]],
    ) -> None:
        self.status_code = status_code
        self.headers = headers
        self._body_iter = body_iter
        self._close_cb = close_cb
        self._closed = False

    def iter_bytes(self) -> AsyncIterator[bytes]:
        return self._body_iter

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._close_cb()


class FederationClientProtocol(Protocol):
    """Injectable protocol for S2S HTTP calls (enables 2-server ASGITransport tests)."""

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = FEDERATION_TIMEOUT_SECONDS,
        max_bytes: int = FEDERATION_MAX_RESPONSE_BYTES,
    ) -> FederationHttpResponse: ...


class _HttpCoreAsyncByteStream(httpx.AsyncByteStream):
    def __init__(self, stream: Any) -> None:
        self._stream = stream

    async def __aiter__(self) -> AsyncIterator[bytes]:
        async for chunk in self._stream:
            yield chunk

    async def aclose(self) -> None:
        await self._stream.aclose()


class _PinnedAsyncNetworkBackend(httpcore.AsyncNetworkBackend):
    """Connects TCP strictly to pre-validated IPs to eliminate DNS-rebinding TOCTOU."""

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._expected_host = expected_host.strip().lower().strip("[]").rstrip(".")
        self._pinned_ips = pinned_ips
        self._delegate = httpcore.AnyIOBackend()

    async def connect_tcp(
        self,
        host: str,
        port: int,
        timeout: float | None = None,
        local_address: str | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        norm_host = host.strip().lower().strip("[]").rstrip(".")
        if norm_host != self._expected_host:
            raise httpcore.ConnectError(
                f"DNS-pinning guard refused unexpected host {host!r}"
            )
        if not self._pinned_ips:
            raise httpcore.ConnectError(
                f"DNS-pinning guard has no validated IP addresses for {host!r}"
            )
        last_exc: Exception | None = None
        for ip in self._pinned_ips:
            try:
                return await self._delegate.connect_tcp(
                    ip,
                    port,
                    timeout=timeout,
                    local_address=local_address,
                    socket_options=socket_options,
                )
            except Exception as exc:
                last_exc = exc
        assert last_exc is not None
        raise last_exc

    async def connect_unix_socket(
        self,
        path: str,
        timeout: float | None = None,
        socket_options: Any | None = None,
    ) -> httpcore.AsyncNetworkStream:
        raise httpcore.ConnectError("Unix sockets are forbidden by SSRF policy")

    async def sleep(self, seconds: float) -> None:
        await self._delegate.sleep(seconds)


class _PinnedAsyncTransport(httpx.AsyncBaseTransport):
    """httpx transport pinning connections to resolved IPs while preserving Host/SNI."""

    def __init__(
        self,
        expected_host: str,
        pinned_ips: tuple[str, ...],
        *,
        ssl_context: ssl.SSLContext | None = None,
    ) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=ssl_context or httpx.create_ssl_context(verify=True),
            network_backend=_PinnedAsyncNetworkBackend(expected_host, pinned_ips),
            max_connections=8,
            max_keepalive_connections=4,
            keepalive_expiry=30.0,
            retries=0,
        )

    async def handle_async_request(self, request: httpx.Request) -> httpx.Response:
        req = httpcore.Request(
            method=request.method,
            url=httpcore.URL(
                scheme=request.url.raw_scheme,
                host=request.url.raw_host,
                port=request.url.port,
                target=request.url.raw_path,
            ),
            headers=request.headers.raw,
            content=request.stream,  # type: ignore[arg-type]
            extensions=request.extensions,
        )
        try:
            resp = await self._pool.handle_async_request(req)
        except httpcore.TimeoutException as exc:
            raise httpx.TimeoutException(str(exc), request=request) from exc
        except httpcore.NetworkError as exc:
            raise httpx.ConnectError(str(exc), request=request) from exc
        except httpcore.ProtocolError as exc:
            raise httpx.RemoteProtocolError(str(exc), request=request) from exc
        return httpx.Response(
            status_code=resp.status,
            headers=resp.headers,
            stream=_HttpCoreAsyncByteStream(resp.stream),
            extensions=resp.extensions,
        )

    async def aclose(self) -> None:
        await self._pool.aclose()


async def _read_bounded_body(resp: httpx.Response, max_bytes: int) -> bytes:
    buf = bytearray()
    async for chunk in resp.aiter_bytes():
        buf.extend(chunk)
        if len(buf) > max_bytes:
            raise FederationTransportError(
                f"Federation response exceeded {max_bytes} byte limit"
            )
    return bytes(buf)


@dataclass(slots=True)
class _PooledTransport:
    transport: _PinnedAsyncTransport
    client: httpx.AsyncClient | None = None
    in_flight: int = 0
    evicted: bool = False
    closed: bool = False

    def ensure_client(self) -> httpx.AsyncClient:
        if self.client is None:
            self.client = httpx.AsyncClient(
                transport=self.transport,
                follow_redirects=False,
                trust_env=False,
            )
        return self.client

    async def aclose_entry(self) -> None:
        if self.client is not None:
            aclose_fn = getattr(self.client, "aclose", None)
            if callable(aclose_fn):
                await aclose_fn()
                return
        await self.transport.aclose()


class HttpFederationClient:
    """Production S2S HTTP client with shared SSLContext and bounded per-origin pool cache."""

    def __init__(self, *, max_origins: int = FEDERATION_MAX_POOLED_ORIGINS) -> None:
        self._max_origins = max(1, max_origins)
        self._ssl_context: ssl.SSLContext | None = None
        self._transports: OrderedDict[
            tuple[str, int, tuple[str, ...]], _PooledTransport
        ] = OrderedDict()

    def _get_ssl_context(self) -> ssl.SSLContext:
        if self._ssl_context is None:
            self._ssl_context = httpx.create_ssl_context(verify=True)
        return self._ssl_context

    async def _get_or_create_entry(
        self,
        hostname: str,
        port: int,
        resolved_ips: tuple[str, ...],
        *,
        acquire: bool,
    ) -> _PooledTransport:
        key = (hostname.strip().lower(), port, resolved_ips)
        existing = self._transports.get(key)
        if existing is not None:
            self._transports.move_to_end(key)
            if acquire:
                existing.in_flight += 1
            return existing
        pinned = _PinnedAsyncTransport(
            hostname,
            resolved_ips,
            ssl_context=self._get_ssl_context(),
        )
        client = httpx.AsyncClient(
            transport=pinned,
            follow_redirects=False,
            trust_env=False,
        )
        entry = _PooledTransport(
            transport=pinned,
            client=client,
            in_flight=1 if acquire else 0,
        )
        # Insert the new transport before evicting LRU entries.
        self._transports[key] = entry
        evicted: list[_PooledTransport] = []
        while len(self._transports) > self._max_origins:
            _, old_entry = self._transports.popitem(last=False)
            old_entry.evicted = True
            if old_entry.in_flight == 0 and not old_entry.closed:
                old_entry.closed = True
                evicted.append(old_entry)
        for old in evicted:
            await old.aclose_entry()
        return entry

    async def _get_transport(
        self,
        hostname: str,
        port: int,
        resolved_ips: tuple[str, ...],
    ) -> _PinnedAsyncTransport:
        entry = await self._get_or_create_entry(hostname, port, resolved_ips, acquire=False)
        return entry.transport

    async def _acquire_transport(
        self,
        hostname: str,
        port: int,
        resolved_ips: tuple[str, ...],
    ) -> _PooledTransport:
        return await self._get_or_create_entry(hostname, port, resolved_ips, acquire=True)

    async def _release_transport(self, entry: _PooledTransport) -> None:
        entry.in_flight = max(0, entry.in_flight - 1)
        if entry.evicted and entry.in_flight == 0 and not entry.closed:
            entry.closed = True
            await entry.aclose_entry()

    async def aclose(self) -> None:
        entries = list(self._transports.values())
        self._transports.clear()
        for entry in entries:
            entry.evicted = True
            if entry.in_flight == 0 and not entry.closed:
                entry.closed = True
                await entry.aclose_entry()

    async def request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = FEDERATION_TIMEOUT_SECONDS,
        max_bytes: int = FEDERATION_MAX_RESPONSE_BYTES,
    ) -> FederationHttpResponse:
        try:
            normalized_url, resolved_ips = await asyncio.to_thread(
                validate_and_resolve_federation_url,
                url,
                allowlist=allowlist,
                resolve_dns=True,
            )
        except SsrfValidationError as exc:
            raise FederationTransportError(f"SSRF guard rejected URL: {exc}") from exc

        parsed = urlsplit(normalized_url)
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        entry = await self._acquire_transport(hostname, port, tuple(resolved_ips))
        bounded_timeout = min(max(float(timeout), 0.5), FEDERATION_TIMEOUT_SECONDS)
        bounded_max = min(max(int(max_bytes), 1024), FEDERATION_MAX_RESPONSE_BYTES)

        try:
            async with (
                asyncio.timeout(bounded_timeout),
                entry.ensure_client().stream(
                    method.upper(),
                    normalized_url,
                    headers=headers,
                    content=content,
                    timeout=bounded_timeout,
                ) as resp,
            ):
                body = await _read_bounded_body(resp, bounded_max)
                return FederationHttpResponse(
                    status_code=resp.status_code,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    content=body,
                )
        except TimeoutError as exc:
            raise FederationTransportError("Federation HTTP request timed out") from exc
        except httpx.HTTPError as exc:
            raise FederationTransportError(
                f"Federation HTTP request failed: {type(exc).__name__}"
            ) from exc
        finally:
            await self._release_transport(entry)

    async def stream_request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        content: bytes | None = None,
        allowlist: tuple[str, ...] = (),
        timeout: float = FEDERATION_STREAM_TIMEOUT_SECONDS,
        max_bytes: int = FEDERATION_MAX_STREAM_BYTES,
    ) -> FederationStreamResponse:
        """Issue an SSRF-hardened, DNS-pinned streaming S2S request (up to 60 MiB)."""
        try:
            normalized_url, resolved_ips = await asyncio.to_thread(
                validate_and_resolve_federation_url,
                url,
                allowlist=allowlist,
                resolve_dns=True,
            )
        except SsrfValidationError as exc:
            raise FederationTransportError(f"SSRF guard rejected URL: {exc}") from exc

        parsed = urlsplit(normalized_url)
        hostname = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        entry = await self._acquire_transport(hostname, port, tuple(resolved_ips))
        bounded_timeout = min(max(float(timeout), 0.5), FEDERATION_STREAM_TIMEOUT_SECONDS)
        bounded_max = min(max(int(max_bytes), 1024), FEDERATION_MAX_STREAM_BYTES)

        stream_ctx = entry.ensure_client().stream(
            method.upper(),
            normalized_url,
            headers=headers,
            content=content,
            timeout=bounded_timeout,
        )
        try:
            async with asyncio.timeout(bounded_timeout):
                resp = await stream_ctx.__aenter__()
        except TimeoutError as exc:
            await self._release_transport(entry)
            raise FederationTransportError("Federation streaming HTTP request timed out") from exc
        except httpx.HTTPError as exc:
            await self._release_transport(entry)
            raise FederationTransportError(
                f"Federation streaming HTTP request failed: {type(exc).__name__}"
            ) from exc
        except BaseException:
            await self._release_transport(entry)
            raise

        async def _close() -> None:
            try:
                await stream_ctx.__aexit__(None, None, None)
            finally:
                await self._release_transport(entry)

        async def _iter_bounded() -> AsyncIterator[bytes]:
            total = 0
            try:
                async with asyncio.timeout(bounded_timeout):
                    async for chunk in resp.aiter_bytes(chunk_size=64 * 1024):
                        if not chunk:
                            continue
                        total += len(chunk)
                        if total > bounded_max:
                            raise FederationTransportError(
                                f"Federation stream exceeded {bounded_max} byte limit"
                            )
                        yield chunk
            except TimeoutError as exc:
                raise FederationTransportError("Federation HTTP stream timed out") from exc
            except httpx.HTTPError as exc:
                raise FederationTransportError(
                    f"Federation HTTP stream failed: {type(exc).__name__}"
                ) from exc
            finally:
                await _close()

        return FederationStreamResponse(
            status_code=resp.status_code,
            headers={k.lower(): v for k, v in resp.headers.items()},
            body_iter=_iter_bounded(),
            close_cb=_close,
        )

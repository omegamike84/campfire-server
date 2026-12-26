"""SSRF-hardened, DNS-pinned outbound HTTP transport for server-to-server federation."""

from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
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
FEDERATION_MAX_RESPONSE_BYTES: Final[int] = 2 * 1024 * 1024  # 2 MiB hard cap


class FederationTransportError(RuntimeError):
    """Raised when an outbound S2S request fails validation, network, or size caps."""


@dataclass(frozen=True, slots=True)
class FederationHttpResponse:
    status_code: int
    headers: dict[str, str]
    content: bytes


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

    def __init__(self, expected_host: str, pinned_ips: tuple[str, ...]) -> None:
        self._pool = httpcore.AsyncConnectionPool(
            ssl_context=httpx.create_ssl_context(verify=True),
            network_backend=_PinnedAsyncNetworkBackend(expected_host, pinned_ips),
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


class HttpFederationClient:
    """Production S2S HTTP client using DNS-pinned transport with zero redirects."""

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
        transport = _PinnedAsyncTransport(hostname, resolved_ips)
        bounded_timeout = min(max(float(timeout), 0.5), FEDERATION_TIMEOUT_SECONDS)
        bounded_max = min(max(int(max_bytes), 1024), FEDERATION_MAX_RESPONSE_BYTES)

        try:
            async with (
                httpx.AsyncClient(
                    transport=transport,
                    follow_redirects=False,
                    timeout=bounded_timeout,
                ) as client,
                client.stream(
                    method.upper(),
                    normalized_url,
                    headers=headers,
                    content=content,
                ) as resp,
            ):
                body = await _read_bounded_body(resp, bounded_max)
                return FederationHttpResponse(
                    status_code=resp.status_code,
                    headers={k.lower(): v for k, v in resp.headers.items()},
                    content=body,
                )
        except httpx.HTTPError as exc:
            raise FederationTransportError(
                f"Federation HTTP request failed: {type(exc).__name__}"
            ) from exc
        finally:
            await transport.aclose()

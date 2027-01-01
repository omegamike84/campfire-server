"""Phase 20.1 Batch 2 regression tests: S2S post-sig quotas, discovery, .well-known & SSL."""

from __future__ import annotations

import asyncio
import base64
import json
import secrets
import time
from types import SimpleNamespace
from typing import Any
from unittest.mock import patch

import httpx
import pytest
from fastapi import HTTPException
from sqlalchemy import select

from campfire_server import pqc
from campfire_server.config import Settings
from campfire_server.db.models import FederatedPeer, ServerSettings
from campfire_server.federation.constellation import INTRO_TOKEN_HEADER
from campfire_server.federation.crypto import (
    S2S_FAILED_SIG_LIMIT_PER_PAIR,
    S2S_HEADER_KEY_ID,
    S2S_HEADER_NONCE,
    S2S_HEADER_ORIGIN,
    S2S_HEADER_SIGNATURE,
    S2S_HEADER_TARGET,
    S2S_HEADER_TIMESTAMP,
    S2S_NONCE_TTL_SECONDS,
    S2S_RATE_LIMIT_PER_ORIGIN,
    sign_s2s_request,
    verify_s2s_request,
)
from campfire_server.federation.service import discover_and_verify_peer, resolve_peer_base_url
from campfire_server.federation.transport import (
    FederationHttpResponse,
    FederationTransportError,
    HttpFederationClient,
)
from campfire_server.routers import ai_agents as ai_agents_router
from campfire_server.security.rate_limit import (
    SlidingWindowRateLimiter,
    acheck_rate_limit,
    is_s2s_bucket,
)
from tests.test_phase2_mfa_and_reset import _build_env


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _make_fake_request(
    app: Any,
    *,
    host: str,
    headers: dict[str, str],
    body: bytes = b"{}",
    method: str = "POST",
    path: str = "/api/v1/federation/dm/messages",
) -> Any:
    async def _stream():
        if body:
            yield body

    return SimpleNamespace(
        app=app,
        client=SimpleNamespace(host=host),
        headers={k.lower(): v for k, v in headers.items()} | headers,
        method=method,
        url=SimpleNamespace(path=path, query=""),
        stream=_stream,
    )


def _seed_peer_and_fed_settings(
    db: Any,
    *,
    domain: str,
    peer_pub: bytes,
    policy: str = "peered_only",
    allow_contact_card_dms: bool = False,
    seed_peer: bool = True,
) -> str:
    fp = pqc.sig_fingerprint_sha384(peer_pub).hex().lower()
    with db.sync_session() as s:
        cfg = s.get(ServerSettings, 1)
        if cfg is None:
            cfg = ServerSettings(
                id=1,
                community_name="Local",
                server_sig_public_key=b"\x00" * pqc.HYBRID_SIG_PUB_LEN,
                federation_enabled=True,
                dm_federation_policy=policy,
                allow_contact_card_dms=allow_contact_card_dms,
            )
            s.add(cfg)
        else:
            cfg.federation_enabled = True
            cfg.dm_federation_policy = policy
            cfg.allow_contact_card_dms = allow_contact_card_dms
        if seed_peer:
            s.add(
                FederatedPeer(
                    domain=domain,
                    base_url=f"https://{domain}",
                    community_name=domain,
                    server_sig_public_key=peer_pub,
                    fingerprint_sha384=fp,
                    status="peered",
                )
            )
        s.commit()
    return fp


async def test_hf3_spoofed_origin_flood_cannot_exhaust_peer_budget_or_evict_auth() -> None:
    assert is_s2s_bucket("federation_s2s") is True
    assert is_s2s_bucket("federation_s2s_origin") is True
    assert is_s2s_bucket("federation_s2s_discovery") is True
    assert is_s2s_bucket("auth_login") is False

    db, settings, app = _build_env()
    try:
        app.state.rate_limiter = SlidingWindowRateLimiter(max_keys=64)
        peer_kp = pqc.sig_keygen()
        peer_domain = "friend.example"
        fp = _seed_peer_and_fed_settings(db, domain=peer_domain, peer_pub=peer_kp.public_key)

        # Record auth_login & auth_mfa_verify lockouts and ensure heavy S2S churn cannot evict them.
        auth_req = SimpleNamespace(app=app, client=SimpleNamespace(host="198.51.100.10"))
        await acheck_rate_limit(auth_req, "auth_login", limit=1, window_seconds=300, extra_key="u1")  # type: ignore[arg-type]
        await acheck_rate_limit(
            auth_req, "auth_mfa_verify", limit=1, window_seconds=300, extra_key="u1"
        )  # type: ignore[arg-type]

        # Flood S2S limiter with spoofed origins across many IPs (below bad-sig cap per IP).
        bad_sig = _b64(b"\x01" * pqc.HYBRID_SIG_LEN)
        for i in range(S2S_RATE_LIMIT_PER_ORIGIN + 20):
            spoof_headers = {
                S2S_HEADER_ORIGIN: peer_domain,
                S2S_HEADER_TARGET: settings.home_domain,
                S2S_HEADER_TIMESTAMP: str(int(time.time())),
                S2S_HEADER_NONCE: secrets.token_hex(12),
                S2S_HEADER_KEY_ID: fp,
                S2S_HEADER_SIGNATURE: bad_sig,
            }
            req = _make_fake_request(app, host=f"203.0.113.{i % 200}", headers=spoof_headers)
            async with db.session_factory() as session:
                with pytest.raises(HTTPException) as exc:
                    await verify_s2s_request(req, session)
                assert exc.value.status_code == 401

        # Legitimate signed request from friend.example MUST still succeed
        # (global origin quota was untouched by spoofed headers).
        body = b'{"ok":true}'
        valid_headers = await sign_s2s_request(
            server_sig_priv=peer_kp.private_key,
            server_sig_fp_hex=fp,
            method="POST",
            path_with_query="/api/v1/federation/dm/messages",
            origin_domain=peer_domain,
            target_domain=settings.home_domain,
            raw_body=body,
        )
        good_req = _make_fake_request(app, host="192.0.2.50", headers=valid_headers, body=body)
        async with db.session_factory() as session:
            verified = await verify_s2s_request(good_req, session)
        assert verified.origin_domain == peer_domain

        # Repeated bad signatures from a single IP MUST trip federation_s2s_bad_sig (429).
        attacker_ip = "198.51.100.77"
        for _ in range(S2S_FAILED_SIG_LIMIT_PER_PAIR):
            bad_headers = {
                S2S_HEADER_ORIGIN: peer_domain,
                S2S_HEADER_TARGET: settings.home_domain,
                S2S_HEADER_TIMESTAMP: str(int(time.time())),
                S2S_HEADER_NONCE: secrets.token_hex(12),
                S2S_HEADER_KEY_ID: fp,
                S2S_HEADER_SIGNATURE: bad_sig,
            }
            req_bad = _make_fake_request(app, host=attacker_ip, headers=bad_headers)
            async with db.session_factory() as session:
                with pytest.raises(HTTPException) as exc_bad:
                    await verify_s2s_request(req_bad, session)
                assert exc_bad.value.status_code == 401
        req_throttled = _make_fake_request(
            app,
            host=attacker_ip,
            headers={
                S2S_HEADER_ORIGIN: peer_domain,
                S2S_HEADER_TARGET: settings.home_domain,
                S2S_HEADER_TIMESTAMP: str(int(time.time())),
                S2S_HEADER_NONCE: secrets.token_hex(12),
                S2S_HEADER_KEY_ID: fp,
                S2S_HEADER_SIGNATURE: bad_sig,
            },
        )
        async with db.session_factory() as session:
            with pytest.raises(HTTPException) as exc_429:
                await verify_s2s_request(req_throttled, session)
            assert exc_429.value.status_code == 429

        # Auth & MFA lockouts MUST remain intact despite S2S churn.
        with pytest.raises(HTTPException) as exc_login:
            await acheck_rate_limit(
                auth_req, "auth_login", limit=1, window_seconds=300, extra_key="u1"
            )  # type: ignore[arg-type]
        assert exc_login.value.status_code == 429
        with pytest.raises(HTTPException) as exc_mfa:
            await acheck_rate_limit(
                auth_req, "auth_mfa_verify", limit=1, window_seconds=300, extra_key="u1"
            )  # type: ignore[arg-type]
        assert exc_mfa.value.status_code == 429
    finally:
        db.dispose()


async def test_hf4_invalid_intro_token_zero_outbound_and_singleflight_and_timeout() -> None:
    db, settings, app = _build_env()
    try:
        unpeered_kp = pqc.sig_keygen()
        unpeered_fp = pqc.sig_fingerprint_sha384(unpeered_kp.public_key).hex().lower()
        _seed_peer_and_fed_settings(
            db,
            domain="stranger.example",
            peer_pub=unpeered_kp.public_key,
            policy="peered_only",
            allow_contact_card_dms=True,
            seed_peer=False,
        )

        outbound_calls: list[str] = []

        class _CountingClient:
            async def request(
                self, method: str, url: str, **_kwargs: Any
            ) -> FederationHttpResponse:
                outbound_calls.append(f"{method} {url}")
                await asyncio.sleep(0.05)
                if url.endswith("/.well-known/campfire-server"):
                    return FederationHttpResponse(status_code=404, headers={}, content=b"")
                payload = {
                    "home_domain": "stranger.example",
                    "federation_enabled": True,
                    "pqc_suite_version": pqc.PQC_SUITE_VERSION,
                    "server_sig_public_key": _b64(unpeered_kp.public_key),
                    "server_sig_fingerprint_sha384": unpeered_fp,
                    "community_name": "Stranger",
                }
                return FederationHttpResponse(
                    status_code=200,
                    headers={"content-type": "application/json"},
                    content=json.dumps(payload).encode("utf-8"),
                )

        app.state.federation_client = _CountingClient()

        # 1. Bogus intro_token (header and body) triggers ZERO outbound discovery calls.
        for use_header in (True, False):
            body = b'{"intro_token":"forged-token-12345"}' if not use_header else b"{}"
            hdrs = await sign_s2s_request(
                server_sig_priv=unpeered_kp.private_key,
                server_sig_fp_hex=unpeered_fp,
                method="POST",
                path_with_query="/api/v1/federation/dm/messages",
                origin_domain="stranger.example",
                target_domain=settings.home_domain,
                raw_body=body,
            )
            if use_header:
                hdrs[INTRO_TOKEN_HEADER] = "forged-header-token-12345"
            req = _make_fake_request(app, host="198.51.100.20", headers=hdrs, body=body)
            async with db.session_factory() as session:
                with pytest.raises(HTTPException) as exc:
                    await verify_s2s_request(req, session, allow_contact_card_intro=True)
                assert exc.value.status_code == 403
        assert outbound_calls == []

        # 2. 10 concurrent discover_and_verify_peer calls trigger only 1 outbound fetch pair.
        results = await asyncio.gather(
            *[
                discover_and_verify_peer(app.state, domain="stranger.example", use_cache=True)
                for _ in range(10)
            ]
        )
        assert len(results) == 10
        assert len(outbound_calls) == 2

        # 3. HttpFederationClient enforces trust_env=False and whole-request timeout.
        captured_trust_env: list[bool] = []
        real_async_client = httpx.AsyncClient

        class _SlowStream:
            status_code = 200
            headers: dict[str, str] = {}

            async def __aenter__(self) -> _SlowStream:
                return self

            async def __aexit__(self, *_args: Any) -> None:
                return None

            async def aiter_bytes(self):
                for _ in range(20):
                    await asyncio.sleep(0.15)
                    yield b"x"

        class _SpyAsyncClient:
            def __init__(self, *args: Any, **kwargs: Any) -> None:
                captured_trust_env.append(bool(kwargs.get("trust_env", True)))

            def stream(self, *_args: Any, **_kwargs: Any) -> _SlowStream:
                return _SlowStream()

        http_client = HttpFederationClient()
        try:
            with (
                patch(
                    "campfire_server.federation.transport.validate_and_resolve_federation_url",
                    return_value=("https://slow.example/api/v1/info", ("93.184.216.34",)),
                ),
                patch(
                    "campfire_server.federation.transport.httpx.AsyncClient",
                    side_effect=_SpyAsyncClient,
                ),
                pytest.raises(FederationTransportError, match="timed out"),
            ):
                await http_client.request(
                    "GET", "https://slow.example/api/v1/info", timeout=0.5
                )
            assert captured_trust_env == [False]
        finally:
            await http_client.aclose()
            assert real_async_client is not None
    finally:
        db.dispose()


async def test_hf7_resolve_peer_base_url_uses_well_known_without_nexus_fallback() -> None:
    assert S2S_NONCE_TTL_SECONDS == 660

    db, _settings, app = _build_env()
    try:
        origin_kp = pqc.sig_keygen()
        origin_fp = pqc.sig_fingerprint_sha384(origin_kp.public_key).hex().lower()
        delegated_url = "https://api.delegated.example"
        wk_unsigned = {
            "domain": "delegated.example",
            "api_base_url": delegated_url,
            "server_sig_fingerprint_sha384": origin_fp,
            "federation_enabled": True,
        }
        wk_sig = pqc.sig_sign(
            origin_kp.private_key,
            pqc.canonical_json_compact(wk_unsigned).encode("utf-8"),
            domain_prefix=pqc.WELL_KNOWN_SIG_DOMAIN,
        )
        wk_doc = {**wk_unsigned, "signature": _b64(wk_sig)}
        info_doc = {
            "home_domain": "delegated.example",
            "federation_enabled": True,
            "pqc_suite_version": pqc.PQC_SUITE_VERSION,
            "server_sig_public_key": _b64(origin_kp.public_key),
            "server_sig_fingerprint_sha384": origin_fp,
            "community_name": "Delegated",
        }

        class _WellKnownClient:
            async def request(
                self, _method: str, url: str, **_kwargs: Any
            ) -> FederationHttpResponse:
                if url == "https://delegated.example/.well-known/campfire-server":
                    return FederationHttpResponse(
                        status_code=200,
                        headers={"content-type": "application/json"},
                        content=json.dumps(wk_doc).encode("utf-8"),
                    )
                if url == f"{delegated_url}/api/v1/info":
                    return FederationHttpResponse(
                        status_code=200,
                        headers={"content-type": "application/json"},
                        content=json.dumps(info_doc).encode("utf-8"),
                    )
                raise AssertionError(f"Unexpected outbound URL: {url}")

        app.state.federation_client = _WellKnownClient()
        cfg: Settings = app.state.settings
        with patch(
            "campfire_server.federation.constellation.resolve_domain_via_constellations",
            side_effect=AssertionError("Nexus fallback must NOT run when .well-known succeeds"),
        ):
            async with db.session_factory() as session:
                resolved = await resolve_peer_base_url(
                    session, cfg, "delegated.example", app_state=app.state
                )
        assert resolved == delegated_url
    finally:
        db.dispose()


async def test_hf9_ai_agents_reuses_shared_ssl_context() -> None:
    t1 = ai_agents_router._PinnedAsyncTransport("api.example.com", ("93.184.216.34",))
    t2 = ai_agents_router._PinnedAsyncTransport("other.example.com", ("93.184.216.34",))
    try:
        assert t1._pool._ssl_context is t2._pool._ssl_context
        assert t1._pool._ssl_context is ai_agents_router._get_shared_ssl_context()
    finally:
        await t1.aclose()
        await t2.aclose()
        # Sanity reference so unused import warning cannot fire if ruff checks models.
        assert select(ServerSettings) is not None

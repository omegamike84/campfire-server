"""Phase 20 R2 tests: 1-RTT constellation_nexus_ids voucher negotiation & locator attestation."""

from __future__ import annotations

import asyncio
import base64
from datetime import UTC, datetime, timedelta
from pathlib import Path
from uuid import uuid4

from campfire_server.db.models import FederationConstellation
from campfire_server.federation.constellation import (
    VOUCHER_V2_PREFIX,
    decode_constellation_voucher_header,
    get_advertised_constellation_nexus_ids,
    get_outbound_constellation_voucher_header,
)
from campfire_server.pqc import (
    CONSTELLATION_VOUCHER_SIG_DOMAIN,
    canonical_json_compact,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    sign_locator_attestation,
)
from tests.test_phase8_federation import _SqliteTestDb


def _make_voucher(
    priv: bytes, pub: bytes, url: str, domain: str, server_fp: str
) -> tuple[str, dict]:
    nid = sig_fingerprint_sha384(pub).hex().lower()
    now = int(datetime.now(UTC).timestamp())
    voucher = {
        "v": 1,
        "issuer_nexus_id": nid,
        "issuer_nexus_url": url,
        "domain": domain,
        "community_id": None,
        "api_base_url": f"https://{domain}",
        "server_sig_fingerprint_sha384": server_fp,
        "issued_at": now,
        "expires_at": now + 3600,
    }
    raw = canonical_json_compact(voucher).encode("utf-8")
    sig = sig_sign(priv, raw, domain_prefix=CONSTELLATION_VOUCHER_SIG_DOMAIN)
    return nid, {"voucher": voucher, "signature": base64.b64encode(sig).decode("ascii")}


def test_r2_one_rtt_voucher_negotiation_and_locator_attestation(tmp_path: Path) -> None:
    db = _SqliteTestDb(tmp_path / "r2.sqlite")
    h1_kp = sig_keygen()
    h2_kp = sig_keygen()
    srv_kp = sig_keygen()
    srv_fp = sig_fingerprint_sha384(srv_kp.public_key).hex().lower()

    h1_id, h1_voucher = _make_voucher(
        h1_kp.private_key, h1_kp.public_key, "https://n1.example", "a.example", srv_fp
    )
    h2_id, h2_voucher = _make_voucher(
        h2_kp.private_key, h2_kp.public_key, "https://n2.example", "a.example", srv_fp
    )
    exp = datetime.now(UTC) + timedelta(hours=1)
    t0 = datetime.now(UTC) - timedelta(seconds=10)

    async def _run() -> None:
        async with db.session_factory() as s:
            s.add(
                FederationConstellation(
                    id=uuid4(),
                    nexus_url="https://n1.example",
                    nexus_id=h1_id,
                    pinned_nexus_sig_pub=h1_kp.public_key,
                    endorsed_mesh_peers_json=[],
                    enable_constellation_dms=True,
                    cached_voucher_json=h1_voucher,
                    voucher_expires_at=exp,
                    created_at=t0,
                )
            )
            s.add(
                FederationConstellation(
                    id=uuid4(),
                    nexus_url="https://n2.example",
                    nexus_id=h2_id,
                    pinned_nexus_sig_pub=h2_kp.public_key,
                    endorsed_mesh_peers_json=[],
                    enable_constellation_dms=True,
                    cached_voucher_json=h2_voucher,
                    voucher_expires_at=exp,
                    created_at=t0 + timedelta(seconds=5),
                )
            )
            await s.commit()

            adv = await get_advertised_constellation_nexus_ids(s)
            assert sorted([h1_id, h2_id]) == adv

            # Without preference -> oldest hub (h1), compact cfv2 wire format (< 4900 B).
            default_hdr = await get_outbound_constellation_voucher_header(s)
            assert default_hdr is not None
            assert default_hdr.startswith(VOUCHER_V2_PREFIX)
            assert len(default_hdr) < 4900
            assert (
                decode_constellation_voucher_header(default_hdr)["voucher"]["issuer_nexus_id"]
                == h1_id
            )

            # With preference {h2_id} -> selects h2 in 1 RTT.
            pref_hdr = await get_outbound_constellation_voucher_header(
                s, preferred_nexus_ids={h2_id}
            )
            assert pref_hdr is not None
            assert pref_hdr.startswith(VOUCHER_V2_PREFIX)
            assert len(pref_hdr) < 4900
            assert (
                decode_constellation_voucher_header(pref_hdr)["voucher"]["issuer_nexus_id"]
                == h2_id
            )

    asyncio.run(_run())

    now_i = int(datetime.now(UTC).timestamp())
    att = sign_locator_attestation(
        server_priv=srv_kp.private_key,
        server_sig_pub=srv_kp.public_key,
        domain="a.example",
        community_id=None,
        api_base_url="https://a.example",
        issued_at=now_i,
        expires_at=now_i + 3600,
    )
    assert att["attestation"]["server_sig_fingerprint_sha384"] == srv_fp
    assert len(base64.b64decode(att["signature"])) == 3373

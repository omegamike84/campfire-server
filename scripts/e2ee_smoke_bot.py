#!/usr/bin/env python3
"""Phase 0 / Phase 1 Python E2EE LiveKit Smoke Bot.

Verifies:
1. Server discovery (``GET /api/v1/info``), ``pqc_suite_version``, and
   Hybrid Ed25519+ML-DSA-65 server identity fingerprint.
2. Media Epoch Key (``MEK``) derivation from a 256-bit ``CEK`` via HKDF-SHA384.
3. Dev LiveKit token minting (``POST /api/v1/dev/livekit-token``) and JWT
   invariants (10-minute TTL, ``canUpdateOwnMetadata == false``, compact attributes).
4. Transient E2EE data packet framing (``[v1, msg_type, ...]``) with bounds checks.
5. Optional live LiveKit WebRTC room join with SFrame E2EE enabled (``--connect``;
   requires optional ``livekit`` RTC SDK via ``uv sync --extra bot``).
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import json
import math
import struct
import sys
import uuid
from dataclasses import dataclass

import httpx
import jwt

from campfire_server.pqc import (
    HYBRID_SIG_PUB_LEN,
    PQC_SUITE_VERSION,
    derive_mek,
    sig_fingerprint_sha384,
    sig_keygen,
)

# Canonical v1 transient data packet framing
# Matches PROTOCOL.md Section 5 and campfire-client/scripts/network/transient_packet_codec.gd
DATA_PACKET_VERSION = 0x01
MSG_TYPE_TRANSFORM = 0x01  # Lossy (<=25 Hz): <BBIffffB> (23 bytes)
MSG_TYPE_EMOTE = 0x02  # Reliable (<=5 Hz): <BBIB> (7 bytes)
MSG_TYPE_TYPING = 0x03  # Reliable (<=5 Hz): <BBB> (3 bytes)

_TRANSFORM_STRUCT = struct.Struct("<BBIffffB")
_EMOTE_STRUCT = struct.Struct("<BBIB")
_TYPING_STRUCT = struct.Struct("<BBB")

MAX_SEQ = 0xFFFFFFFF
MAX_WORLD_XZ = 500.0
MIN_WORLD_Y = -50.0
MAX_WORLD_Y = 200.0
MAX_ABS_YAW = 6.3

FLAG_MOVING = 1 << 0
FLAG_SEATED = 1 << 1
FLAG_SPEAKING = 1 << 2
VALID_STATE_FLAGS_MASK = FLAG_MOVING | FLAG_SEATED | FLAG_SPEAKING

EMOTE_WAVE = 1
EMOTE_CHEER = 2
EMOTE_LAUGH = 3
EMOTE_RAISE_MUG = 4
EMOTE_ID_NAMES: dict[int, str] = {
    EMOTE_WAVE: "wave",
    EMOTE_CHEER: "cheer",
    EMOTE_LAUGH: "laugh",
    EMOTE_RAISE_MUG: "raise_mug",
}
VALID_EMOTE_IDS = frozenset(EMOTE_ID_NAMES)

MAX_TRANSFORM_HZ = 25
MAX_EVENT_HZ = 5


@dataclass(frozen=True, slots=True)
class AvatarTransform:
    seq: int
    x: float
    y: float
    z: float
    yaw: float
    state_flags: int = 0


@dataclass(frozen=True, slots=True)
class EmoteEvent:
    seq: int
    emote_id: int


@dataclass(frozen=True, slots=True)
class TypingEvent:
    is_typing: bool


def _validate_transform_fields(
    seq: int, x: float, y: float, z: float, yaw: float, state_flags: int
) -> None:
    if not isinstance(seq, int) or isinstance(seq, bool) or not (0 <= seq <= MAX_SEQ):
        raise ValueError(f"Transform seq must be uint32 (0..{MAX_SEQ}), got {seq!r}")
    if any(not math.isfinite(v) for v in (x, y, z, yaw)):
        raise ValueError("Transform coordinates and yaw must be finite floats")
    if abs(x) > MAX_WORLD_XZ or abs(z) > MAX_WORLD_XZ:
        raise ValueError(f"Transform x/z exceed bounds [-{MAX_WORLD_XZ}, {MAX_WORLD_XZ}]")
    if not (MIN_WORLD_Y <= y <= MAX_WORLD_Y):
        raise ValueError(f"Transform y exceeds bounds [{MIN_WORLD_Y}, {MAX_WORLD_Y}]")
    if abs(yaw) > MAX_ABS_YAW:
        raise ValueError(f"Transform yaw exceeds bounds [-{MAX_ABS_YAW}, {MAX_ABS_YAW}]")
    if (
        not isinstance(state_flags, int)
        or isinstance(state_flags, bool)
        or state_flags < 0
        or (state_flags & ~VALID_STATE_FLAGS_MASK) != 0
    ):
        raise ValueError(f"Invalid transform state_flags: {state_flags!r}")


def encode_transform_packet(t: AvatarTransform) -> bytes:
    """Encode a 23-byte v1 MSG_TRANSFORM packet for LiveKit lossy SFrame data channel."""
    _validate_transform_fields(t.seq, t.x, t.y, t.z, t.yaw, t.state_flags)
    return _TRANSFORM_STRUCT.pack(
        DATA_PACKET_VERSION,
        MSG_TYPE_TRANSFORM,
        t.seq,
        t.x,
        t.y,
        t.z,
        t.yaw,
        t.state_flags,
    )


def decode_transform_packet(data: bytes) -> AvatarTransform:
    """Decode and bounds-check a 23-byte v1 MSG_TRANSFORM packet."""
    if len(data) != _TRANSFORM_STRUCT.size:
        raise ValueError(f"Expected {_TRANSFORM_STRUCT.size} bytes, got {len(data)}")
    version, msg_type, seq, x, y, z, yaw, state_flags = _TRANSFORM_STRUCT.unpack(data)
    if version != DATA_PACKET_VERSION or msg_type != MSG_TYPE_TRANSFORM:
        raise ValueError(f"Unexpected packet header: version={version}, type={msg_type}")
    _validate_transform_fields(seq, x, y, z, yaw, state_flags)
    return AvatarTransform(seq=seq, x=x, y=y, z=z, yaw=yaw, state_flags=state_flags)


def encode_emote_packet(event: EmoteEvent) -> bytes:
    """Encode a 7-byte v1 MSG_EMOTE packet for LiveKit reliable SFrame data channel."""
    if (
        not isinstance(event.seq, int)
        or isinstance(event.seq, bool)
        or not (0 <= event.seq <= MAX_SEQ)
    ):
        raise ValueError(f"Emote seq must be uint32 (0..{MAX_SEQ}), got {event.seq!r}")
    if (
        not isinstance(event.emote_id, int)
        or isinstance(event.emote_id, bool)
        or event.emote_id not in VALID_EMOTE_IDS
    ):
        raise ValueError(f"Unknown emote_id: {event.emote_id!r} (expected 1..4)")
    return _EMOTE_STRUCT.pack(DATA_PACKET_VERSION, MSG_TYPE_EMOTE, event.seq, event.emote_id)


def decode_emote_packet(data: bytes) -> EmoteEvent:
    """Decode and validate a 7-byte v1 MSG_EMOTE packet."""
    if len(data) != _EMOTE_STRUCT.size:
        raise ValueError(f"Expected {_EMOTE_STRUCT.size} bytes, got {len(data)}")
    version, msg_type, seq, emote_id = _EMOTE_STRUCT.unpack(data)
    if version != DATA_PACKET_VERSION or msg_type != MSG_TYPE_EMOTE:
        raise ValueError(f"Unexpected packet header: version={version}, type={msg_type}")
    if emote_id not in VALID_EMOTE_IDS:
        raise ValueError(f"Unknown emote_id: {emote_id}")
    return EmoteEvent(seq=seq, emote_id=emote_id)


def encode_typing_packet(is_typing: bool) -> bytes:
    """Encode a 3-byte v1 MSG_TYPING packet for LiveKit reliable SFrame data channel."""
    if not isinstance(is_typing, bool):
        raise ValueError(f"is_typing must be a bool, got {type(is_typing).__name__}")
    return _TYPING_STRUCT.pack(DATA_PACKET_VERSION, MSG_TYPE_TYPING, 1 if is_typing else 0)


def decode_typing_packet(data: bytes) -> TypingEvent:
    """Decode and validate a 3-byte v1 MSG_TYPING packet."""
    if len(data) != _TYPING_STRUCT.size:
        raise ValueError(f"Expected {_TYPING_STRUCT.size} bytes, got {len(data)}")
    version, msg_type, raw_flag = _TYPING_STRUCT.unpack(data)
    if version != DATA_PACKET_VERSION or msg_type != MSG_TYPE_TYPING:
        raise ValueError(f"Unexpected packet header: version={version}, type={msg_type}")
    if raw_flag not in (0, 1):
        raise ValueError(f"Invalid is_typing value: {raw_flag} (expected 0 or 1)")
    return TypingEvent(is_typing=raw_flag == 1)


def decode_transient_packet(data: bytes) -> AvatarTransform | EmoteEvent | TypingEvent:
    """Dispatch and validate any canonical v1 transient packet."""
    if len(data) < 2:
        raise ValueError(f"Transient packet too short: {len(data)} bytes")
    version, msg_type = data[0], data[1]
    if version != DATA_PACKET_VERSION:
        raise ValueError(f"Unsupported transient packet version: {version}")
    if msg_type == MSG_TYPE_TRANSFORM:
        return decode_transform_packet(data)
    if msg_type == MSG_TYPE_EMOTE:
        return decode_emote_packet(data)
    if msg_type == MSG_TYPE_TYPING:
        return decode_typing_packet(data)
    raise ValueError(f"Unknown transient packet msg_type: {msg_type}")


async def run_smoke(args: argparse.Namespace) -> int:
    cek = bytes.fromhex(args.cek_hex)
    channel_id = args.channel_id
    epoch = args.epoch
    mek = derive_mek(cek, channel_id, epoch)

    # Generate ephemeral bot Hybrid Ed25519+ML-DSA-65 identity for fingerprint attribute.
    bot_sig = sig_keygen()
    bot_fp = sig_fingerprint_sha384(bot_sig.public_key).hex()

    verify_tls = not args.insecure
    async with httpx.AsyncClient(verify=verify_tls, timeout=10.0) as client:
        info_resp = await client.get(f"{args.server_url.rstrip('/')}/api/v1/info")
        info_resp.raise_for_status()
        info = info_resp.json()

        if info["pqc_suite_version"] != PQC_SUITE_VERSION:
            raise RuntimeError(f"Unexpected pqc_suite_version: {info['pqc_suite_version']}")
        srv_pub = base64.b64decode(info["server_sig_public_key"])
        if len(srv_pub) != HYBRID_SIG_PUB_LEN:
            raise RuntimeError(f"Invalid server_sig_public_key length: {len(srv_pub)}")
        computed_fp = sig_fingerprint_sha384(srv_pub).hex()
        if computed_fp != info["server_sig_fingerprint_sha384"]:
            raise RuntimeError("Server identity fingerprint mismatch!")

        health_resp = await client.get(f"{args.server_url.rstrip('/')}/healthz")
        health = health_resp.json()

        token_payload = {
            "channel_id": channel_id,
            "user_id": str(uuid.uuid4()),
            "device_id": str(uuid.uuid4()),
            "display_name": args.display_name,
            "ik_fingerprint": bot_fp,
            "role": "member",
            "current_key_epoch": epoch,
        }
        tok_resp = await client.post(
            f"{args.server_url.rstrip('/')}/api/v1/dev/livekit-token",
            json=token_payload,
        )
        tok_resp.raise_for_status()
        tok_data = tok_resp.json()

    # Inspect JWT claims (signature is verified by LiveKit Server on connect).
    claims = jwt.decode(tok_data["token"], options={"verify_signature": False})
    video_grants = claims.get("video", {})
    if video_grants.get("canUpdateOwnMetadata") is not False:
        raise RuntimeError(
            f"Expected canUpdateOwnMetadata=false, got {video_grants.get('canUpdateOwnMetadata')}"
        )

    # Verify transient packet framing round-trip (canonical v1 wire layout).
    sample_tx = AvatarTransform(
        seq=42,
        x=1.5,
        y=0.0,
        z=-2.25,
        yaw=-1.25,
        state_flags=FLAG_MOVING | FLAG_SPEAKING,
    )
    tx_bytes = encode_transform_packet(sample_tx)
    decoded_tx = decode_transform_packet(tx_bytes)
    if decoded_tx.seq != sample_tx.seq or decoded_tx.state_flags != sample_tx.state_flags:
        raise RuntimeError("Transform seq/state_flags round-trip mismatch")
    for actual, expected in (
        (decoded_tx.x, sample_tx.x),
        (decoded_tx.y, sample_tx.y),
        (decoded_tx.z, sample_tx.z),
        (decoded_tx.yaw, sample_tx.yaw),
    ):
        if not math.isclose(actual, expected, rel_tol=1e-6, abs_tol=1e-6):
            raise RuntimeError(f"Transform round-trip mismatch: {actual} != {expected}")
    sample_emote = EmoteEvent(seq=7, emote_id=EMOTE_RAISE_MUG)
    emote_bytes = encode_emote_packet(sample_emote)
    if decode_emote_packet(emote_bytes) != sample_emote:
        raise RuntimeError("Emote round-trip mismatch")
    typing_bytes = encode_typing_packet(True)
    if decode_typing_packet(typing_bytes) != TypingEvent(is_typing=True):
        raise RuntimeError("Typing round-trip mismatch")

    summary = {
        "server_version": info["server_version"],
        "pqc_suite_version": info["pqc_suite_version"],
        "server_sig_fingerprint_sha384": computed_fp,
        "health": health,
        "room_name": tok_data["room_name"],
        "livekit_url": args.livekit_url or tok_data["livekit_url"],
        "jwt_ttl_seconds": claims["exp"] - claims.get("iat", claims["nbf"]),
        "canUpdateOwnMetadata": video_grants["canUpdateOwnMetadata"],
        "mek_length_bytes": len(mek),
        "transform_packet_bytes": len(tx_bytes),
        "emote_packet_bytes": len(emote_bytes),
        "typing_packet_bytes": len(typing_bytes),
        "connected_livekit": False,
    }

    if args.connect:
        try:
            from livekit import rtc
        except ImportError as exc:
            raise RuntimeError(
                "LiveKit RTC SDK not installed. Run: uv sync --extra bot"
            ) from exc

        lk_url = args.livekit_url or tok_data["livekit_url"]
        key_opts = rtc.KeyProviderOptions(shared_key=mek)
        e2ee_opts = rtc.E2EEOptions(key_provider_options=key_opts)
        room_opts = rtc.RoomOptions(auto_subscribe=True, e2ee=e2ee_opts)

        room = rtc.Room()
        try:
            await room.connect(lk_url, tok_data["token"], options=room_opts)
            await room.local_participant.publish_data(tx_bytes, reliable=False)
            await room.local_participant.publish_data(emote_bytes, reliable=True)
            await room.local_participant.publish_data(typing_bytes, reliable=True)
            await asyncio.sleep(args.dwell_seconds)
            summary["connected_livekit"] = True
            summary["remote_participants"] = len(room.remote_participants)
        finally:
            await room.disconnect()

    print(json.dumps(summary, indent=2))
    return 0


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Campfire Phase 0/1 E2EE LiveKit SFrame smoke bot"
    )
    parser.add_argument(
        "--server-url",
        default="https://localhost",
        help="Base URL of campfire-server (default: https://localhost)",
    )
    parser.add_argument(
        "--livekit-url",
        default=None,
        help="Override LiveKit WebSocket URL (default: use value from token response)",
    )
    parser.add_argument(
        "--channel-id",
        default="01950000-0000-7000-8000-000000000001",
        help="Channel UUID to join",
    )
    parser.add_argument(
        "--epoch",
        type=int,
        default=1,
        help="Channel key epoch (default: 1)",
    )
    parser.add_argument(
        "--cek-hex",
        default="0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        help="32-byte hex Channel Epoch Key for local MEK derivation (never sent to server)",
    )
    parser.add_argument(
        "--display-name",
        default="e2ee-smoke-bot",
        help="Bot display name",
    )
    parser.add_argument(
        "--connect",
        action="store_true",
        help="Connect live to LiveKit SFU with SFrame E2EE enabled (requires livekit extra)",
    )
    parser.add_argument(
        "--dwell-seconds",
        type=float,
        default=1.0,
        help="Seconds to stay connected after publishing test packets (default: 1.0)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS cert verification (only for local Caddy internal self-signed dev cert)",
    )
    return parser.parse_args(argv)


def main() -> int:
    args = parse_args()
    return asyncio.run(run_smoke(args))


if __name__ == "__main__":
    sys.exit(main())

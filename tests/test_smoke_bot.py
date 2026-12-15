"""Tests for Phase 0 transient data packet framing in scripts/e2ee_smoke_bot.py."""

from __future__ import annotations

import importlib.util
import math
import sys
from pathlib import Path

import pytest

_BOT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "e2ee_smoke_bot.py"
_SPEC = importlib.util.spec_from_file_location("e2ee_smoke_bot", _BOT_PATH)
assert _SPEC and _SPEC.loader
_BOT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _BOT
_SPEC.loader.exec_module(_BOT)


def test_canonical_v1_hex_vectors() -> None:
    """Verify byte-for-byte parity with PROTOCOL.md §5.4 and transient_packet_codec.gd."""
    tx = _BOT.AvatarTransform(
        seq=42,
        x=1.5,
        y=0.0,
        z=-2.25,
        yaw=-1.25,
        state_flags=_BOT.FLAG_MOVING | _BOT.FLAG_SPEAKING,
    )
    tx_hex = "01012a0000000000c03f00000000000010c00000a0bf05"
    tx_raw = _BOT.encode_transform_packet(tx)
    assert len(tx_raw) == 23
    assert tx_raw.hex() == tx_hex
    assert _BOT.decode_transient_packet(bytes.fromhex(tx_hex)) == tx

    emote = _BOT.EmoteEvent(seq=7, emote_id=_BOT.EMOTE_RAISE_MUG)
    emote_hex = "01020700000004"
    emote_raw = _BOT.encode_emote_packet(emote)
    assert len(emote_raw) == 7
    assert emote_raw.hex() == emote_hex
    assert _BOT.decode_transient_packet(bytes.fromhex(emote_hex)) == emote

    typing_true_raw = _BOT.encode_typing_packet(True)
    assert len(typing_true_raw) == 3
    assert typing_true_raw.hex() == "010301"
    assert _BOT.decode_transient_packet(bytes.fromhex("010301")) == _BOT.TypingEvent(is_typing=True)

    typing_false_raw = _BOT.encode_typing_packet(False)
    assert len(typing_false_raw) == 3
    assert typing_false_raw.hex() == "010300"
    assert _BOT.decode_transient_packet(bytes.fromhex("010300")) == _BOT.TypingEvent(
        is_typing=False
    )


def test_transform_packet_roundtrip_and_bounds() -> None:
    tx = _BOT.AvatarTransform(
        seq=1024,
        x=3.5,
        y=1.25,
        z=-4.75,
        yaw=0.5,
        state_flags=_BOT.FLAG_MOVING | _BOT.FLAG_SEATED | _BOT.FLAG_SPEAKING,
    )
    raw = _BOT.encode_transform_packet(tx)
    assert len(raw) == 23
    assert raw[0] == 0x01
    assert raw[1] == 0x01
    decoded = _BOT.decode_transform_packet(raw)
    assert decoded.seq == tx.seq
    assert decoded.state_flags == 0x07
    assert math.isclose(decoded.x, tx.x, rel_tol=1e-6)
    assert math.isclose(decoded.y, tx.y, rel_tol=1e-6)
    assert math.isclose(decoded.z, tx.z, rel_tol=1e-6)
    assert math.isclose(decoded.yaw, tx.yaw, rel_tol=1e-6)

    # Reject NaN / Inf / out-of-range fields / unknown flags / wrong lengths
    invalid_transforms = [
        _BOT.AvatarTransform(seq=1, x=float("nan"), y=0.0, z=0.0, yaw=0.0),
        _BOT.AvatarTransform(seq=1, x=0.0, y=float("inf"), z=0.0, yaw=0.0),
        _BOT.AvatarTransform(seq=1, x=500.1, y=0.0, z=0.0, yaw=0.0),
        _BOT.AvatarTransform(seq=1, x=0.0, y=-50.1, z=0.0, yaw=0.0),
        _BOT.AvatarTransform(seq=1, x=0.0, y=200.1, z=0.0, yaw=0.0),
        _BOT.AvatarTransform(seq=1, x=0.0, y=0.0, z=-500.1, yaw=0.0),
        _BOT.AvatarTransform(seq=1, x=0.0, y=0.0, z=0.0, yaw=6.31),
        _BOT.AvatarTransform(seq=1, x=0.0, y=0.0, z=0.0, yaw=0.0, state_flags=0x08),
        _BOT.AvatarTransform(seq=-1, x=0.0, y=0.0, z=0.0, yaw=0.0),
    ]
    for bad_tx in invalid_transforms:
        with pytest.raises(ValueError):
            _BOT.encode_transform_packet(bad_tx)

    # Tamper flags bit 3 on wire -> decoder must reject
    bad_flags_wire = raw[:-1] + bytes([0x08])
    with pytest.raises(ValueError):
        _BOT.decode_transform_packet(bad_flags_wire)

    with pytest.raises(ValueError):
        _BOT.decode_transform_packet(b"\x01\x01short")


def test_emote_and_typing_packet_validation_and_dispatch() -> None:
    for emote_id in (1, 2, 3, 4):
        raw = _BOT.encode_emote_packet(_BOT.EmoteEvent(seq=emote_id, emote_id=emote_id))
        assert len(raw) == 7
        assert _BOT.decode_emote_packet(raw) == _BOT.EmoteEvent(seq=emote_id, emote_id=emote_id)

    for bad_emote_id in (0, 5, 255):
        with pytest.raises(ValueError):
            _BOT.encode_emote_packet(_BOT.EmoteEvent(seq=1, emote_id=bad_emote_id))

    with pytest.raises(ValueError):
        _BOT.decode_emote_packet(b"\x01\x02\x01\x00\x00\x00\x05")
    with pytest.raises(ValueError):
        _BOT.decode_emote_packet(b"\x01\x02\x01\x00\x00")

    with pytest.raises(ValueError):
        _BOT.decode_typing_packet(b"\x01\x03\x02")
    with pytest.raises(ValueError):
        _BOT.decode_typing_packet(b"\x01\x03")

    # Unknown version / unknown msg_type / empty packet rejected by dispatcher
    with pytest.raises(ValueError):
        _BOT.decode_transient_packet(b"")
    with pytest.raises(ValueError):
        _BOT.decode_transient_packet(b"\x02\x03\x01")
    with pytest.raises(ValueError):
        _BOT.decode_transient_packet(b"\x01\x99\x00")

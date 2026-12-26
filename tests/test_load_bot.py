"""Integration test for scripts/e2ee_load_bot.py in --in-process ASGI mode."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest

_LOAD_BOT_PATH = Path(__file__).resolve().parent.parent / "scripts" / "e2ee_load_bot.py"
_SPEC = importlib.util.spec_from_file_location("e2ee_load_bot", _LOAD_BOT_PATH)
assert _SPEC and _SPEC.loader
_LOAD_BOT = importlib.util.module_from_spec(_SPEC)
sys.modules[_SPEC.name] = _LOAD_BOT
_SPEC.loader.exec_module(_LOAD_BOT)


@pytest.mark.asyncio
async def test_load_bot_in_process_16_occupants_and_zero_plaintext() -> None:
    """1 owner + 15 bots join Forest Camp, 17th is 409-rejected, DB contains zero plaintext."""
    args = _LOAD_BOT.parse_args(["--in-process", "--bots", "15"])
    summary = await _LOAD_BOT.run_load_bot(args)

    assert summary["mode"] == "in-process"
    assert summary["channel_name"] == "Retro Woodland Camp"
    assert summary["participants_joined"] == 16
    assert summary["max_occupants"] == 16
    assert summary["overflow_rejected_status"] == 409
    assert summary["envelopes_distributed"] == 16
    assert summary["messages_posted"] == 16
    assert summary["peak_occupancy"] == 16
    assert summary["final_occupancy"] == 0

    audit = summary["zero_plaintext_db_audit"]
    assert audit is not None
    assert audit["tables_scanned"] >= 15
    assert audit["rows_scanned"] >= 16
    # 17 accounts * (password + recovery + vault secret) + 16 message sentinels
    assert audit["sentinels_checked"] == 17 * 3 + 16


def test_load_bot_rejects_with_livekit_in_process() -> None:
    """--with-livekit requires live server mode."""
    args = _LOAD_BOT.parse_args(["--in-process", "--with-livekit"])
    with pytest.raises(ValueError, match="cannot be used with --in-process"):
        import asyncio

        asyncio.run(_LOAD_BOT.run_load_bot(args))

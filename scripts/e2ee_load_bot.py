#!/usr/bin/env python3
"""Phase 1 16-Participant Zero-Knowledge E2EE Load Bot.

Supports two execution modes:
1. **In-process ASGI mode (``--in-process``):** Runs the full 16-occupant flow
   against ``create_app()`` via ``httpx.ASGITransport`` with an in-memory SQLite
   database, a fake LiveKit RPC service (real JWT minting + signed webhook
   verification), and an automated zero-plaintext full-database scan. Zero
   Docker or LiveKit daemon required.
2. **Live server mode (``--server-url https://localhost [--insecure]``):**
   Exercises a real running Docker Compose stack (PostgreSQL + FastAPI +
   LiveKit + Caddy). Pass ``--with-livekit`` (requires ``uv sync --extra bot``)
   to connect all participants over WebRTC with SFrame E2EE enabled, publish
   brief Opus silence/tone audio frames, and stream 15 Hz compact
   ``MSG_TRANSFORM`` binary packets. Pass ``--database-url`` to run the
   automated zero-plaintext database audit against PostgreSQL.
"""

from __future__ import annotations

import argparse
import asyncio
import base64
import hashlib
import importlib.util
import json
import math
import os
import secrets
import struct
import sys
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import httpx
import jwt
from livekit import api as livekit_api
from sqlalchemy import create_engine, event, inspect, text
from sqlalchemy.engine import Engine
from sqlalchemy.orm import Session as SyncSession
from sqlalchemy.pool import StaticPool

from campfire_server.config import Settings
from campfire_server.db import Base, Invite
from campfire_server.main import create_app
from campfire_server.pqc import (
    AES256GCM_KEY_LEN,
    AES256GCM_NONCE_LEN,
    CEK_ENVELOPE_SIG_DOMAIN,
    HYBRID_SIG_PUB_LEN,
    MSG_SIG_DOMAIN,
    PQC_SUITE_VERSION,
    aead_decrypt,
    aead_encrypt,
    build_cek_envelope_aad,
    derive_mek,
    derive_password_keys,
    derive_recovery_keys,
    encrypt_message,
    kem_decapsulate,
    kem_encapsulate,
    kem_keygen,
    sig_fingerprint_sha384,
    sig_keygen,
    sig_sign,
    sig_verify,
)
from campfire_server.rooms import LiveKitService
from campfire_server.security.rate_limit import SlidingWindowRateLimiter
from campfire_server.security.tokens import (
    DEFAULT_KDF_PARAMS,
    DEVICE_SELF_SIG_DOMAIN,
    build_device_self_sig_message,
    hash_invite_code,
    invite_code_prefix,
)

# Reuse canonical v1 transient packet helpers from scripts/e2ee_smoke_bot.py
_SMOKE_BOT_PATH = Path(__file__).resolve().parent / "e2ee_smoke_bot.py"
_SMOKE_SPEC = importlib.util.spec_from_file_location("e2ee_smoke_bot", _SMOKE_BOT_PATH)
if _SMOKE_SPEC is None or _SMOKE_SPEC.loader is None:
    raise RuntimeError(f"Unable to load e2ee_smoke_bot helpers from {_SMOKE_BOT_PATH}")
_SMOKE_BOT = importlib.util.module_from_spec(_SMOKE_SPEC)
sys.modules.setdefault("e2ee_smoke_bot", _SMOKE_BOT)
_SMOKE_SPEC.loader.exec_module(_SMOKE_BOT)

AvatarTransform = _SMOKE_BOT.AvatarTransform
EMOTE_WAVE = _SMOKE_BOT.EMOTE_WAVE
EmoteEvent = _SMOKE_BOT.EmoteEvent
FLAG_MOVING = _SMOKE_BOT.FLAG_MOVING
FLAG_SPEAKING = _SMOKE_BOT.FLAG_SPEAKING
decode_transform_packet = _SMOKE_BOT.decode_transform_packet
encode_emote_packet = _SMOKE_BOT.encode_emote_packet
encode_transform_packet = _SMOKE_BOT.encode_transform_packet

TRANSFORM_HZ = 15
OPUS_SAMPLE_RATE = 48_000
OPUS_CHANNELS = 1
OPUS_SAMPLES_PER_20MS = OPUS_SAMPLE_RATE // 50  # 960 samples


def _b64(raw: bytes) -> str:
    return base64.b64encode(raw).decode("ascii")


def _b64d(value: str) -> bytes:
    return base64.b64decode(value)


def _bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}


@dataclass(slots=True)
class SyntheticParticipant:
    """In-memory client identity and session state for one synthetic bot or owner."""

    username: str
    display_name: str
    password: str
    recovery_key: str
    vault_secret: str
    device_id: UUID
    ik_sig_pub: bytes
    ik_sig_priv: bytes
    dk_kem_pub: bytes
    dk_kem_priv: bytes
    device_self_sig: bytes
    user_id: UUID | None = None
    access_token: str = ""
    cek: bytes | None = None
    mek: bytes | None = None
    livekit_token: str = ""
    livekit_url: str = ""
    room_name: str = ""
    message_sentinel: str = ""


class _AsyncSessionAdapter:
    """Minimal async wrapper around sync SQLAlchemy Session for in-process SQLite mode."""

    def __init__(self, sync_session: SyncSession) -> None:
        self._s = sync_session

    def add(self, instance: object) -> None:
        self._s.add(instance)

    def add_all(self, instances: Any) -> None:
        self._s.add_all(instances)

    async def execute(self, statement: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.execute(statement, *args, **kwargs)

    async def get(self, entity: Any, ident: Any, *args: Any, **kwargs: Any) -> Any:
        return self._s.get(entity, ident, *args, **kwargs)

    async def flush(self) -> None:
        self._s.flush()

    async def commit(self) -> None:
        self._s.commit()

    async def rollback(self) -> None:
        self._s.rollback()

    async def refresh(self, instance: object) -> None:
        self._s.refresh(instance)

    async def delete(self, instance: object) -> None:
        self._s.delete(instance)

    async def close(self) -> None:
        self._s.close()


class _InProcessSqliteDb:
    """In-memory SQLite database with foreign keys enabled for --in-process mode."""

    def __init__(self) -> None:
        self.engine: Engine = create_engine(
            "sqlite://",
            connect_args={"check_same_thread": False},
            poolclass=StaticPool,
        )

        @event.listens_for(self.engine, "connect")
        def _enable_fks(dbapi_conn: Any, _record: Any) -> None:
            cursor = dbapi_conn.cursor()
            cursor.execute("PRAGMA foreign_keys=ON")
            cursor.close()

        Base.metadata.create_all(self.engine)

    @asynccontextmanager
    async def session_factory(self):
        raw = SyncSession(self.engine, expire_on_commit=False)
        adapter = _AsyncSessionAdapter(raw)
        try:
            yield adapter
        finally:
            await adapter.close()

    def sync_session(self) -> SyncSession:
        return SyncSession(self.engine, expire_on_commit=False)

    def dispose(self) -> None:
        self.engine.dispose()


class _UnlimitedRateLimiter(SlidingWindowRateLimiter):
    """No-op rate limiter used solely for local --in-process 17-bot registration."""

    def check(self, key: str, *, limit: int, window_seconds: float) -> None:
        del key, limit, window_seconds

    def check_not_limited(self, key: str, *, limit: int, window_seconds: float) -> None:
        del key, limit, window_seconds

    def record_hit(self, key: str, *, window_seconds: float) -> None:
        del key, window_seconds

    def check_weighted(
        self,
        key: str,
        *,
        weight: int,
        limit: int,
        window_seconds: float,
    ) -> None:
        del key, weight, limit, window_seconds


class _FakeLiveKitService(LiveKitService):
    """Real LiveKit JWT minting & webhook verification with no-network RPC stubs."""

    def __init__(self, settings: Settings) -> None:
        super().__init__(settings)
        self.ensured_rooms: list[tuple[str, int]] = []

    @property
    def is_rpc_configured(self) -> bool:
        return True

    async def ensure_room_max_participants(self, room_name: str, max_participants: int) -> None:
        self.ensured_rooms.append((room_name, max_participants))

    async def update_participant_attributes(
        self, room_name: str, identity: str, attributes: dict[str, str]
    ) -> None:
        del room_name, identity, attributes

    async def remove_participant(self, room_name: str, identity: str) -> None:
        del room_name, identity

    async def mute_published_track(
        self,
        room_name: str,
        identity: str,
        track_sid: str | None,
        muted: bool,
    ) -> list[str]:
        del room_name, identity, muted
        return [track_sid or "TR_AUDIO_LOADBOT"]


def _sign_livekit_webhook(body_text: str, *, api_key: str, api_secret: str) -> str:
    body_hash_b64 = _b64(hashlib.sha256(body_text.encode("utf-8")).digest())
    return (
        livekit_api.AccessToken(api_key, api_secret)
        .with_ttl(timedelta(minutes=5))
        .with_sha256(body_hash_b64)
        .to_jwt()
    )


def _create_synthetic_participant(label: str) -> SyntheticParticipant:
    run_tag = uuid4().hex[:8]
    username = f"loadbot_{label}_{run_tag}"
    display_name = f"LoadBot {label.title()}"
    password = f"LOADBOT_PW_{uuid4()}"
    recovery_key = f"LOADBOT_REC_{uuid4()}"
    vault_secret = f"LOADBOT_VAULT_{uuid4()}"
    sig_kp = sig_keygen()
    kem_kp = kem_keygen()
    device_id = uuid4()
    self_sig = sig_sign(
        sig_kp.private_key,
        build_device_self_sig_message(device_id, sig_kp.public_key, kem_kp.public_key),
        domain_prefix=DEVICE_SELF_SIG_DOMAIN,
    )
    return SyntheticParticipant(
        username=username,
        display_name=display_name,
        password=password,
        recovery_key=recovery_key,
        vault_secret=vault_secret,
        device_id=device_id,
        ik_sig_pub=sig_kp.public_key,
        ik_sig_priv=sig_kp.private_key,
        dk_kem_pub=kem_kp.public_key,
        dk_kem_priv=kem_kp.private_key,
        device_self_sig=self_sig,
    )


def _build_register_payload(
    p: SyntheticParticipant,
    *,
    invite_code: str | None = None,
    kdf_params: dict[str, Any] | None = None,
) -> dict[str, Any]:
    params = kdf_params or DEFAULT_KDF_PARAMS
    auth_salt = os.urandom(16)
    recovery_salt = os.urandom(16)
    pw_keys = derive_password_keys(
        p.password.encode("utf-8"),
        auth_salt,
        memory_kib=params["memory_kib"],
        time_cost=params["time_cost"],
        parallelism=params["parallelism"],
    )
    rec_keys = derive_recovery_keys(
        p.recovery_key.encode("utf-8"),
        recovery_salt,
        memory_kib=params["memory_kib"],
        time_cost=params["time_cost"],
        parallelism=params["parallelism"],
    )
    vault_plain = p.vault_secret.encode("utf-8")
    pw_nonce = os.urandom(AES256GCM_NONCE_LEN)
    rec_nonce = os.urandom(AES256GCM_NONCE_LEN)
    pw_wrapped = pw_nonce + aead_encrypt(pw_keys.vault_key, pw_nonce, vault_plain, b"")
    rec_wrapped = rec_nonce + aead_encrypt(rec_keys.recovery_vault_key, rec_nonce, vault_plain, b"")
    label_nonce = os.urandom(AES256GCM_NONCE_LEN)
    device_label_ct = label_nonce + aead_encrypt(
        pw_keys.vault_key, label_nonce, f"loadbot-{p.username}".encode(), b""
    )

    payload: dict[str, Any] = {
        "username": p.username,
        "display_name": p.display_name,
        "auth_salt": _b64(auth_salt),
        "auth_secret_b64": _b64(pw_keys.auth_secret),
        "recovery_salt": _b64(recovery_salt),
        "recovery_auth_secret_b64": _b64(rec_keys.recovery_auth_secret),
        "device_id": str(p.device_id),
        "device_label_ciphertext": _b64(device_label_ct),
        "ik_sig_pub": _b64(p.ik_sig_pub),
        "dk_kem_pub": _b64(p.dk_kem_pub),
        "device_self_sig": _b64(p.device_self_sig),
        "key_backup": {
            "kdf_params_json": params,
            "password_wrapped_vault": _b64(pw_wrapped),
            "recovery_wrapped_vault": _b64(rec_wrapped),
        },
    }
    if invite_code is not None:
        payload["invite_code"] = invite_code
    return payload


def _wrap_cek_for_device(
    *,
    cek: bytes,
    channel_id: str,
    epoch: int,
    sender: SyntheticParticipant,
    recipient_device_id: str,
    recipient_dk_kem_pub: bytes,
) -> dict[str, str]:
    kem_ct, ss = kem_encapsulate(recipient_dk_kem_pub)
    aad = build_cek_envelope_aad(channel_id, epoch, str(sender.device_id), recipient_device_id)
    nonce = os.urandom(AES256GCM_NONCE_LEN)
    wrapped_cek = nonce + aead_encrypt(ss, nonce, cek, aad)
    sig_payload = aad + b"|" + kem_ct + wrapped_cek
    sender_sig = sig_sign(
        sender.ik_sig_priv, sig_payload, domain_prefix=CEK_ENVELOPE_SIG_DOMAIN
    )
    return {
        "recipient_device_id": recipient_device_id,
        "kem_ciphertext": _b64(kem_ct),
        "wrapped_cek": _b64(wrapped_cek),
        "sender_sig": _b64(sender_sig),
    }


def _unwrap_cek_envelope(
    *,
    envelope: dict[str, Any],
    recipient: SyntheticParticipant,
    expected_sender_ik_sig_pub: bytes,
) -> bytes:
    kem_ct = _b64d(envelope["kem_ciphertext"])
    wrapped_cek = _b64d(envelope["wrapped_cek"])
    sender_sig = _b64d(envelope["sender_sig"])
    aad = build_cek_envelope_aad(
        envelope["channel_id"],
        envelope["epoch"],
        envelope["sender_device_id"],
        str(recipient.device_id),
    )
    if not sig_verify(
        expected_sender_ik_sig_pub,
        aad + b"|" + kem_ct + wrapped_cek,
        sender_sig,
        domain_prefix=CEK_ENVELOPE_SIG_DOMAIN,
    ):
        raise RuntimeError(f"CEK envelope signature verification failed for {recipient.username}")

    ss = kem_decapsulate(recipient.dk_kem_priv, kem_ct, recipient.dk_kem_pub)
    nonce = wrapped_cek[:AES256GCM_NONCE_LEN]
    ciphertext = wrapped_cek[AES256GCM_NONCE_LEN:]
    return aead_decrypt(ss, nonce, ciphertext, aad)


def scan_database_for_sentinels(engine: Engine, sentinels: list[bytes]) -> dict[str, int]:
    """Dump every column of every row in every table and assert zero sentinel leakage."""
    inspector = inspect(engine)
    table_names = inspector.get_table_names()
    if not table_names:
        raise RuntimeError("Zero-plaintext audit found no tables in database")

    rows_scanned = 0
    cells_scanned = 0
    with engine.connect() as conn:
        for tbl in table_names:
            rows = conn.execute(text(f'SELECT * FROM "{tbl}"')).fetchall()  # noqa: S608
            for row in rows:
                rows_scanned += 1
                for col_val in row:
                    cells_scanned += 1
                    if col_val is None:
                        continue
                    if isinstance(col_val, (bytes, bytearray, memoryview)):
                        raw = bytes(col_val)
                    else:
                        raw = str(col_val).encode("utf-8", errors="ignore")
                    for sentinel in sentinels:
                        if sentinel in raw:
                            raise AssertionError(
                                f"Zero-plaintext violation: sentinel found in table {tbl!r}"
                            )

    return {
        "tables_scanned": len(table_names),
        "rows_scanned": rows_scanned,
        "cells_scanned": cells_scanned,
        "sentinels_checked": len(sentinels),
    }


def _generate_tone_pcm16(sample_index: int, *, freq_hz: float = 440.0) -> bytes:
    """Generate 20ms mono PCM16 gentle sine wave (or silence if freq_hz <= 0)."""
    samples: list[int] = []
    for i in range(OPUS_SAMPLES_PER_20MS):
        if freq_hz <= 0.0:
            samples.append(0)
        else:
            t = (sample_index + i) / OPUS_SAMPLE_RATE
            samples.append(int(2000 * math.sin(2.0 * math.pi * freq_hz * t)))
    return struct.pack(f"<{OPUS_SAMPLES_PER_20MS}h", *samples)


async def _run_livekit_media_burst(
    participants: list[SyntheticParticipant],
    *,
    dwell_seconds: float,
    livekit_url_override: str | None = None,
) -> dict[str, Any]:
    """Connect all participants to LiveKit with SFrame E2EE and emit audio + 15 Hz transforms."""
    try:
        from livekit import rtc
    except ImportError as exc:
        raise RuntimeError(
            "LiveKit RTC SDK not installed. Run: uv sync --extra bot"
        ) from exc

    rooms: list[Any] = []
    tasks: list[asyncio.Task[int]] = []
    connected = 0

    async def _pump_participant(idx: int, room: Any) -> int:
        sent_packets = 0
        source = rtc.AudioSource(OPUS_SAMPLE_RATE, OPUS_CHANNELS)
        track = rtc.LocalAudioTrack.create_audio_track(f"bot-audio-{idx}", source)
        await room.local_participant.publish_track(track)

        # Send a single wave emote so reliable SFrame data path is exercised too.
        await room.local_participant.publish_data(
            encode_emote_packet(EmoteEvent(seq=1, emote_id=EMOTE_WAVE)),
            reliable=True,
        )

        # Publish compact 23-byte MSG_TRANSFORM packets at 15 Hz + brief audio frames.
        interval = 1.0 / TRANSFORM_HZ
        total_ticks = max(1, int(dwell_seconds * TRANSFORM_HZ))
        angle_offset = (2.0 * math.pi * idx) / max(1, len(participants))
        pcm_sample = 0
        for tick in range(total_ticks):
            angle = angle_offset + tick * 0.08
            tx = AvatarTransform(
                seq=tick + 1,
                x=round(math.cos(angle) * 3.0, 3),
                y=0.0,
                z=round(math.sin(angle) * 3.0, 3),
                yaw=max(-6.2, min(6.2, -angle)),
                state_flags=FLAG_MOVING | (FLAG_SPEAKING if idx % 3 == 0 else 0),
            )
            packet = encode_transform_packet(tx)
            # Self-verify packet round-trip before transmitting.
            decode_transform_packet(packet)
            await room.local_participant.publish_data(packet, reliable=False)
            sent_packets += 1

            # Brief audio frame (tone on index 0, silence on others to keep CPU low).
            pcm = _generate_tone_pcm16(pcm_sample, freq_hz=440.0 if idx == 0 else 0.0)
            frame = rtc.AudioFrame(
                data=pcm,
                sample_rate=OPUS_SAMPLE_RATE,
                num_channels=OPUS_CHANNELS,
                samples_per_channel=OPUS_SAMPLES_PER_20MS,
            )
            await source.capture_frame(frame)
            pcm_sample += OPUS_SAMPLES_PER_20MS
            await asyncio.sleep(interval)
        return sent_packets

    try:
        for p in participants:
            assert p.mek is not None
            lk_url = livekit_url_override or p.livekit_url
            key_opts = rtc.KeyProviderOptions(shared_key=p.mek)
            e2ee_opts = rtc.E2EEOptions(key_provider_options=key_opts)
            room_opts = rtc.RoomOptions(auto_subscribe=True, e2ee=e2ee_opts)
            room = rtc.Room()
            await room.connect(lk_url, p.livekit_token, options=room_opts)
            rooms.append(room)
            connected += 1

        tasks = [asyncio.create_task(_pump_participant(i, r)) for i, r in enumerate(rooms)]
        counts = await asyncio.gather(*tasks)
        return {
            "connected": connected,
            "transform_packets_sent": sum(counts),
            "transform_hz": TRANSFORM_HZ,
        }
    finally:
        for t in tasks:
            if not t.done():
                t.cancel()
        await asyncio.gather(*(r.disconnect() for r in rooms), return_exceptions=True)


async def _send_simulated_webhook(
    client: httpx.AsyncClient,
    *,
    event_name: str,
    room_name: str,
    participant: SyntheticParticipant,
    lk_key: str,
    lk_secret: str,
    role: str,
) -> None:
    body = json.dumps(
        {
            "event": event_name,
            "room": {"name": room_name},
            "participant": {
                "identity": str(participant.user_id),
                "name": participant.display_name,
                "attributes": {
                    "user_id": str(participant.user_id),
                    "device_id": str(participant.device_id),
                    "display_name": participant.display_name,
                    "role": role,
                    "seat_id": "",
                    "toast_active": "false",
                },
            },
        },
        separators=(",", ":"),
    )
    auth_jwt = _sign_livekit_webhook(body, api_key=lk_key, api_secret=lk_secret)
    resp = await client.post(
        "/api/v1/webhooks/livekit",
        content=body,
        headers={
            "Authorization": auth_jwt,
            "Content-Type": "application/webhook+json",
        },
    )
    resp.raise_for_status()


async def _execute_load_scenario(
    client: httpx.AsyncClient,
    *,
    bots: int,
    channel_name: str,
    channel_id_override: str | None,
    owner_invite: str | None,
    bot_invite: str | None,
    in_process: bool,
    lk_key: str | None,
    lk_secret: str | None,
    with_livekit: bool,
    livekit_url_override: str | None,
    dwell_seconds: float,
    db_engine: Engine | None,
) -> dict[str, Any]:
    if bots < 1:
        raise ValueError("--bots must be >= 1")

    # 1. Pre-auth discovery & server identity fingerprint verification.
    info_resp = await client.get("/api/v1/info")
    info_resp.raise_for_status()
    info = info_resp.json()
    if info["pqc_suite_version"] != PQC_SUITE_VERSION:
        raise RuntimeError(f"Unexpected pqc_suite_version: {info['pqc_suite_version']}")
    srv_pub = _b64d(info["server_sig_public_key"])
    if len(srv_pub) != HYBRID_SIG_PUB_LEN:
        raise RuntimeError(f"Invalid server_sig_public_key length: {len(srv_pub)}")
    computed_fp = sig_fingerprint_sha384(srv_pub).hex()
    if computed_fp != info["server_sig_fingerprint_sha384"]:
        raise RuntimeError("Server identity fingerprint mismatch!")

    # 2. Register owner + N bots + 1 overflow account using real Argon2id + PQ keys.
    owner = _create_synthetic_participant("owner")
    bot_list = [_create_synthetic_participant(f"b{i:02d}") for i in range(1, bots + 1)]
    overflow = _create_synthetic_participant("overflow")
    active_participants = [owner, *bot_list]
    all_registered = [*active_participants, overflow]

    sentinels: list[bytes] = []
    for p in all_registered:
        sentinels.extend(
            [
                p.password.encode("utf-8"),
                p.recovery_key.encode("utf-8"),
                p.vault_secret.encode("utf-8"),
            ]
        )

    for idx, p in enumerate(all_registered):
        inv = owner_invite if idx == 0 else bot_invite
        reg_payload = _build_register_payload(p, invite_code=inv)
        reg_resp = await client.post("/api/v1/auth/register", json=reg_payload)
        if reg_resp.status_code != 201:
            raise RuntimeError(
                f"Registration failed for {p.username}: {reg_resp.status_code} {reg_resp.text}"
            )
        data = reg_resp.json()
        p.user_id = UUID(data["user"]["id"])
        p.access_token = data["access_token"]

    # 3. Discover target channel (default: Retro Woodland Camp).
    channels_resp = await client.get("/api/v1/channels", headers=_bearer(owner.access_token))
    channels_resp.raise_for_status()
    channels = channels_resp.json()
    target_channel: dict[str, Any] | None = None
    for ch in channels:
        if channel_id_override and ch["id"] == channel_id_override:
            target_channel = ch
            break
        if not channel_id_override and ch["name"] == channel_name:
            target_channel = ch
            break
    if target_channel is None:
        raise RuntimeError(
            f"Channel not found (name={channel_name!r}, id={channel_id_override!r})"
        )

    channel_id = target_channel["id"]
    max_occupants = int(target_channel["max_occupants"])
    epoch = int(target_channel["current_key_epoch"])

    # 4. Ensure epoch metadata row exists, wrap CEK via Hybrid PQ, upload, unwrap & derive MEK.
    epoch_resp = await client.post(
        f"/api/v1/channels/{channel_id}/epochs",
        headers=_bearer(owner.access_token),
        json={
            "epoch": epoch,
            "sender_device_id": str(owner.device_id),
            "rotation_reason": "loadbot_init",
        },
    )
    if epoch_resp.status_code not in (201, 409):
        raise RuntimeError(
            f"Failed creating epoch {epoch}: {epoch_resp.status_code} {epoch_resp.text}"
        )

    keys_resp = await client.get(
        f"/api/v1/channels/{channel_id}/keys",
        headers=_bearer(owner.access_token),
    )
    keys_resp.raise_for_status()
    key_dir = keys_resp.json()
    dk_by_device: dict[str, bytes] = {}
    for entry in key_dir:
        if entry.get("revoked_at") is None:
            dk_by_device[entry["device_id"]] = _b64d(entry["dk_kem_pub"])

    cek = os.urandom(AES256GCM_KEY_LEN)
    envelopes = []
    for p in active_participants:
        dev_str = str(p.device_id)
        if dev_str not in dk_by_device:
            raise RuntimeError(f"Active device key missing from key directory for {p.username}")
        envelopes.append(
            _wrap_cek_for_device(
                cek=cek,
                channel_id=channel_id,
                epoch=epoch,
                sender=owner,
                recipient_device_id=dev_str,
                recipient_dk_kem_pub=dk_by_device[dev_str],
            )
        )

    env_upload_resp = await client.post(
        f"/api/v1/channels/{channel_id}/envelopes",
        headers=_bearer(owner.access_token),
        json={
            "epoch": epoch,
            "sender_device_id": str(owner.device_id),
            "envelopes": envelopes,
        },
    )
    env_upload_resp.raise_for_status()
    if env_upload_resp.json()["stored_count"] != len(active_participants):
        raise RuntimeError("Envelope upload stored_count mismatch")

    for p in active_participants:
        my_env_resp = await client.get(
            f"/api/v1/channels/{channel_id}/envelopes/me",
            params={"device_id": str(p.device_id), "since_epoch": epoch},
            headers=_bearer(p.access_token),
        )
        my_env_resp.raise_for_status()
        rows = my_env_resp.json()
        matching = [r for r in rows if r["epoch"] == epoch]
        if not matching:
            raise RuntimeError(f"Missing epoch {epoch} envelope for {p.username}")
        unwrapped_cek = _unwrap_cek_envelope(
            envelope=matching[0],
            recipient=p,
            expected_sender_ik_sig_pub=owner.ik_sig_pub,
        )
        if unwrapped_cek != cek:
            raise RuntimeError(f"Unwrapped CEK mismatch for {p.username}")
        p.cek = unwrapped_cek
        p.mek = derive_mek(unwrapped_cek, channel_id, epoch)

    # 5. Join all 16 occupants & verify 17th is rejected with 409 Conflict ("Campfire Full").
    for p in active_participants:
        join_resp = await client.post(
            f"/api/v1/channels/{channel_id}/join",
            headers=_bearer(p.access_token),
        )
        if join_resp.status_code != 200:
            raise RuntimeError(
                f"Join failed for {p.username}: {join_resp.status_code} {join_resp.text}"
            )
        jdata = join_resp.json()
        p.livekit_token = jdata["token"]
        p.livekit_url = jdata["livekit_url"]
        p.room_name = jdata["room_name"]

        claims = jwt.decode(p.livekit_token, options={"verify_signature": False})
        if claims.get("video", {}).get("canUpdateOwnMetadata") is not False:
            raise RuntimeError("LiveKit JWT must set canUpdateOwnMetadata=false")
        ttl = claims["exp"] - claims.get("iat", claims["nbf"])
        if ttl != 600:
            raise RuntimeError(f"Expected 600s LiveKit JWT TTL, got {ttl}")

        if in_process and lk_key and lk_secret:
            await _send_simulated_webhook(
                client,
                event_name="participant_joined",
                room_name=p.room_name,
                participant=p,
                lk_key=lk_key,
                lk_secret=lk_secret,
                role="owner" if p is owner else "member",
            )

    overflow_resp = await client.post(
        f"/api/v1/channels/{channel_id}/join",
        headers=_bearer(overflow.access_token),
    )
    if overflow_resp.status_code != 409:
        raise RuntimeError(
            f"Expected 17th participant to be rejected with 409 Conflict, "
            f"got {overflow_resp.status_code}: {overflow_resp.text}"
        )
    if "campfire full" not in overflow_resp.text.lower():
        raise RuntimeError(
            f"Expected 'Campfire Full' in 409 detail, got: {overflow_resp.text}"
        )

    # 6. Optionally connect all 16 participants over LiveKit SFrame E2EE.
    livekit_stats: dict[str, Any] = {"connected": 0, "transform_packets_sent": 0}
    if with_livekit:
        livekit_stats = await _run_livekit_media_burst(
            active_participants,
            dwell_seconds=dwell_seconds,
            livekit_url_override=livekit_url_override,
        )

    # Measure peak occupancy (webhook-driven in-process and with live LiveKit).
    peak_ch_resp = await client.get("/api/v1/channels", headers=_bearer(owner.access_token))
    peak_ch_resp.raise_for_status()
    peak_channel = next(c for c in peak_ch_resp.json() if c["id"] == channel_id)
    peak_occupancy = int(peak_channel["occupant_count"])

    # 7. Each active participant posts an E2EE chat message containing a unique sentinel.
    for p in active_participants:
        assert p.user_id is not None and p.cek is not None
        sentinel = f"LOADBOT_SENTINEL_{uuid4()}"
        p.message_sentinel = sentinel
        sentinels.append(sentinel.encode("utf-8"))

        msg_id = uuid4()
        plaintext_json = json.dumps(
            {"v": 1, "kind": "text", "body": sentinel},
            separators=(",", ":"),
        ).encode("utf-8")
        enc = encrypt_message(
            cek=p.cek,
            channel_id=channel_id,
            obj_uuid=str(msg_id),
            author_id=str(p.user_id),
            epoch=epoch,
            plaintext=plaintext_json,
        )
        sig_payload = enc.aad + b"|" + enc.nonce + enc.ciphertext
        sender_sig = sig_sign(p.ik_sig_priv, sig_payload, domain_prefix=MSG_SIG_DOMAIN)

        msg_resp = await client.post(
            f"/api/v1/channels/{channel_id}/messages",
            headers=_bearer(p.access_token),
            json={
                "id": str(msg_id),
                "sender_device_id": str(p.device_id),
                "epoch": epoch,
                "reply_to_id": None,
                "message_type": "default",
                "nonce": _b64(enc.nonce),
                "ciphertext": _b64(enc.ciphertext),
                "sender_sig": _b64(sender_sig),
            },
        )
        if msg_resp.status_code != 201:
            raise RuntimeError(
                f"Message post failed for {p.username}: {msg_resp.status_code} {msg_resp.text}"
            )
        if sentinel in msg_resp.text:
            raise AssertionError("Zero-plaintext violation: sentinel echoed in message response")

    # 8. All participants leave; verify occupancy drops cleanly to 0/max_occupants.
    for p in active_participants:
        leave_resp = await client.post(
            f"/api/v1/channels/{channel_id}/leave",
            headers=_bearer(p.access_token),
        )
        leave_resp.raise_for_status()
        if in_process and lk_key and lk_secret:
            await _send_simulated_webhook(
                client,
                event_name="participant_left",
                room_name=p.room_name,
                participant=p,
                lk_key=lk_key,
                lk_secret=lk_secret,
                role="owner" if p is owner else "member",
            )

    end_ch_resp = await client.get("/api/v1/channels", headers=_bearer(owner.access_token))
    end_ch_resp.raise_for_status()
    end_channel = next(c for c in end_ch_resp.json() if c["id"] == channel_id)
    final_occupancy = int(end_channel["occupant_count"])

    if in_process or with_livekit:
        if peak_occupancy != len(active_participants):
            raise RuntimeError(
                f"Expected peak webhook occupancy {len(active_participants)}, got {peak_occupancy}"
            )
        if final_occupancy != 0:
            raise RuntimeError(f"Expected final occupancy 0 after leave, got {final_occupancy}")

    # 9. Automated zero-plaintext database scan (in-process or when --database-url provided).
    db_audit: dict[str, int] | None = None
    if db_engine is not None:
        db_audit = scan_database_for_sentinels(db_engine, sentinels)

    return {
        "mode": "in-process" if in_process else "live",
        "pqc_suite_version": info["pqc_suite_version"],
        "server_sig_fingerprint_sha384": computed_fp,
        "channel_id": channel_id,
        "channel_name": target_channel["name"],
        "epoch": epoch,
        "participants_joined": len(active_participants),
        "max_occupants": max_occupants,
        "overflow_rejected_status": overflow_resp.status_code,
        "envelopes_distributed": len(envelopes),
        "messages_posted": len(active_participants),
        "peak_occupancy": peak_occupancy,
        "final_occupancy": final_occupancy,
        "livekit": livekit_stats,
        "zero_plaintext_db_audit": db_audit,
    }


async def run_load_bot(args: argparse.Namespace) -> dict[str, Any]:
    """Run the 16-participant E2EE load bot and return a structured summary dict."""
    if args.in_process:
        if args.with_livekit:
            raise ValueError("--with-livekit cannot be used with --in-process")
        lk_key = "loadbot-inproc-lk-key"
        lk_secret = "loadbot-inproc-livekit-secret-not-placeholder-32ch"
        db = _InProcessSqliteDb()
        try:
            owner_code = secrets.token_urlsafe(24)
            bot_code = secrets.token_urlsafe(24)
            with db.sync_session() as s:
                s.add(
                    Invite(
                        id=uuid4(),
                        code_hash=hash_invite_code(owner_code),
                        code_prefix=invite_code_prefix(owner_code),
                        grants_role="owner",
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                        max_uses=1,
                    )
                )
                s.add(
                    Invite(
                        id=uuid4(),
                        code_hash=hash_invite_code(bot_code),
                        code_prefix=invite_code_prefix(bot_code),
                        grants_role="member",
                        expires_at=datetime.now(UTC) + timedelta(hours=1),
                        max_uses=args.bots + 1,
                    )
                )
                s.commit()

            cfg = Settings(
                community_name="Campfire LoadBot In-Process",
                home_domain="loadbot.campfire.local",
                require_invite=True,
                secret_key=secrets.token_hex(32),
                server_key_path=None,
                dev_mode=False,
                livekit_internal_url=None,
                livekit_public_url="wss://loadbot.campfire.local/livekit",
                livekit_api_key=lk_key,
                livekit_api_secret=lk_secret,
                log_level="WARNING",
            )
            fake_lk = _FakeLiveKitService(cfg)
            app = create_app(cfg, session_factory=db.session_factory, livekit_service=fake_lk)

            transport = httpx.ASGITransport(app=app)
            async with (
                app.router.lifespan_context(app),
                httpx.AsyncClient(
                    transport=transport,
                    base_url="http://campfire.loadbot",
                    timeout=30.0,
                ) as client,
            ):
                # Use no-op rate limiter so all 17 synthetic bots register immediately in-process.
                unlimited = _UnlimitedRateLimiter()
                app.state.rate_limiter = unlimited
                app.state.security_rate_limiter = unlimited
                app.state.auth_rate_limiter = unlimited
                app.state.s2s_rate_limiter = unlimited
                return await _execute_load_scenario(
                    client,
                    bots=args.bots,
                    channel_name=args.channel_name,
                    channel_id_override=args.channel_id,
                    owner_invite=owner_code,
                    bot_invite=bot_code,
                    in_process=True,
                    lk_key=lk_key,
                    lk_secret=lk_secret,
                    with_livekit=False,
                    livekit_url_override=None,
                    dwell_seconds=args.dwell_seconds,
                    db_engine=db.engine,
                )
        finally:
            db.dispose()

    # Live server mode
    db_engine: Engine | None = None
    if args.database_url:
        db_engine = create_engine(args.database_url, pool_pre_ping=True)
    try:
        async with httpx.AsyncClient(
            base_url=args.server_url.rstrip("/"),
            verify=not args.insecure,
            timeout=30.0,
        ) as client:
            return await _execute_load_scenario(
                client,
                bots=args.bots,
                channel_name=args.channel_name,
                channel_id_override=args.channel_id,
                owner_invite=args.owner_invite,
                bot_invite=args.bot_invite,
                in_process=False,
                lk_key=None,
                lk_secret=None,
                with_livekit=args.with_livekit,
                livekit_url_override=args.livekit_url,
                dwell_seconds=args.dwell_seconds,
                db_engine=db_engine,
            )
    finally:
        if db_engine is not None:
            db_engine.dispose()


def parse_args(argv: list[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Campfire Phase 1 16-participant E2EE load bot"
    )
    parser.add_argument(
        "--in-process",
        action="store_true",
        help="Run in-process ASGI mode with in-memory DB + fake LiveKit (no Docker required)",
    )
    parser.add_argument(
        "--server-url",
        default="https://localhost",
        help="Base URL of campfire-server in live mode (default: https://localhost)",
    )
    parser.add_argument(
        "--insecure",
        action="store_true",
        help="Skip TLS cert verification (only for local Caddy internal self-signed dev cert)",
    )
    parser.add_argument(
        "--bots",
        type=int,
        default=15,
        help="Number of synthetic bot accounts alongside 1 owner (default: 15 -> 16 total)",
    )
    parser.add_argument(
        "--channel-name",
        default="Retro Woodland Camp",
        help="Target channel name (default: 'Retro Woodland Camp')",
    )
    parser.add_argument(
        "--channel-id",
        default=None,
        help="Optional explicit channel UUID (overrides --channel-name)",
    )
    parser.add_argument(
        "--owner-invite",
        default=None,
        help="Single-use owner bootstrap invite code (live mode)",
    )
    parser.add_argument(
        "--bot-invite",
        default=None,
        help="Invite code allowing >= bots + 1 registrations (live mode)",
    )
    parser.add_argument(
        "--with-livekit",
        action="store_true",
        help="Connect live to LiveKit SFU with SFrame E2EE + Opus audio + 15 Hz transforms",
    )
    parser.add_argument(
        "--livekit-url",
        default=None,
        help="Override LiveKit WebSocket URL (default: value returned by /join)",
    )
    parser.add_argument(
        "--dwell-seconds",
        type=float,
        default=1.0,
        help="Seconds to stream audio & 15 Hz MSG_TRANSFORM packets in live mode (default: 1.0)",
    )
    parser.add_argument(
        "--database-url",
        default=None,
        help="Optional SQLAlchemy database URL for zero-plaintext DB audit in live mode",
    )
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv)
    summary = asyncio.run(run_load_bot(args))
    print(json.dumps(summary, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())

"""AES-256-GCM helpers for server-side secrets encrypted under ``CAMPFIRE_SECRET_KEY``."""

from __future__ import annotations

import json
from typing import Any, Final

from campfire_server.pqc import (
    PqcDecryptionError,
    decrypt_server_secret,
    encrypt_server_secret,
)

MOD_LOG_SECRET_PURPOSE: Final[str] = "mod_log"  # noqa: S105
SERVER_SECRETS_PURPOSE: Final[str] = "server_secrets"
AI_AGENT_API_KEY_PURPOSE: Final[str] = "ai_agent_api_key"
AI_AGENT_SOUL_MD_PURPOSE: Final[str] = "ai_agent_soul_md"
NEXUS_ADMIN_CONTACT_PURPOSE: Final[str] = "nexus_admin_contact"


def encrypt_mod_log_note(secret_key_bytes: bytes, note: str | dict[str, Any]) -> bytes:
    """Encrypt an audit-log note string or JSON dict using subkey ``mod_log``."""
    raw = (
        json.dumps(note, separators=(",", ":"), sort_keys=True).encode("utf-8")
        if isinstance(note, dict)
        else note.encode("utf-8")
    )
    return encrypt_server_secret(secret_key_bytes, MOD_LOG_SECRET_PURPOSE, raw)


def decrypt_mod_log_note(secret_key_bytes: bytes, blob: bytes | None) -> tuple[str | None, bool]:
    """Decrypt a server-encrypted audit-log note.

    Returns ``(note_text, is_opaque)``. When ``blob`` is ``None`` returns ``(None, False)``.
    When ``blob`` cannot be decrypted with the server subkey (e.g. a client-supplied
    E2EE ``reason_ciphertext`` from ``/moderation/kick``), returns ``(None, True)``.
    """
    if blob is None:
        return None, False
    try:
        raw = decrypt_server_secret(secret_key_bytes, MOD_LOG_SECRET_PURPOSE, blob)
        return raw.decode("utf-8"), False
    except (PqcDecryptionError, UnicodeDecodeError, ValueError):
        return None, True


def load_encrypted_server_secrets(
    secret_key_bytes: bytes,
    blob: bytes | None,
) -> dict[str, Any]:
    """Decrypt and decode ``server_settings.encrypted_server_secrets`` JSON dict."""
    if not blob:
        return {}
    raw = decrypt_server_secret(secret_key_bytes, SERVER_SECRETS_PURPOSE, blob)
    parsed = json.loads(raw.decode("utf-8"))
    if not isinstance(parsed, dict):
        raise ValueError("encrypted_server_secrets payload must be a JSON object")
    return parsed


def save_encrypted_server_secrets(
    secret_key_bytes: bytes,
    data: dict[str, Any],
) -> bytes:
    """Encode and encrypt a JSON dict for ``server_settings.encrypted_server_secrets``."""
    raw = json.dumps(data, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return encrypt_server_secret(secret_key_bytes, SERVER_SECRETS_PURPOSE, raw)

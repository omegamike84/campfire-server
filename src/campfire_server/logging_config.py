"""Structured JSON logging with automatic secret/key redaction."""

from __future__ import annotations

import json
import logging
import re
import sys
from datetime import UTC, datetime
from typing import Any

REDACTED = "[REDACTED]"

_SENSITIVE_SUBSTRINGS = (
    "token",
    "secret",
    "password",
    "passphrase",
    "authorization",
    "bearer",
    "cookie",
    "jwt",
    "api_key",
    "shared_key",
    "master_key",
    "private_key",
    "priv_key",
    "vault_key",
    "auth_secret",
    "recovery",
    "cek",
    "mek",
    "totp",
    "invite",
)

_BEARER_RE = re.compile(r"(?i)\b(Bearer\s+)[A-Za-z0-9\-._~+/]+=*")
_JWT_RE = re.compile(r"\beyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+\.[A-Za-z0-9_-]*")
_QUERY_TOKEN_RE = re.compile(r"(?i)([?&](?:access_token|token|jwt|auth)=)[^&\s\"'<>]+")

_UVICORN_LOGGERS = ("uvicorn", "uvicorn.error", "uvicorn.access")

_STANDARD_LOG_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "module",
        "msecs",
        "message",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


def scrub_text(text: str) -> str:
    """Scrub inline Bearer tokens, JWTs, and query-string tokens from log text."""
    scrubbed = _BEARER_RE.sub(rf"\1{REDACTED}", text)
    scrubbed = _JWT_RE.sub(REDACTED, scrubbed)
    return _QUERY_TOKEN_RE.sub(rf"\1{REDACTED}", scrubbed)


def _redact_value(value: Any) -> Any:
    if isinstance(value, dict):
        return redact_mapping(value)
    if isinstance(value, list):
        return [_redact_value(item) for item in value]
    if isinstance(value, tuple):
        return tuple(_redact_value(item) for item in value)
    if isinstance(value, str):
        return scrub_text(value)
    return value


def redact_mapping(data: dict[str, Any]) -> dict[str, Any]:
    """Recursively redact sensitive keys and inline secrets from structured log payloads."""
    sanitized: dict[str, Any] = {}
    for key, value in data.items():
        lowered = str(key).lower()
        if any(marker in lowered for marker in _SENSITIVE_SUBSTRINGS):
            sanitized[key] = REDACTED
        else:
            sanitized[key] = _redact_value(value)
    return sanitized


class JsonLogFormatter(logging.Formatter):
    """Emit one JSON log line per record with sensitive fields redacted."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=UTC).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": scrub_text(record.getMessage()),
        }
        extras = {
            key: value
            for key, value in record.__dict__.items()
            if key not in _STANDARD_LOG_ATTRS and not key.startswith("_")
        }
        if extras:
            payload["extra"] = redact_mapping(extras)
        if record.exc_info:
            payload["exception"] = scrub_text(self.formatException(record.exc_info))
        if record.stack_info:
            payload["stack_info"] = scrub_text(self.formatStack(record.stack_info))
        return json.dumps(payload, default=str)


def configure_logging(level: str = "INFO") -> None:
    """Configure root and Uvicorn loggers with structured JSON formatting."""
    log_level = getattr(logging, level.upper(), logging.INFO)
    formatter = JsonLogFormatter()

    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(formatter)
    root = logging.getLogger()
    root.handlers.clear()
    root.addHandler(handler)
    root.setLevel(log_level)

    for logger_name in _UVICORN_LOGGERS:
        uv_logger = logging.getLogger(logger_name)
        uv_logger.handlers.clear()
        uv_handler = logging.StreamHandler(sys.stdout)
        uv_handler.setFormatter(formatter)
        uv_logger.addHandler(uv_handler)
        uv_logger.setLevel(log_level)
        uv_logger.propagate = False

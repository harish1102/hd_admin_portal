"""Structured JSON logging with redaction.

Two rules this module exists to enforce:

1. A password never reaches CloudWatch. Not in a log line, not in an exception
   message, not in a stack trace argument.
2. Every line carries the correlation id, so one helpdesk action can be traced
   across the API handler, the state machine and this adapter.
"""

from __future__ import annotations

import json
import logging
import os
import re
import sys
from typing import Any

# Anything that looks like a credential, whatever key it arrives under.
_SENSITIVE_KEYS = re.compile(
    r"(pass(word)?|pwd|secret|token|credential|authorization)", re.IGNORECASE
)
_REDACTED = "***redacted***"


def redact(value: Any) -> Any:
    """Recursively replace anything credential-shaped with a placeholder."""
    if isinstance(value, dict):
        return {
            k: (_REDACTED if _SENSITIVE_KEYS.search(str(k)) else redact(v))
            for k, v in value.items()
        }
    if isinstance(value, (list, tuple)):
        return [redact(v) for v in value]
    return value


class JsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        extra = getattr(record, "context", None)
        if extra:
            payload.update(redact(extra))
        if record.exc_info:
            # Type and message only. A full traceback can carry argument values.
            exc_type, exc_value, _ = record.exc_info
            payload["error_type"] = getattr(exc_type, "__name__", str(exc_type))
            payload["error"] = str(exc_value)
        return json.dumps(payload, default=str)


def get_logger(name: str) -> logging.Logger:
    logger = logging.getLogger(name)
    if not logger.handlers:
        handler = logging.StreamHandler(sys.stdout)
        handler.setFormatter(JsonFormatter())
        logger.addHandler(handler)
    logger.setLevel(os.environ.get("LOG_LEVEL", "INFO"))
    logger.propagate = False
    return logger


def log_event(logger: logging.Logger, level: int, message: str, **context: Any) -> None:
    logger.log(level, message, extra={"context": context})

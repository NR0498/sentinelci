"""Structured JSON logging with request/trace/tenant correlation context."""

from __future__ import annotations

import json
import logging
import os
import sys
from contextvars import ContextVar
from datetime import datetime, timezone
from typing import Any

_LOG_CONTEXT: ContextVar[dict[str, Any]] = ContextVar("sentinelci_log_context", default={})


def bind_log_context(**fields: Any) -> dict[str, Any]:
    current = dict(_LOG_CONTEXT.get())
    for key, value in fields.items():
        if value is not None:
            current[key] = value
    _LOG_CONTEXT.set(current)
    return current


def get_log_context() -> dict[str, Any]:
    return dict(_LOG_CONTEXT.get())


def clear_log_context() -> None:
    _LOG_CONTEXT.set({})


class JsonLogFormatter(logging.Formatter):
    """Formats every log record as a single-line structured JSON object."""

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        ctx = _LOG_CONTEXT.get()
        if ctx:
            payload.update(ctx)

        for field in (
            "request_id",
            "trace_id",
            "span_id",
            "org_id",
            "project_id",
            "run_id",
            "job_id",
            "worker_id",
            "method",
            "path",
            "status_code",
            "latency_ms",
            "service",
        ):
            val = getattr(record, field, None)
            if val is not None:
                payload[field] = val

        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = {
                "type": record.exc_info[0].__name__,
                "message": str(record.exc_info[1] or ""),
            }
        return json.dumps(payload, default=str, separators=(",", ":"))


def configure_json_logging(level: str | None = None) -> None:
    log_level = (level or os.getenv("LOG_LEVEL", "INFO")).strip().upper()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(JsonLogFormatter())

    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(getattr(logging, log_level, logging.INFO))

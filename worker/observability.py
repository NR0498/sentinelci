"""Structured JSON logging and W3C traceparent helpers for pull-only workers."""

from __future__ import annotations

import json
import logging
import os
import secrets
import sys
from datetime import datetime, timezone
from typing import Any


class WorkerJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "timestamp": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
        }
        for key in ("worker_id", "job_id", "run_id", "trace_id", "request_id", "outcome"):
            val = getattr(record, key, None)
            if val is not None:
                payload[key] = val
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = {
                "type": record.exc_info[0].__name__,
                "message": str(record.exc_info[1] or ""),
            }
        return json.dumps(payload, default=str, separators=(",", ":"))


def configure_worker_logging(level: str | None = None) -> None:
    log_level = (level or os.getenv("LOG_LEVEL", "INFO")).strip().upper()
    handler = logging.StreamHandler(sys.stdout)
    handler.setFormatter(WorkerJsonFormatter())
    root = logging.getLogger()
    root.handlers = [handler]
    root.setLevel(getattr(logging, log_level, logging.INFO))


def build_traceparent(trace_id: str | None = None) -> tuple[str, str]:
    tid = trace_id or secrets.token_hex(16)
    sid = secrets.token_hex(8)
    return tid, f"00-{tid}-{sid}-01"

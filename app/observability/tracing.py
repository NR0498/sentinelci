"""W3C traceparent parsing, propagation, and lightweight span tracing."""

from __future__ import annotations

import logging
import re
import secrets
import time
from contextlib import contextmanager
from dataclasses import dataclass, field
from typing import Any, Iterator

from app.observability.logging import bind_log_context

logger = logging.getLogger("sentinelci.tracing")

_TRACEPARENT_RE = re.compile(
    r"^([0-9a-f]{2})-([0-9a-f]{32})-([0-9a-f]{16})-([0-9a-f]{2})$"
)


def new_trace_id() -> str:
    return secrets.token_hex(16)


def new_span_id() -> str:
    return secrets.token_hex(8)


def parse_traceparent(header: str | None) -> tuple[str, str]:
    """Parse W3C traceparent header, returning (trace_id, parent_span_id)."""
    if header:
        match = _TRACEPARENT_RE.fullmatch(header.strip().lower())
        if match:
            trace_id = match.group(2)
            parent_span_id = match.group(3)
            if trace_id != "0" * 32 and parent_span_id != "0" * 16:
                return trace_id, parent_span_id
    return new_trace_id(), new_span_id()


def format_traceparent(trace_id: str, span_id: str, sampled: bool = True) -> str:
    flags = "01" if sampled else "00"
    return f"00-{trace_id}-{span_id}-{flags}"


@dataclass
class Span:
    name: str
    trace_id: str
    span_id: str
    parent_span_id: str | None = None
    attributes: dict[str, Any] = field(default_factory=dict)
    started_monotonic: float = field(default_factory=time.perf_counter)
    duration_ms: float = 0.0
    status: str = "ok"

    def set_attribute(self, key: str, value: Any) -> None:
        self.attributes[key] = value

    def finish(self, status: str = "ok") -> None:
        self.status = status
        self.duration_ms = round((time.perf_counter() - self.started_monotonic) * 1000.0, 2)


@contextmanager
def start_span(
    name: str,
    trace_id: str | None = None,
    parent_span_id: str | None = None,
    **attributes: Any,
) -> Iterator[Span]:
    span = Span(
        name=name,
        trace_id=trace_id or new_trace_id(),
        span_id=new_span_id(),
        parent_span_id=parent_span_id,
        attributes=dict(attributes),
    )
    bind_log_context(trace_id=span.trace_id, span_id=span.span_id)
    try:
        yield span
        span.finish("ok")
    except Exception:
        span.finish("error")
        raise
    finally:
        logger.debug(
            "Span finished: %s (%s, %.2fms)",
            span.name,
            span.status,
            span.duration_ms,
        )

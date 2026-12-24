"""Thread-safe Prometheus text exposition (v0.0.4) metrics registry."""

from __future__ import annotations

import re
import threading
from collections import defaultdict
from dataclasses import dataclass, field

_UUID_RE = re.compile(
    r"/[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}"
)
_INT_SEG_RE = re.compile(r"/\d+(?=/|$)")

DEFAULT_HTTP_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 2.5, 5.0, 10.0)
DEFAULT_JOB_BUCKETS = (1.0, 5.0, 15.0, 30.0, 60.0, 180.0, 600.0, 1800.0)


def normalize_metric_path(path: str) -> str:
    """Collapse dynamic UUID and numeric path segments to prevent label explosion."""
    cleaned = path.split("?", 1)[0] or "/"
    cleaned = _UUID_RE.sub("/:id", cleaned)
    cleaned = _INT_SEG_RE.sub("/:id", cleaned)
    return cleaned


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _format_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    pairs = ",".join(f'{k}="{_escape_label(v)}"' for k, v in labels)
    return "{" + pairs + "}"


@dataclass
class _HistogramSeries:
    buckets: tuple[float, ...]
    counts: list[int] = field(default_factory=list)
    total_sum: float = 0.0
    total_count: int = 0

    def __post_init__(self) -> None:
        if not self.counts:
            self.counts = [0] * (len(self.buckets) + 1)

    def observe(self, value: float) -> None:
        self.total_sum += float(value)
        self.total_count += 1
        for idx, upper in enumerate(self.buckets):
            if value <= upper:
                self.counts[idx] += 1
        self.counts[-1] += 1


class MetricsRegistry:
    """In-process Prometheus registry for SentinelCI golden signals and domain metrics."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._gauges: dict[str, dict[tuple[tuple[str, str], ...], float]] = defaultdict(dict)
        self._histograms: dict[str, dict[tuple[tuple[str, str], ...], _HistogramSeries]] = (
            defaultdict(dict)
        )
        self._help: dict[str, tuple[str, str]] = {
            "http_requests_total": ("counter", "Total HTTP requests processed by SentinelCI API."),
            "http_request_duration_seconds": (
                "histogram",
                "HTTP request duration in seconds.",
            ),
            "sentinelci_queue_depth": (
                "gauge",
                "Number of pipeline jobs currently queued for execution.",
            ),
            "sentinelci_worker_active_jobs": (
                "gauge",
                "Number of pipeline jobs currently running on workers.",
            ),
            "sentinelci_job_duration_seconds": (
                "histogram",
                "Pipeline job execution duration in seconds.",
            ),
            "sentinelci_gate_decisions_total": (
                "counter",
                "Total security release-gate decisions by outcome.",
            ),
            "sentinelci_scanner_errors_total": (
                "counter",
                "Total security scanner failures by scanner name.",
            ),
            "sentinelci_outbound_retries_total": (
                "counter",
                "Total outbound HTTP retries performed by service.",
            ),
            "sentinelci_circuit_breaker_state": (
                "gauge",
                "Circuit breaker state by service (0=closed, 1=open, 2=half_open).",
            ),
        }

    def inc_counter(self, name: str, amount: float = 1.0, **labels: str) -> None:
        key = tuple(sorted((k, str(v)) for k, v in labels.items()))
        with self._lock:
            self._counters[name][key] = self._counters[name].get(key, 0.0) + amount

    def set_gauge(self, name: str, value: float, **labels: str) -> None:
        key = tuple(sorted((k, str(v)) for k, v in labels.items()))
        with self._lock:
            self._gauges[name][key] = float(value)

    def observe_histogram(
        self,
        name: str,
        value: float,
        buckets: tuple[float, ...] = DEFAULT_HTTP_BUCKETS,
        **labels: str,
    ) -> None:
        key = tuple(sorted((k, str(v)) for k, v in labels.items()))
        with self._lock:
            series = self._histograms[name].get(key)
            if series is None:
                series = _HistogramSeries(buckets=buckets)
                self._histograms[name][key] = series
            series.observe(value)

    def record_http_request(
        self,
        method: str,
        path: str,
        status_code: int,
        duration_seconds: float,
    ) -> None:
        norm_path = normalize_metric_path(path)
        self.inc_counter(
            "http_requests_total",
            method=method.upper(),
            path=norm_path,
            status=str(status_code),
        )
        self.observe_histogram(
            "http_request_duration_seconds",
            duration_seconds,
            buckets=DEFAULT_HTTP_BUCKETS,
            method=method.upper(),
            path=norm_path,
        )

    def record_gate_decision(self, gate_passed: bool) -> None:
        self.inc_counter(
            "sentinelci_gate_decisions_total",
            outcome="passed" if gate_passed else "failed",
        )

    def record_job_duration(self, outcome: str, duration_seconds: float) -> None:
        self.observe_histogram(
            "sentinelci_job_duration_seconds",
            max(0.0, duration_seconds),
            buckets=DEFAULT_JOB_BUCKETS,
            outcome=outcome,
        )

    def record_scanner_error(self, scanner: str) -> None:
        self.inc_counter("sentinelci_scanner_errors_total", scanner=scanner)

    def record_outbound_retry(self, service: str) -> None:
        self.inc_counter("sentinelci_outbound_retries_total", service=service)

    def set_circuit_breaker_state(self, service: str, state: str) -> None:
        mapping = {"closed": 0.0, "open": 1.0, "half_open": 2.0}
        self.set_gauge(
            "sentinelci_circuit_breaker_state",
            mapping.get(state, 0.0),
            service=service,
        )

    def reset(self) -> None:
        with self._lock:
            self._counters.clear()
            self._gauges.clear()
            self._histograms.clear()

    def render_prometheus(self) -> str:
        lines: list[str] = []
        with self._lock:
            for name, (metric_type, help_text) in self._help.items():
                lines.append(f"# HELP {name} {help_text}")
                lines.append(f"# TYPE {name} {metric_type}")

                if metric_type == "counter":
                    for labels, value in sorted(self._counters.get(name, {}).items()):
                        lines.append(f"{name}{_format_labels(labels)} {value:g}")
                elif metric_type == "gauge":
                    series_map = self._gauges.get(name, {})
                    if not series_map and name in (
                        "sentinelci_queue_depth",
                        "sentinelci_worker_active_jobs",
                    ):
                        lines.append(f"{name} 0")
                    else:
                        for labels, value in sorted(series_map.items()):
                            lines.append(f"{name}{_format_labels(labels)} {value:g}")
                elif metric_type == "histogram":
                    for labels, series in sorted(self._histograms.get(name, {}).items()):
                        for upper, count in zip(series.buckets, series.counts[:-1]):
                            b_labels = tuple(sorted((*labels, ("le", str(upper)))))
                            lines.append(f"{name}_bucket{_format_labels(b_labels)} {count}")
                        inf_labels = tuple(sorted((*labels, ("le", "+Inf"))))
                        lines.append(
                            f"{name}_bucket{_format_labels(inf_labels)} {series.counts[-1]}"
                        )
                        lines.append(
                            f"{name}_sum{_format_labels(labels)} {series.total_sum:.6f}"
                        )
                        lines.append(
                            f"{name}_count{_format_labels(labels)} {series.total_count}"
                        )
        return "\n".join(lines) + "\n"


METRICS = MetricsRegistry()

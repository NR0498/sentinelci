"""Milestone 8 tests: structured JSON logs, W3C tracing, Prometheus metrics, circuit breakers."""

from __future__ import annotations

import importlib.util
import json
import logging
from pathlib import Path
from unittest.mock import MagicMock

import pytest
import requests
import yaml
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi.testclient import TestClient

from app.integrations.git.base import GitProviderError
from app.integrations.git.github import GitHubAppProvider
from app.main import app
from app.observability import (
    METRICS,
    CircuitBreaker,
    CircuitBreakerOpenError,
    JsonLogFormatter,
    bind_log_context,
    clear_log_context,
    normalize_metric_path,
    parse_traceparent,
    retry_with_backoff,
    start_span,
)
from app.services.notification_service import NotificationDeliveryError, deliver_webhook
from worker.client import ControlPlaneClient
from worker.observability import WorkerJsonFormatter

REPO_ROOT = Path(__file__).resolve().parent.parent


def _generate_test_rsa_pem() -> str:
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    return key.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    ).decode("utf-8")


def test_json_log_formatter_and_w3c_traceparent_propagation() -> None:
    clear_log_context()
    formatter = JsonLogFormatter()
    trace_id = "4bf92f3577b34da6a3ce929d0e0e4736"
    parent_span = "00f067aa0ba902b7"
    incoming = f"00-{trace_id}-{parent_span}-01"

    parsed_tid, parsed_sid = parse_traceparent(incoming)
    assert parsed_tid == trace_id
    assert parsed_sid == parent_span

    with start_span("test.operation", trace_id=parsed_tid, parent_span_id=parsed_sid) as span:
        bind_log_context(request_id="req-abc123", org_id="org-1", run_id="run-42")
        record = logging.LogRecord(
            name="sentinelci.test",
            level=logging.INFO,
            pathname=__file__,
            lineno=1,
            msg="Processed request",
            args=(),
            exc_info=None,
        )
        record.status_code = 200
        record.latency_ms = 12.4
        encoded = formatter.format(record)
        parsed = json.loads(encoded)

    assert parsed["level"] == "INFO"
    assert parsed["message"] == "Processed request"
    assert parsed["request_id"] == "req-abc123"
    assert parsed["trace_id"] == trace_id
    assert parsed["span_id"] == span.span_id
    assert parsed["org_id"] == "org-1"
    assert parsed["run_id"] == "run-42"
    assert parsed["status_code"] == 200
    assert parsed["latency_ms"] == 12.4
    clear_log_context()

    # Verify HTTP middleware propagates X-Request-ID and traceparent
    client = TestClient(app)
    resp = client.get(
        "/healthz",
        headers={"X-Request-ID": "req-prop-01", "traceparent": incoming},
    )
    assert resp.status_code == 200
    assert resp.headers["x-request-id"] == "req-prop-01"
    out_tp = resp.headers["traceparent"]
    assert out_tp.startswith(f"00-{trace_id}-")
    assert out_tp.endswith("-01")


def test_prometheus_metrics_endpoint_cardinality_and_auth(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    assert (
        normalize_metric_path(
            "/api/v1/projects/0195a3b0-1111-7222-8333-444455556666/runs/123"
        )
        == "/api/v1/projects/:id/runs/:id"
    )

    METRICS.record_gate_decision(True)
    METRICS.record_gate_decision(False)
    METRICS.record_job_duration("passed", 4.2)
    METRICS.record_scanner_error("trivy")

    monkeypatch.setenv("SENTINELCI_METRICS_TOKEN", "scrape-secret-123")
    with TestClient(app) as client:
        # Trigger a request to populate HTTP metrics
        client.get("/healthz")

        # Missing or wrong token rejected
        unauth = client.get("/metrics")
        assert unauth.status_code == 401
        wrong = client.get("/metrics", headers={"X-Metrics-Token": "wrong"})
        assert wrong.status_code == 401

        # Valid token returns Prometheus exposition text
        ok = client.get("/metrics", headers={"X-Metrics-Token": "scrape-secret-123"})
        assert ok.status_code == 200
        assert "text/plain" in ok.headers["content-type"]
        body = ok.text
        for metric_name in (
            "http_requests_total",
            "http_request_duration_seconds",
            "sentinelci_queue_depth",
            "sentinelci_worker_active_jobs",
            "sentinelci_job_duration_seconds",
            "sentinelci_gate_decisions_total",
            "sentinelci_scanner_errors_total",
        ):
            assert metric_name in body, f"Missing Prometheus metric: {metric_name}"


def test_circuit_breaker_and_github_chaos_fault_injection() -> None:
    now = [100.0]
    breaker = CircuitBreaker(
        service_name="github-chaos",
        failure_threshold=2,
        recovery_timeout_seconds=10.0,
        clock=lambda: now[0],
    )
    assert breaker.state == "closed"

    # Simulated GitHub 503 outage trips the circuit breaker cleanly
    session = MagicMock(spec=requests.Session)
    resp_503 = MagicMock()
    resp_503.status_code = 503
    resp_503.raise_for_status.side_effect = requests.HTTPError(
        "503 Service Unavailable", response=resp_503
    )
    session.post.return_value = resp_503

    provider = GitHubAppProvider(
        app_id="12345",
        private_key_pem=_generate_test_rsa_pem(),
        session=session,
        breaker=breaker,
        max_attempts=2,
        sleep_fn=lambda _s: None,
    )

    with pytest.raises(GitProviderError):
        provider.mint_installation_token("999")
    assert breaker.state == "open"
    assert session.post.call_count == 2

    # Next call fails fast without even hitting session.post
    with pytest.raises(GitProviderError, match="Circuit breaker"):
        provider.mint_installation_token("999")
    assert session.post.call_count == 2

    # Advance clock past recovery timeout -> half_open -> succeeds -> closed
    now[0] += 15.0
    assert breaker.state == "half_open"
    resp_200 = MagicMock()
    resp_200.status_code = 201
    resp_200.raise_for_status.return_value = None
    resp_200.json.return_value = {
        "token": "ghs_recovered_token",
        "expires_at": "2030-01-01T00:00:00Z",
        "permissions": {"contents": "read"},
    }
    session.post.return_value = resp_200

    tok = provider.mint_installation_token("999")
    assert tok.token == "ghs_recovered_token"
    assert breaker.state == "closed"

    # Non-retryable 404 is not retried
    calls = [0]

    def _always_404() -> None:
        calls[0] += 1
        r = MagicMock()
        r.status_code = 404
        raise requests.HTTPError("404 Not Found", response=r)

    with pytest.raises(requests.HTTPError):
        retry_with_backoff(
            _always_404,
            service_name="test-404",
            max_attempts=3,
            is_retryable=lambda e: isinstance(e, requests.HTTPError)
            and e.response.status_code >= 500,
            sleep_fn=lambda _s: None,
        )
    assert calls[0] == 1


def test_webhook_chaos_breaker_and_worker_tracing() -> None:
    breaker = CircuitBreaker(
        service_name="discord-chaos",
        failure_threshold=2,
        recovery_timeout_seconds=60.0,
    )
    session = MagicMock(spec=requests.Session)
    resp_503 = MagicMock()
    resp_503.status_code = 503
    session.post.return_value = resp_503

    with pytest.raises(NotificationDeliveryError):
        deliver_webhook(
            "https://discord.com/api/webhooks/1/abc",
            {"content": "test"},
            max_attempts=2,
            session=session,
            sleep_fn=lambda _s: None,
            resolver=lambda _h: ["162.159.135.232"],
            breaker=breaker,
        )
    assert breaker.state == "open"
    with pytest.raises(CircuitBreakerOpenError):
        breaker.before_call()

    # Worker client injects traceparent + X-Request-ID and WorkerJsonFormatter outputs JSON
    worker_client = ControlPlaneClient(
        base_url="http://127.0.0.1:8000", worker_token="tok-123"
    )
    hdrs = worker_client._headers()
    assert hdrs["X-Worker-Token"] == "tok-123"
    assert hdrs["X-Request-ID"]
    assert hdrs["traceparent"].startswith("00-")

    wf = WorkerJsonFormatter()
    rec = logging.LogRecord(
        name="sentinelci.worker",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="Claimed job",
        args=(),
        exc_info=None,
    )
    rec.worker_id = "worker-1"
    rec.job_id = "job-99"
    parsed = json.loads(wf.format(rec))
    assert parsed["worker_id"] == "worker-1"
    assert parsed["job_id"] == "job-99"


def test_monitoring_manifests_backup_helper_and_runbooks(tmp_path: Path) -> None:
    alerts_path = REPO_ROOT / "infra" / "monitoring" / "prometheus-alerts.yml"
    alerts = yaml.safe_load(alerts_path.read_text(encoding="utf-8"))
    rules = alerts["groups"][0]["rules"]
    alert_names = {r["alert"] for r in rules}
    assert {
        "SentinelCIApiHighErrorRate",
        "SentinelCIApiHighLatencyP95",
        "SentinelCIQueueBacklogHigh",
        "SentinelCIWorkerFleetStalled",
        "SentinelCIScannerErrorSpike",
        "SentinelCICircuitBreakerOpen",
    }.issubset(alert_names)

    grafana_path = REPO_ROOT / "infra" / "monitoring" / "grafana-dashboard.json"
    dashboard = json.loads(grafana_path.read_text(encoding="utf-8"))
    assert len(dashboard["panels"]) >= 6
    all_exprs = " ".join(
        t["expr"] for p in dashboard["panels"] for t in p.get("targets", [])
    )
    for metric in (
        "http_requests_total",
        "http_request_duration_seconds_bucket",
        "sentinelci_queue_depth",
        "sentinelci_worker_active_jobs",
        "sentinelci_gate_decisions_total",
        "sentinelci_circuit_breaker_state",
    ):
        assert metric in all_exprs

    # Verify backup_db.py helpers
    spec = importlib.util.spec_from_file_location(
        "backup_db", REPO_ROOT / "scripts" / "backup_db.py"
    )
    assert spec is not None and spec.loader is not None
    backup_mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(backup_mod)

    assert (
        backup_mod.normalize_pg_url("postgresql+psycopg://u:p@db:5432/sentinelci")
        == "postgresql://u:p@db:5432/sentinelci"
    )
    sample = tmp_path / "sample.dump"
    sample.write_bytes(b"PGDMP-test")
    assert len(backup_mod.compute_sha256(sample)) == 64
    dump_cmd = backup_mod.build_pg_dump_command(
        "postgresql+psycopg://u:p@db:5432/sentinelci", sample
    )
    assert dump_cmd[0] == "pg_dump" and "--format=custom" in dump_cmd

    # Verify operational runbooks document required procedures
    runbooks = (REPO_ROOT / "docs" / "RUNBOOKS.md").read_text(encoding="utf-8")
    for section in (
        "RPO",
        "RTO",
        "reap-leases",
        "backup_db.py",
        "SENTINELCI_JWT_SECRET",
        "CircuitBreaker",
        "Abusive Tenant Suspension",
    ):
        assert section in runbooks

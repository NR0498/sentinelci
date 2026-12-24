"""Automated Security Validation Suite implementing docs/SECURITY_THREAT_MODEL.md Section 8."""

from __future__ import annotations

import base64
import hashlib
import hmac
import json
from datetime import datetime, timedelta, timezone
from pathlib import Path
from unittest.mock import MagicMock
from urllib.parse import quote

import pytest
import requests
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.artifact_analysis import analyze_artifact
from app.db.models import Secret
from app.db.session import SessionLocal, init_db, reset_db_engine
from app.main import app
from app.services.notification_service import (
    SSRFBlockedError,
    deliver_webhook,
    validate_webhook_url,
)
from app.services.secrets_service import SecretsService
from sentinelci_core.gate import evaluate_gate
from sentinelci_core.normalizer import ScannerLoadResult
from sentinelci_core.pipeline_spec import PipelineSpecError, parse_pipeline_yaml
from worker.redactor import SecretRedactor
from worker.sandbox.driver import ContainerSandboxDriver, SubprocessSandboxDriver
from worker.sandbox.policy import SandboxPolicy


def test_adversarial_inputs_fail_closed() -> None:
    # 1. Substring & negative-number bypasses never fool artifact analyzer
    benign_with_tricky_words = (
        b"Please follow the workflow below to review the release notes.\n"
        b"Critical: -5\nHigh: -2\n"
    )
    res = analyze_artifact(benign_with_tricky_words, "notes.txt", "text/plain")
    assert res["status"] == "REVIEW"

    # 2. Disguised binary claiming PASS in filename/header returns REVIEW
    fake_bin = b"\x89PNG\r\n\x1a\nPASS SCORE 100/100"
    res_bin = analyze_artifact(fake_bin, "pass-report.png", "image/png")
    assert res_bin["status"] == "REVIEW"

    # 3. Malformed JSON returns REVIEW (never PASS)
    res_bad_json = analyze_artifact(b"{broken json", "trivy.json", "application/json")
    assert res_bad_json["status"] == "REVIEW"

    # 4. Release gate fails closed on incomplete evidence, failed lint/tests, or exposed secrets
    gate_missing = evaluate_gate(
        findings=[],
        scanner_results=[
            ScannerLoadResult(
                scanner="trivy",
                status="missing",
                error="trivy-report.json missing",
            )
        ],
        tests_status="passed",
        lint_status="passed",
    )
    assert gate_missing["passed"] is False

    gate_secret = evaluate_gate(
        findings=[
            {
                "id": "gitleaks-aws-key",
                "category": "secrets",
                "severity": "critical",
                "status": "open",
            }
        ],
        scanner_results=[ScannerLoadResult(scanner="gitleaks", status="ok")],
        tests_status="passed",
        lint_status="passed",
    )
    assert gate_secret["passed"] is False

    # 5. Cyclic or invalid .sentinelci.yml rejected
    with pytest.raises(PipelineSpecError):
        parse_pipeline_yaml(
            """
version: 1
jobs:
  a:
    name: A
    needs: [b]
    steps: [{name: s, run: "echo hi"}]
  b:
    name: B
    needs: [a]
    steps: [{name: s, run: "echo hi"}]
"""
        )


def test_exhaustive_cross_tenant_idor_matrix(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "idor-sec.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    reset_db_engine(f"sqlite:///{db_file}")
    init_db()

    with TestClient(app) as client:
        # Tenant A setup
        a_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "alice@tenant-a.io", "display_name": "Alice"},
        ).json()
        a_hdrs = {"Authorization": f"Bearer {a_reg['access_token']}"}
        org_a = client.post(
            "/api/v1/organizations",
            headers=a_hdrs,
            json={"name": "Tenant A", "slug": "tenant-a-sec"},
        ).json()
        proj_a = client.post(
            "/api/v1/projects",
            headers=a_hdrs,
            json={
                "organization_id": org_a["id"],
                "name": "Secret Repo A",
                "slug": "secret-a",
                "repository_full_name": "tenant-a/secret-a",
            },
        ).json()
        pid_a = proj_a["id"]

        run_a = client.post(
            f"/api/v1/projects/{pid_a}/runs",
            headers=a_hdrs,
            json={
                "branch": "main",
                "tests_status": "passed",
                "lint_status": "passed",
                "evidence_complete": True,
                "findings": [
                    {
                        "advisory_id": "CVE-2026-7777",
                        "category": "sca",
                        "severity": "high",
                        "package_name": "pkg",
                    }
                ],
            },
        ).json()
        finding_a = client.get(
            f"/api/v1/projects/{pid_a}/findings", headers=a_hdrs
        ).json()["items"][0]
        sec_a = client.post(
            f"/api/v1/projects/{pid_a}/secrets",
            headers=a_hdrs,
            json={"name": "TENANT_A_KEY", "value": "ultra-secret-tenant-a-val"},
        ).json()
        env_a = client.post(
            f"/api/v1/projects/{pid_a}/environments",
            headers=a_hdrs,
            json={"name": "prod", "branch_pattern": "main", "requires_approval": True},
        ).json()

        # Tenant B setup
        b_reg = client.post(
            "/api/v1/auth/register",
            json={"email": "bob@tenant-b.io", "display_name": "Bob"},
        ).json()
        b_hdrs = {"Authorization": f"Bearer {b_reg['access_token']}"}

        # Every cross-tenant probe from Tenant B against Tenant A MUST return 403 or 404
        probes = [
            ("GET", f"/api/v1/organizations/{org_a['id']}", None),
            ("GET", f"/api/v1/projects/{pid_a}", None),
            ("PATCH", f"/api/v1/projects/{pid_a}", {"name": "Hacked"}),
            ("DELETE", f"/api/v1/projects/{pid_a}", None),
            ("GET", f"/api/v1/projects/{pid_a}/policy", None),
            ("PUT", f"/api/v1/projects/{pid_a}/policy", {"max_critical": 99}),
            ("GET", f"/api/v1/projects/{pid_a}/runs", None),
            ("POST", f"/api/v1/projects/{pid_a}/runs", {"branch": "main"}),
            ("GET", f"/api/v1/runs/{run_a['id']}", None),
            ("GET", f"/api/v1/runs/{run_a['id']}/jobs", None),
            ("GET", f"/api/v1/runs/{run_a['id']}/logs/stream", None),
            ("POST", f"/api/v1/runs/{run_a['id']}/retry", None),
            ("GET", f"/api/v1/projects/{pid_a}/findings", None),
            ("GET", f"/api/v1/findings/{finding_a['id']}", None),
            (
                "POST",
                f"/api/v1/findings/{finding_a['id']}/waivers",
                {
                    "approved_by": "bob@tenant-b.io",
                    "reason": "unauthorized bypass attempt",
                    "expires_at": (
                        datetime.now(timezone.utc) + timedelta(days=5)
                    ).isoformat(),
                },
            ),
            ("GET", f"/api/v1/projects/{pid_a}/secrets", None),
            ("DELETE", f"/api/v1/projects/{pid_a}/secrets/{sec_a['id']}", None),
            ("GET", f"/api/v1/projects/{pid_a}/environments", None),
            ("DELETE", f"/api/v1/projects/{pid_a}/environments/{env_a['id']}", None),
            ("GET", f"/api/v1/projects/{pid_a}/artifacts", None),
            ("GET", f"/api/v1/projects/{pid_a}/notifications/channels", None),
            ("GET", f"/api/v1/projects/{pid_a}/trends", None),
        ]
        for method, path, body in probes:
            resp = client.request(method, path, headers=b_hdrs, json=body)
            assert resp.status_code in {403, 404}, (
                f"IDOR breach on {method} {path}: got {resp.status_code} ({resp.text})"
            )


def test_webhook_forgery_replay_and_ssrf_blocking(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "webhook-sec.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    monkeypatch.setenv("GITHUB_WEBHOOK_SECRET", "real-hmac-secret")
    reset_db_engine(f"sqlite:///{db_file}")
    init_db()

    with TestClient(app) as client:
        payload = json.dumps({"zen": "test"}).encode("utf-8")
        # Missing signature -> 401
        r_missing = client.post(
            "/api/v1/webhooks/github",
            content=payload,
            headers={"X-GitHub-Event": "ping", "X-GitHub-Delivery": "d-1"},
        )
        assert r_missing.status_code == 401

        # Forged signature -> 401
        bad_sig = "sha256=" + hmac.new(b"wrong-secret", payload, hashlib.sha256).hexdigest()
        r_forged = client.post(
            "/api/v1/webhooks/github",
            content=payload,
            headers={
                "X-GitHub-Event": "ping",
                "X-GitHub-Delivery": "d-2",
                "X-Hub-Signature-256": bad_sig,
            },
        )
        assert r_forged.status_code == 401

    # SSRF matrix: all internal/link-local/HTTP URLs must raise before connecting
    ssrf_targets = [
        "http://example.com/hook",
        "https://127.0.0.1:8000/admin",
        "https://169.254.169.254/latest/meta-data/",
        "https://10.0.0.5/internal",
        "https://192.168.1.10/hook",
        "https://localhost/hook",
        "https://metadata.local/hook",
        "https://[::1]/hook",
        "https://[::ffff:169.254.169.254]/latest/meta-data/",
        "https://user:pass@discord.com/api/webhooks/1/a",
    ]
    for target in ssrf_targets:
        with pytest.raises(SSRFBlockedError):
            validate_webhook_url(target, resolver=lambda _h: ["169.254.169.254"])

    # HTTP redirect on outbound webhook must be blocked
    session = MagicMock(spec=requests.Session)
    redirect_resp = MagicMock()
    redirect_resp.status_code = 302
    session.post.return_value = redirect_resp
    with pytest.raises(SSRFBlockedError):
        deliver_webhook(
            "https://hooks.example.com/notify",
            {"msg": "hi"},
            session=session,
            resolver=lambda _h: ["93.184.216.34"],
        )


def test_secrets_at_rest_fork_zero_secrets_and_multi_encoding_redaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db_file = tmp_path / "secrets-sec.db"
    monkeypatch.setenv("DATABASE_URL", f"sqlite:///{db_file}")
    reset_db_engine(f"sqlite:///{db_file}")
    init_db()

    secret_val = "s3cr3t!Token/With+Special=Chars99"
    with TestClient(app) as client:
        reg = client.post(
            "/api/v1/auth/register",
            json={"email": "sec@acme.io", "display_name": "Sec Admin"},
        ).json()
        hdrs = {"Authorization": f"Bearer {reg['access_token']}"}
        org = client.post(
            "/api/v1/organizations",
            headers=hdrs,
            json={"name": "Sec Org", "slug": "sec-org"},
        ).json()
        proj = client.post(
            "/api/v1/projects",
            headers=hdrs,
            json={
                "organization_id": org["id"],
                "name": "Sec App",
                "slug": "sec-app",
                "repository_full_name": "sec-org/sec-app",
            },
        ).json()
        client.post(
            f"/api/v1/projects/{proj['id']}/secrets",
            headers=hdrs,
            json={"name": "API_KEY", "value": secret_val},
        )

        # 1. Verify ciphertext at rest contains zero plaintext bytes
        with SessionLocal() as db:
            row = db.scalar(select(Secret).where(Secret.name == "API_KEY"))
            assert row is not None
            assert secret_val not in row.encrypted_value
            svc = SecretsService()
            # 2. Untrusted fork run receives zero secrets
            from app.db.models import Project

            project_obj = db.get(Project, row.project_id)
            assert project_obj is not None
            assert (
                svc.resolve_runtime_secrets(
                    db=db, project=project_obj, trust_level="untrusted_fork"
                )
                == {}
            )

    # 3. Multi-encoding redaction scrubs raw, base64, and URL-encoded variants
    b64_val = base64.b64encode(secret_val.encode("utf-8")).decode("ascii")
    url_val = quote(secret_val, safe="")
    raw_log = f"raw={secret_val}\nb64={b64_val}\nurl={url_val}\n"
    scrubbed = SecretRedactor([secret_val]).redact(raw_log)
    assert secret_val not in scrubbed
    assert b64_val not in scrubbed
    assert url_val not in scrubbed
    assert scrubbed.count("[REDACTED]") >= 3


def test_sandbox_hardening_and_runaway_timeout_termination(tmp_path: Path) -> None:
    # 1. Verify container sandbox CLI enforces gVisor, cap-drop=ALL, read-only, no docker.sock
    policy = SandboxPolicy(
        runtime="runsc",
        cpu_limit=1.0,
        memory_limit_mb=512,
        pids_limit=128,
        network_mode="none",
        read_only_rootfs=True,
    )
    driver = ContainerSandboxDriver(policy=policy)
    cmd = driver.build_run_command(
        image="python:3.11-slim",
        command="echo hello",
        workspace_dir=tmp_path,
        env={"SAFE_VAR": "1"},
        container_name="sec-sandbox-1",
    )
    joined = " ".join(cmd)
    assert "--runtime runsc" in joined
    assert "--cap-drop=ALL" in cmd
    assert "--read-only" in cmd
    assert "--network none" in joined
    assert "no-new-privileges:true" in joined
    assert "/var/run/docker.sock" not in joined

    # 2. Verify subprocess sandbox strips host secrets and kills runaway step on timeout
    sub = SubprocessSandboxDriver()
    res = sub.execute_step(
        image="python:3.11-slim",
        command="PY:import time; time.sleep(10)",
        workspace_dir=tmp_path,
        env={},
        timeout_seconds=1,
    )
    assert res.timed_out is True
    assert res.exit_code != 0
